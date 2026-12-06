//! How Terraform and OpenTofu start a provider (HashiCorp's go-plugin): they run the binary with
//! a magic cookie and their own client certificate in the environment; the provider listens on
//! a local port with a certificate of its own, and prints one line on stdout saying where and
//! with which certificate. Everything after that is gRPC over mutually authenticated TLS.

use std::env;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tracing::{debug, info, warn};

use crate::proto::plugin::Empty;
use crate::proto::plugin::grpc_controller_server::{GrpcController, GrpcControllerServer};
use crate::proto::tfplugin6::provider_server::{Provider, ProviderServer};

const MAGIC_COOKIE_KEY: &str = "TF_PLUGIN_MAGIC_COOKIE";
const MAGIC_COOKIE_VALUE: &str = "d602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2";
/// go-plugin's own protocol version
const CORE_PROTOCOL_VERSION: u32 = 1;
/// Terraform's plugin protocol version
const PROTOCOL_VERSION: u32 = 6;
/// Larger messages from Terraform are refused (its own limit is far above what this provider sees)
const MAX_MESSAGE: usize = 64 << 20;

pub async fn serve<P: Provider>(provider: P) -> Result<()> {
    if env::var(MAGIC_COOKIE_KEY).as_deref() != Ok(MAGIC_COOKIE_VALUE) {
        bail!(
            "this is a Terraform and OpenTofu provider: they start it themselves. \
             Declare it in required_providers and run terraform init (or tofu init)."
        );
    }
    if let Ok(versions) = env::var("PLUGIN_PROTOCOL_VERSIONS") {
        let offered = versions.split(',').filter_map(|v| v.trim().parse::<u32>().ok());
        if !offered.into_iter().any(|v| v == PROTOCOL_VERSION) {
            bail!(
                "this provider speaks plugin protocol {PROTOCOL_VERSION}, which Terraform doesn't ({versions}); use Terraform 1.10 or newer, or OpenTofu 1.11 or newer"
            );
        }
    }

    let listener = listen().await?;
    let addr = listener.local_addr()?;
    let (acceptor, certificate) = match env::var("PLUGIN_CLIENT_CERT") {
        Ok(pem) => {
            let (config, certificate) = tls(&pem)?;
            (Some(TlsAcceptor::from(Arc::new(config))), STANDARD_NO_PAD.encode(certificate))
        }
        // Started by hand for debugging: no certificate to authenticate the client with
        Err(_) => (None, String::new()),
    };

    let (incoming_tx, incoming) = mpsc::channel(4);
    tokio::spawn(accept(listener, acceptor, incoming_tx));

    let shutdown = Arc::new(Notify::new());
    let (health, health_service) = tonic_health::server::health_reporter();
    // go-plugin checks the "plugin" service
    health.set_service_status("plugin", tonic_health::ServingStatus::Serving).await;
    let provider = ProviderServer::new(provider).max_decoding_message_size(MAX_MESSAGE);
    let controller = GrpcControllerServer::new(Controller { shutdown: shutdown.clone() });

    // The handshake line: after it, Terraform connects
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{CORE_PROTOCOL_VERSION}|{PROTOCOL_VERSION}|tcp|{addr}|grpc|{certificate}")?;
    stdout.flush()?;
    drop(stdout);
    info!("listening on {addr}");

    Server::builder()
        .add_service(provider)
        .add_service(controller)
        .add_service(health_service)
        .serve_with_incoming_shutdown(ReceiverStream::new(incoming), shutdown.notified())
        .await
        .context("serving gRPC")
}

/// A port on the loopback interface, in PLUGIN_MIN_PORT to PLUGIN_MAX_PORT when they are set
async fn listen() -> Result<TcpListener> {
    let port = |name| env::var(name).ok().and_then(|p| p.parse::<u16>().ok());
    let ports = match (port("PLUGIN_MIN_PORT"), port("PLUGIN_MAX_PORT")) {
        (Some(min), Some(max)) if min <= max => min..=max,
        _ => 0..=0,
    };
    for port in ports {
        if let Ok(listener) = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await {
            return Ok(listener);
        }
    }
    bail!("no free port to listen on")
}

async fn accept(listener: TcpListener, acceptor: Option<TlsAcceptor>, incoming: mpsc::Sender<io::Result<Conn>>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!("accepting a connection failed: {e}");
                tokio::time::sleep(underlay::proto::ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let incoming = incoming.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let conn = match acceptor {
                Some(acceptor) => match acceptor.accept(stream).await {
                    Ok(tls) => Conn::Tls(Box::new(tls)),
                    Err(e) => {
                        debug!("TLS handshake with {peer} failed: {e}");
                        return;
                    }
                },
                None => Conn::Plain(stream),
            };
            let _ = incoming.send(Ok(conn)).await;
        });
    }
}

/// A server certificate for "localhost", made up on the spot as go-plugin makes its own, and the
/// TLS configuration that admits only the client whose certificate Terraform passed us
fn tls(client_pem: &str) -> Result<(ServerConfig, Vec<u8>)> {
    let client = CertificateDer::from_pem_slice(client_pem.as_bytes()).context("reading PLUGIN_CLIENT_CERT")?;

    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "localhost");
    // Terraform trusts this certificate as its own root, as go-plugin's are
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
        rcgen::KeyUsagePurpose::KeyCertSign,
    ];
    params.extended_key_usages =
        vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth, rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let certificate = params.self_signed(&key)?;

    // Not ring: go-plugin's certificates are on P-521, which only aws-lc verifies
    let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(ExactClient { certificate: client, algorithms: crypto.signature_verification_algorithms });
    let mut config = ServerConfig::builder_with_provider(crypto)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )?;
    // gRPC's Go client insists on it
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok((config, certificate.der().to_vec()))
}

/// Accepts exactly one client certificate, the one Terraform passed in the environment. It is
/// self-signed and marked as a CA, which a chain verifier would refuse as a client's own.
#[derive(Debug)]
struct ExactClient {
    certificate: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for ExactClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.certificate.as_ref() {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// go-plugin's request to exit, when Terraform is done with the provider
struct Controller {
    shutdown: Arc<Notify>,
}

#[tonic::async_trait]
impl GrpcController for Controller {
    async fn shutdown(&self, _: tonic::Request<Empty>) -> Result<tonic::Response<Empty>, tonic::Status> {
        debug!("Terraform asked us to exit");
        self.shutdown.notify_one();
        Ok(tonic::Response::new(Empty {}))
    }
}

enum Conn {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Connected for Conn {
    type ConnectInfo = ();

    fn connect_info(&self) -> Self::ConnectInfo {}
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}
