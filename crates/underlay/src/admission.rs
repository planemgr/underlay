//! Admission: how a node that isn't a WireGuard peer yet becomes one.
//!
//! One Noise `XKpsk0` handshake over TCP carries the request, then one transport message the
//! answer:
//!
//! - **X**: the joining node's static key is the WireGuard key it asks to register, sent in the
//!   third message, so it proves it holds that key. The request rides in that message too, which
//!   depends on the admitting node's fresh ephemeral key: a recorded request can't be replayed
//!   (say, to switch a name back to an old key once the cooldown passed);
//! - **K**: it knows the admitting node's static key (its WireGuard key, from the cluster
//!   record or the roster), so it can't be answered by an impostor;
//! - **psk0**: the admission key derived from the join token, so nodes only answer token
//!   holders, and only after checking it on the first message.
//!
//! The same handshake carries queries from token holders that don't join (the Terraform
//! provider reading the roster). Such a client's static key is a throwaway: it registers
//! nothing, so it has nothing to prove. K and psk0 hold as for admission. An answer can be
//! larger than one Noise message, so it comes in chunks, ended by an empty one (see `write_chunked`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::proto::{
    ACCEPT_BACKOFF, AdmissionMessage, AdmissionRequest, AdmissionResponse, IO_TIMEOUT, MAX_FRAME, Query, QueryResponse,
    read_frame, write_frame,
};
use crate::token::JoinToken;

const NOISE_PARAMS: &str = "Noise_XKpsk0_25519_ChaChaPoly_BLAKE2s";
const NOISE_MAX: usize = 65535;
/// The most plaintext one Noise message holds: the rest is the AEAD tag
const CHUNK: usize = NOISE_MAX - 16;
const MAX_CONCURRENT: usize = 64;
/// Sources the rate limit keeps track of; idle ones are forgotten first
const MAX_SOURCES: usize = 4096;

fn prologue(token: &JoinToken) -> Vec<u8> {
    let mut p = b"underlay admission v3".to_vec();
    p.extend_from_slice(token.cluster_key().as_bytes());
    p
}

/// Asks the node listening at `addr` (with WireGuard key `node_key`) to admit us. `private_key`
/// is our WireGuard key, the one `req` registers.
pub async fn request(
    addr: SocketAddr,
    node_key: [u8; 32],
    private_key: &[u8; 32],
    token: &JoinToken,
    req: &AdmissionRequest,
) -> Result<AdmissionResponse> {
    timeout(IO_TIMEOUT, async {
        let payload = serde_json::to_vec(&AdmissionMessage::Admission(req.clone()))?;
        let (mut stream, mut transport) = initiate(addr, node_key, private_key, token, &payload).await?;
        let mut buf = vec![0u8; NOISE_MAX];
        let reply = read_frame(&mut stream, NOISE_MAX).await.context("the node closed the connection")?;
        let n = transport.read_message(&reply, &mut buf).map_err(|_| anyhow!("the answer doesn't authenticate"))?;
        serde_json::from_slice(&buf[..n]).context("malformed admission answer")
    })
    .await
    .context("admission timed out")?
}

/// Asks the node listening at `addr` (with WireGuard key `node_key`) a question, without joining
pub async fn query(addr: SocketAddr, node_key: [u8; 32], token: &JoinToken, query: Query) -> Result<QueryResponse> {
    timeout(IO_TIMEOUT, async {
        let throwaway = snow::Builder::new(NOISE_PARAMS.parse()?).generate_keypair()?;
        let private_key: [u8; 32] = throwaway.private.as_slice().try_into().context("a 32-byte key")?;
        let payload = serde_json::to_vec(&AdmissionMessage::Query(query))?;
        let (mut stream, mut transport) = initiate(addr, node_key, &private_key, token, &payload).await?;
        let answer = read_chunked(&mut stream, &mut transport).await?;
        serde_json::from_slice(&answer).context("malformed answer")
    })
    .await
    .context("the query timed out")?
}

/// Connects to `addr` and runs the handshake with `payload` in its third message
async fn initiate(
    addr: SocketAddr,
    node_key: [u8; 32],
    private_key: &[u8; 32],
    token: &JoinToken,
    payload: &[u8],
) -> Result<(TcpStream, snow::TransportState)> {
    let mut stream = TcpStream::connect(addr).await.with_context(|| format!("connecting to {addr}"))?;
    let psk = token.admission_psk();
    let prologue = prologue(token);
    let mut hs = snow::Builder::new(NOISE_PARAMS.parse()?)
        .prologue(&prologue)?
        .psk(0, &psk)?
        .local_private_key(private_key)?
        .remote_public_key(&node_key)?
        .build_initiator()?;

    let mut buf = vec![0u8; NOISE_MAX];
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(&mut stream, &buf[..n]).await?;

    let msg = read_frame(&mut stream, NOISE_MAX).await.context("the node closed the connection")?;
    hs.read_message(&msg, &mut buf).map_err(|_| anyhow!("the node doesn't authenticate (wrong key or join token?)"))?;
    let n = hs.write_message(payload, &mut buf)?;
    write_frame(&mut stream, &buf[..n]).await?;
    Ok((stream, hs.into_transport_mode()?))
}

/// Writes `bytes` as Noise messages of up to `CHUNK` bytes, then an empty one. The nonces make
/// the chunks arrive in order or not at all, and the empty one shows nothing was cut off.
async fn write_chunked(stream: &mut TcpStream, transport: &mut snow::TransportState, bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= MAX_FRAME, "answer of {} bytes is too large", bytes.len());
    let mut buf = vec![0u8; NOISE_MAX];
    for chunk in bytes.chunks(CHUNK).chain([&[][..]]) {
        let n = transport.write_message(chunk, &mut buf)?;
        write_frame(stream, &buf[..n]).await?;
    }
    Ok(())
}

async fn read_chunked(stream: &mut TcpStream, transport: &mut snow::TransportState) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; NOISE_MAX];
    let mut out = Vec::new();
    loop {
        let msg = read_frame(stream, NOISE_MAX).await.context("the node closed the connection")?;
        let n = transport.read_message(&msg, &mut buf).map_err(|_| anyhow!("the answer doesn't authenticate"))?;
        if n == 0 {
            return Ok(out);
        }
        ensure!(out.len() + n <= MAX_FRAME, "the answer is too large");
        out.extend_from_slice(&buf[..n]);
    }
}

/// What a member answers on its admission port
pub trait Handler: Send + Sync + 'static {
    fn admit(&self, req: AdmissionRequest, from: SocketAddr) -> AdmissionResponse;
    fn query(&self, query: Query, from: SocketAddr) -> QueryResponse;
}

/// Answers admission requests and queries on `listener` with `handler`, taking at most
/// `per_minute` connections a minute from each source (in bursts of up to as many)
pub async fn serve<H: Handler>(
    listener: TcpListener,
    private_key: [u8; 32],
    token: JoinToken,
    per_minute: u32,
    handler: Arc<H>,
) {
    let limit = Arc::new(Semaphore::new(MAX_CONCURRENT));
    let mut rate = RateLimit::new(per_minute);
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!("admission accept failed: {e}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        // Before the handshake, so it holds against sources without the token too
        if !rate.allow(peer.ip(), Instant::now()) {
            debug!("dropping admission from {peer}: rate limited");
            continue;
        }
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            debug!("dropping admission from {peer}: too many in flight");
            continue;
        };
        let handler = handler.clone();
        let token = token.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match timeout(IO_TIMEOUT, handle(stream, peer, private_key, &token, &*handler)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => debug!("admission from {peer} failed: {e:#}"),
                Err(_) => debug!("admission from {peer} timed out"),
            }
        });
    }
}

/// A token bucket per source address. IPv6 sources count per /64, the usual size of one
/// host's or site's allocation.
struct RateLimit {
    burst: f64,
    /// Time to earn one connection back
    interval: Duration,
    sources: HashMap<IpAddr, (f64, Instant)>,
}

impl RateLimit {
    fn new(per_minute: u32) -> Self {
        let per_minute = per_minute.max(1);
        Self { burst: per_minute as f64, interval: Duration::from_secs(60) / per_minute, sources: HashMap::new() }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let source = match ip.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(v6.to_bits() & !((1u128 << 64) - 1))),
            v4 => v4,
        };
        if !self.sources.contains_key(&source) && self.sources.len() >= MAX_SOURCES {
            // Forget the sources whose bucket refilled: they are where a new one would start
            let full = self.interval.mul_f64(self.burst);
            self.sources.retain(|_, (_, last)| now.duration_since(*last) < full);
            if self.sources.len() >= MAX_SOURCES {
                return false;
            }
        }
        let (tokens, last) = self.sources.entry(source).or_insert((self.burst, now));
        *tokens = (*tokens + now.duration_since(*last).div_duration_f64(self.interval)).min(self.burst);
        *last = now;
        if *tokens < 1.0 {
            return false;
        }
        *tokens -= 1.0;
        true
    }
}

async fn handle<H: Handler>(
    mut stream: TcpStream,
    peer: SocketAddr,
    private_key: [u8; 32],
    token: &JoinToken,
    handler: &H,
) -> Result<()> {
    let psk = token.admission_psk();
    let prologue = prologue(token);
    let mut hs = snow::Builder::new(NOISE_PARAMS.parse()?)
        .prologue(&prologue)?
        .psk(0, &psk)?
        .local_private_key(&private_key)?
        .build_responder()?;

    let msg = read_frame(&mut stream, NOISE_MAX).await?;
    let mut buf = vec![0u8; NOISE_MAX];
    // Fails unless the sender holds the join token
    hs.read_message(&msg, &mut buf).map_err(|_| anyhow!("handshake doesn't authenticate"))?;
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(&mut stream, &buf[..n]).await?;

    // Bound to our fresh ephemeral key, so it can't be a replay
    let msg = read_frame(&mut stream, NOISE_MAX).await?;
    let n = hs.read_message(&msg, &mut buf).map_err(|_| anyhow!("handshake doesn't authenticate"))?;
    let message: AdmissionMessage = serde_json::from_slice(&buf[..n]).context("malformed admission request")?;
    match message {
        AdmissionMessage::Admission(req) => {
            ensure!(
                hs.get_remote_static() == Some(&req.wg_key.0[..]),
                "{:?} asks to register a WireGuard key it didn't prove it holds",
                req.name
            );
            let response = handler.admit(req, peer);
            let mut transport = hs.into_transport_mode()?;
            let n = transport.write_message(&serde_json::to_vec(&response)?, &mut buf)?;
            write_frame(&mut stream, &buf[..n]).await
        }
        AdmissionMessage::Query(query) => {
            let response = handler.query(query, peer);
            let mut transport = hs.into_transport_mode()?;
            write_chunked(&mut stream, &mut transport, &serde_json::to_vec(&response)?).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::PubKey;

    fn token() -> JoinToken {
        crate::token::test_token()
    }

    fn keypair() -> ([u8; 32], [u8; 32]) {
        let private = crate::util::PrivateKey::generate();
        (private.0, private.public().0)
    }

    /// Refuses everyone with their name as the reason; answers queries with `members` members
    struct Echo {
        members: usize,
    }

    impl Handler for Echo {
        fn admit(&self, req: AdmissionRequest, _: SocketAddr) -> AdmissionResponse {
            AdmissionResponse::Refused { reason: req.name }
        }

        fn query(&self, _: Query, _: SocketAddr) -> QueryResponse {
            let mut roster = crate::roster::Roster::default();
            for i in 0..self.members {
                let claim = crate::roster::Claim {
                    name: &format!("node-{i}"),
                    wg_key: PubKey([i as u8; 32]),
                    endpoints: vec!["203.0.113.1:51820".parse().unwrap(); 8],
                    hint: None,
                };
                roster.admit(claim, "100.64.0.0/10".parse().unwrap(), 1_000, Duration::ZERO).unwrap();
            }
            QueryResponse::Roster { members: roster.to_vec() }
        }
    }

    async fn start(token: JoinToken, private: [u8; 32]) -> SocketAddr {
        start_with(token, private, 0).await
    }

    async fn start_with(token: JoinToken, private: [u8; 32], members: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, private, token, 60, Arc::new(Echo { members })));
        addr
    }

    fn req(wg_key: [u8; 32]) -> AdmissionRequest {
        AdmissionRequest { name: "w-0".into(), wg_key: PubKey(wg_key), endpoints: vec![], hint: None }
    }

    #[test]
    fn rate_limit() {
        let mut rate = RateLimit::new(3);
        let t = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        // A burst of three, then one every 20 seconds
        assert!((0..3).all(|_| rate.allow(a, t)));
        assert!(!rate.allow(a, t));
        assert!(!rate.allow(a, t + Duration::from_secs(19)));
        assert!(rate.allow(a, t + Duration::from_secs(20)));
        // Other sources have their own budget
        assert!(rate.allow("192.0.2.2".parse().unwrap(), t));
        // The same address over IPv6 (the dual-stack listener) shares the budget
        assert!(!rate.allow("::ffff:192.0.2.1".parse().unwrap(), t + Duration::from_secs(20)));
        // One /64 shares one budget
        assert!((0..3).all(|i| rate.allow(format!("2001:db8::{i}").parse().unwrap(), t)));
        assert!(!rate.allow("2001:db8::ffff".parse().unwrap(), t));
        assert!(rate.allow("2001:db8:0:1::".parse().unwrap(), t));
    }

    #[test]
    fn rate_limit_forgets_idle_sources() {
        let mut rate = RateLimit::new(60);
        let t = Instant::now();
        for i in 0..MAX_SOURCES as u32 {
            assert!(rate.allow(IpAddr::from(i.to_be_bytes()), t));
        }
        // Full while every source is still refilling
        assert!(!rate.allow("192.0.2.1".parse().unwrap(), t + Duration::from_secs(30)));
        assert!(rate.allow("192.0.2.1".parse().unwrap(), t + Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn round_trip() {
        let token = token();
        let (private, public) = keypair();
        let (mine, my_key) = keypair();
        let addr = start(token.clone(), private).await;
        match request(addr, public, &mine, &token, &req(my_key)).await.unwrap() {
            AdmissionResponse::Refused { reason } => assert_eq!(reason, "w-0"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn wrong_token_or_key_fails() {
        let token = token();
        let other_token = self::token();
        let (private, public) = keypair();
        let (mine, my_key) = keypair();
        let addr = start(token.clone(), private).await;
        assert!(request(addr, public, &mine, &other_token, &req(my_key)).await.is_err());
        let (_, impostor) = keypair();
        assert!(request(addr, impostor, &mine, &token, &req(my_key)).await.is_err());
    }

    #[tokio::test]
    async fn registering_a_key_we_dont_hold_fails() {
        let token = token();
        let (private, public) = keypair();
        let (mine, _) = keypair();
        let (_, someone_elses) = keypair();
        let addr = start(token.clone(), private).await;
        assert!(request(addr, public, &mine, &token, &req(someone_elses)).await.is_err());
    }

    #[tokio::test]
    async fn query_round_trip() {
        let token = token();
        let (private, public) = keypair();
        // Far more than one Noise message holds
        let addr = start_with(token.clone(), private, 1000).await;
        match query(addr, public, &token, Query::Roster).await.unwrap() {
            QueryResponse::Roster { members } => {
                assert_eq!(members.len(), 1000);
                assert!(serde_json::to_vec(&members).unwrap().len() > 4 * CHUNK);
            }
            other => panic!("{other:?}"),
        }
        // Only token holders get an answer, and only from the node they meant to ask
        assert!(query(addr, public, &self::token(), Query::Roster).await.is_err());
        let (_, impostor) = keypair();
        assert!(query(addr, impostor, &token, Query::Roster).await.is_err());
    }

    /// Replays a recorded admission against a fresh connection: the request no longer
    /// decrypts, because it was bound to the first connection's ephemeral key
    #[tokio::test]
    async fn recorded_request_cant_be_replayed() {
        let token = token();
        let (private, public) = keypair();
        let (mine, my_key) = keypair();
        let addr = start(token.clone(), private).await;
        let mut buf = vec![0u8; NOISE_MAX];

        let mut hs = snow::Builder::new(NOISE_PARAMS.parse().unwrap())
            .prologue(&prologue(&token))
            .unwrap()
            .psk(0, &token.admission_psk())
            .unwrap()
            .local_private_key(&mine)
            .unwrap()
            .remote_public_key(&public)
            .unwrap()
            .build_initiator()
            .unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let n = hs.write_message(&[], &mut buf).unwrap();
        let first = buf[..n].to_vec();
        write_frame(&mut stream, &first).await.unwrap();
        let msg = read_frame(&mut stream, NOISE_MAX).await.unwrap();
        hs.read_message(&msg, &mut buf).unwrap();
        let n = hs.write_message(&serde_json::to_vec(&req(my_key)).unwrap(), &mut buf).unwrap();
        let third = buf[..n].to_vec();
        write_frame(&mut stream, &third).await.unwrap();
        assert!(read_frame(&mut stream, NOISE_MAX).await.is_ok());

        let mut stream = TcpStream::connect(addr).await.unwrap();
        write_frame(&mut stream, &first).await.unwrap();
        read_frame(&mut stream, NOISE_MAX).await.unwrap();
        write_frame(&mut stream, &third).await.unwrap();
        assert!(read_frame(&mut stream, NOISE_MAX).await.is_err(), "the replayed request was answered");
    }
}
