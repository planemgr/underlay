//! The mesh API: one request and one response per TCP connection, over WireGuard.
//!
//! The listener is bound to the WireGuard interface, so a request can only arrive through a
//! tunnel, and the kernel only accepts a packet from a peer's allowed address: the source
//! address *is* the caller's authenticated identity.
//!
//! Calls are bound to it too: the tunnel is also all that vouches for the node answering one.
//! The mesh is only routed to the interface while it is up with its address; without that
//! route, an unbound call would leave the host by another one (the default route) in the clear,
//! and take whatever answers there for a member.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, info, warn};

use underlay::proto::{ACCEPT_BACKOFF, ApiRequest, ApiResponse, IO_TIMEOUT, read_json, write_json};

use crate::net::{self, InterfaceName};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// The mesh API listener. The kernel binds a socket to an interface by index, and an interface
/// deleted and created again gets a new one, so a listener left on the old index would refuse
/// every connection: [`Server::follow_interface`] binds it to the new one.
pub struct Server<F> {
    addr: SocketAddr,
    interface: InterfaceName,
    handler: Arc<F>,
    /// The index the listener is bound to
    index: NonZeroU32,
    accepting: JoinHandle<()>,
}

impl<F> Server<F>
where
    F: Fn(ApiRequest, IpAddr) -> ApiResponse + Send + Sync + 'static,
{
    /// Serves on `addr`, through `interface` only, which has to exist
    pub fn start(addr: SocketAddr, interface: InterfaceName, handler: F) -> Result<Self> {
        let index = net::index(&interface).with_context(|| format!("binding the mesh API to {interface}"))?;
        let handler = Arc::new(handler);
        let listener = bind(addr, &interface, index)?;
        let accepting = tokio::spawn(serve(listener, handler.clone()));
        Ok(Self { addr, interface, handler, index, accepting })
    }

    /// Binds the listener again if the interface was deleted and created again since it was bound
    pub fn follow_interface(&mut self) -> Result<()> {
        // Gone: nothing to bind to until reconcile creates it again
        let Ok(index) = net::index(&self.interface) else {
            return Ok(());
        };
        if index == self.index {
            return Ok(());
        }
        // The old listener keeps the port until its task stops, but on another interface index,
        // which the kernel lets the two share
        let listener = bind(self.addr, &self.interface, index)?;
        self.accepting.abort();
        self.accepting = tokio::spawn(serve(listener, self.handler.clone()));
        self.index = index;
        info!("interface {} was created again; the mesh API listens on it now", self.interface);
        Ok(())
    }
}

/// Listens on `addr`, accepting connections that came in through the interface at `index` only.
/// Bound by index, not by name, so that `index` is the one the listener has. That takes
/// SO_BINDTOIFINDEX, from Linux 5.0, the oldest kernel underlayd supports.
fn bind(addr: SocketAddr, interface: &InterfaceName, index: NonZeroU32) -> Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    match addr {
        SocketAddr::V4(_) => socket.bind_device_by_index_v4(Some(index)),
        SocketAddr::V6(_) => socket.bind_device_by_index_v6(Some(index)),
    }
    .with_context(|| format!("binding to device {interface}"))?;
    socket.bind(&addr.into()).with_context(|| format!("binding the mesh API to {addr}"))?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from_std(socket.into())?)
}

async fn serve<F>(listener: TcpListener, handler: Arc<F>)
where
    F: Fn(ApiRequest, IpAddr) -> ApiResponse + Send + Sync + 'static,
{
    loop {
        let (mut stream, peer) = match listener.accept().await {
            Ok(conn) => conn,
            Err(e) => {
                warn!("mesh API accept failed: {e}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let handler = handler.clone();
        tokio::spawn(async move {
            let result = timeout(IO_TIMEOUT, async {
                let request: ApiRequest = read_json(&mut stream).await?;
                let response = handler(request, peer.ip());
                write_json(&mut stream, &response).await
            })
            .await;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(e)) => debug!("mesh API request from {peer} failed: {e:#}"),
                Err(_) => debug!("mesh API request from {peer} timed out"),
            }
        });
    }
}

/// Sends `request` to the mesh API at `addr` through `interface`, and no other way
pub async fn call(addr: SocketAddr, interface: InterfaceName, request: &ApiRequest) -> Result<ApiResponse> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }?;
    // By name, so each call takes the interface as it is now: one created again has a new index
    socket
        .bind_device(Some(interface.as_str().as_bytes()))
        .with_context(|| format!("binding to device {interface}"))?;
    // Over a live tunnel a connection is up in a round trip; a peer that's down shouldn't hold
    // up trying the next one for the whole request timeout
    let mut stream = timeout(CONNECT_TIMEOUT, socket.connect(addr))
        .await
        .with_context(|| format!("connecting to {addr} timed out"))?
        .with_context(|| format!("connecting to {addr}"))?;
    timeout(IO_TIMEOUT, async {
        write_json(&mut stream, request).await?;
        read_json(&mut stream).await
    })
    .await
    .with_context(|| format!("request to {addr} timed out"))?
}
