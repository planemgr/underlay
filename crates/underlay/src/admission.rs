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

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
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
/// The handshake's first message: the joining side's ephemeral key and the tag of an empty payload
const FIRST_MESSAGE: usize = 32 + 16;
/// Connections answered at once, out of those that completed the handshake
const MAX_CONCURRENT: usize = 64;
/// Connections still in the handshake (see [`Pending`]). Well inside the 1024 file descriptors
/// systemd gives a service by default, with the rest of what a node opens.
const MAX_PENDING: usize = 256;
/// The time to complete the handshake. A token holder sends each message as soon as it can, so
/// its third arrives about a round trip after the node accepted the connection.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// Buckets the rate limit keeps track of
const MAX_SOURCES: usize = 4096;
/// An IPv6 /48 may open as many connections as this many sources, all its /64s together
const SITE_SOURCES: u32 = 8;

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
/// `per_minute` connections a minute from each source (in bursts of up to as many). Only
/// connections that completed the handshake, and so hold the token, get one of the slots it
/// answers in; until then a connection is one of the [`Pending`] ones, for up to
/// `HANDSHAKE_TIMEOUT`, so sources without the token can't keep token holders out.
pub async fn serve<H: Handler>(
    listener: TcpListener,
    private_key: [u8; 32],
    token: JoinToken,
    per_minute: u32,
    handler: Arc<H>,
) {
    serve_with(listener, private_key, token, per_minute, MAX_CONCURRENT, MAX_PENDING, handler).await
}

/// [`serve`], answering up to `max_concurrent` connections at once, with up to `max_pending`
/// more in the handshake
async fn serve_with<H: Handler>(
    listener: TcpListener,
    private_key: [u8; 32],
    token: JoinToken,
    per_minute: u32,
    max_concurrent: usize,
    max_pending: usize,
    handler: Arc<H>,
) {
    let slots = Arc::new(Semaphore::new(max_concurrent));
    let mut pending = Pending::new(max_pending);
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
        let evicted = pending.add();
        let handler = handler.clone();
        let token = token.clone();
        let slots = slots.clone();
        tokio::spawn(async move {
            match timeout(IO_TIMEOUT, handle(stream, peer, private_key, &token, &*handler, evicted, slots)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => debug!("admission from {peer} failed: {e:#}"),
                Err(_) => debug!("admission from {peer} timed out"),
            }
        });
    }
}

/// The connections still in the handshake, oldest first. When there are too many, a new one
/// takes the oldest one's place instead of being turned away: a token holder completes the
/// handshake about a round trip after it connects, so it is never the oldest for long, while
/// turning new ones away would let anyone who keeps enough connections open lock everyone out.
struct Pending {
    max: usize,
    /// Dropping one tells its connection to give up. A connection drops the other end when it
    /// completes the handshake or gives up, which frees its place.
    waiting: VecDeque<oneshot::Sender<()>>,
}

impl Pending {
    fn new(max: usize) -> Self {
        Self { max, waiting: VecDeque::new() }
    }

    /// Makes a place for a new connection, which is to give up once what this returns completes
    fn add(&mut self) -> oneshot::Receiver<()> {
        if self.waiting.len() >= self.max {
            self.waiting.retain(|w| !w.is_closed());
            if self.waiting.len() >= self.max {
                self.waiting.pop_front();
            }
        }
        let (tx, rx) = oneshot::channel();
        self.waiting.push_back(tx);
        rx
    }
}

/// Token buckets that limit the connections each source opens. A source is an IPv4 address or
/// an IPv6 /64, the usual size of one host's or site's allocation. A /64 also counts against
/// its /48, which has `SITE_SOURCES` times the budget, so one allocation isn't 65,536 sources.
struct RateLimit {
    per_minute: u32,
    buckets: HashMap<Bucket, (f64, Instant)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Bucket {
    V4(Ipv4Addr),
    /// An IPv6 /64, by its prefix
    Host(u64),
    /// An IPv6 /48, by its prefix
    Site(u64),
}

impl Bucket {
    /// Connections a minute, which is also the burst
    fn budget(self, per_minute: u32) -> f64 {
        match self {
            Bucket::Site(_) => f64::from(per_minute) * f64::from(SITE_SOURCES),
            Bucket::V4(_) | Bucket::Host(_) => f64::from(per_minute),
        }
    }
}

impl RateLimit {
    fn new(per_minute: u32) -> Self {
        Self { per_minute: per_minute.max(1), buckets: HashMap::new() }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.take(&[Bucket::V4(v4)], now),
            IpAddr::V6(v6) => {
                let bits = v6.to_bits();
                // The /48 first, so a connection it refuses doesn't put its /64 in the table
                self.take(&[Bucket::Site((bits >> 80) as u64), Bucket::Host((bits >> 64) as u64)], now)
            }
        }
    }

    /// Takes a token from each of `buckets` if each has one
    fn take(&mut self, buckets: &[Bucket], now: Instant) -> bool {
        for &bucket in buckets {
            if self.refill(bucket, now) < 1.0 {
                return false;
            }
        }
        for bucket in buckets {
            if let Some((tokens, _)) = self.buckets.get_mut(bucket) {
                *tokens -= 1.0;
            }
        }
        true
    }

    /// Brings `bucket` up to `now`, making room for it if it is new, and returns its tokens
    fn refill(&mut self, bucket: Bucket, now: Instant) -> f64 {
        if !self.buckets.contains_key(&bucket) && self.buckets.len() >= MAX_SOURCES {
            self.make_room(now);
        }
        let budget = bucket.budget(self.per_minute);
        let (tokens, last) = self.buckets.entry(bucket).or_insert((budget, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * budget / 60.0).min(budget);
        *last = now;
        *tokens
    }

    /// Makes room in the full table: forgets the buckets that refilled, which are where a new one
    /// would start, then, if that freed too little, the ones used longest ago. Those start over
    /// with a full budget, which takes thousands of addresses to bring about, and someone who has
    /// those has no need of it; turning new sources away instead would let them lock out every
    /// node that hasn't connected yet. An eighth goes at once, so a flood of new sources goes
    /// through the table once per 512 of them, not once each.
    fn make_room(&mut self, now: Instant) {
        // Empty to full takes a minute: the budget is per minute, the burst as large
        self.buckets.retain(|_, (_, last)| now.duration_since(*last) < Duration::from_secs(60));
        let excess = (self.buckets.len() + MAX_SOURCES / 8).saturating_sub(MAX_SOURCES);
        if excess > 0 {
            let mut by_age: Vec<(Instant, Bucket)> = self.buckets.iter().map(|(b, (_, last))| (*last, *b)).collect();
            by_age.select_nth_unstable_by_key(excess - 1, |(last, _)| *last);
            for (_, bucket) in &by_age[..excess] {
                self.buckets.remove(bucket);
            }
        }
    }
}

async fn handle<H: Handler>(
    mut stream: TcpStream,
    peer: SocketAddr,
    private_key: [u8; 32],
    token: &JoinToken,
    handler: &H,
    mut evicted: oneshot::Receiver<()>,
    slots: Arc<Semaphore>,
) -> Result<()> {
    let (hs, message) = tokio::select! {
        done = timeout(HANDSHAKE_TIMEOUT, handshake(&mut stream, private_key, token)) => {
            done.context("the handshake timed out")??
        }
        _ = &mut evicted => bail!("dropped for a newer connection: too many in the handshake"),
    };
    // A token holder: from its place among the pending ones to one of the slots
    drop(evicted);
    let _slot = slots.acquire_owned().await?;
    match message {
        AdmissionMessage::Admission(req) => {
            ensure!(
                hs.get_remote_static() == Some(&req.wg_key.0[..]),
                "{:?} asks to register a WireGuard key it didn't prove it holds",
                req.name
            );
            let response = handler.admit(req, peer);
            let mut transport = hs.into_transport_mode()?;
            let mut buf = vec![0u8; NOISE_MAX];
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

/// The node's side of the handshake, up to the request in its third message
async fn handshake(
    stream: &mut TcpStream,
    private_key: [u8; 32],
    token: &JoinToken,
) -> Result<(snow::HandshakeState, AdmissionMessage)> {
    let psk = token.admission_psk();
    let prologue = prologue(token);
    let mut hs = snow::Builder::new(NOISE_PARAMS.parse()?)
        .prologue(&prologue)?
        .psk(0, &psk)?
        .local_private_key(&private_key)?
        .build_responder()?;

    let msg = read_frame(stream, FIRST_MESSAGE).await?;
    let mut buf = vec![0u8; NOISE_MAX];
    // Fails unless the sender holds the join token, or replays the first message of one who does
    hs.read_message(&msg, &mut buf).map_err(|_| anyhow!("handshake doesn't authenticate"))?;
    let n = hs.write_message(&[], &mut buf)?;
    write_frame(stream, &buf[..n]).await?;

    // Bound to our fresh ephemeral key, so it can't be a replay
    let msg = read_frame(stream, NOISE_MAX).await?;
    let n = hs.read_message(&msg, &mut buf).map_err(|_| anyhow!("handshake doesn't authenticate"))?;
    Ok((hs, AdmissionMessage::from_slice(&buf[..n])?))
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

    /// A token holder's side of the handshake with the node whose key is `node_key`
    fn initiator(token: &JoinToken, private: &[u8; 32], node_key: &[u8; 32]) -> snow::HandshakeState {
        snow::Builder::new(NOISE_PARAMS.parse().unwrap())
            .prologue(&prologue(token))
            .unwrap()
            .psk(0, &token.admission_psk())
            .unwrap()
            .local_private_key(private)
            .unwrap()
            .remote_public_key(node_key)
            .unwrap()
            .build_initiator()
            .unwrap()
    }

    /// Whether the node closes `stream` within `limit`
    async fn closed_within(stream: &mut TcpStream, limit: Duration) -> bool {
        use tokio::io::AsyncReadExt;
        matches!(timeout(limit, stream.read(&mut [0u8; 1])).await, Ok(Ok(0) | Err(_)))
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
    fn rate_limit_counts_an_ipv6_site_once() {
        let mut rate = RateLimit::new(1);
        let t = Instant::now();
        // Each /64 of a /48 has a budget of its own, and together they have SITE_SOURCES times one
        let hosts = (0..100u32).map(|i| format!("2001:db8:0:{i:x}::1").parse::<IpAddr>().unwrap());
        assert_eq!(hosts.filter(|&ip| rate.allow(ip, t)).count(), SITE_SOURCES as usize);
        // The ones it refused took no place in the table
        assert_eq!(rate.buckets.len(), 1 + SITE_SOURCES as usize);
        // Another /48 has its own
        assert!(rate.allow("2001:db8:1::1".parse().unwrap(), t));
    }

    #[test]
    fn rate_limit_forgets_refilled_sources_first() {
        let mut rate = RateLimit::new(1);
        let t = Instant::now();
        let source = |i: u32| IpAddr::from(i.to_be_bytes());
        let half = MAX_SOURCES as u32 / 2;
        for i in 0..MAX_SOURCES as u32 {
            assert!(rate.allow(source(i), if i < half { t } else { t + Duration::from_secs(30) }));
        }
        // A minute on, the first half's buckets are full again: forgetting them makes room
        let later = t + Duration::from_secs(60);
        assert!(rate.allow("192.0.2.1".parse().unwrap(), later));
        assert_eq!(rate.buckets.len(), half as usize + 1);
        assert!(!rate.allow(source(half), later));
    }

    #[test]
    fn rate_limit_makes_room_for_new_sources() {
        let mut rate = RateLimit::new(1);
        let t = Instant::now();
        let source = |i: u32| IpAddr::from(i.to_be_bytes());
        // A full table, every source having spent its one connection a minute
        for i in 0..MAX_SOURCES as u32 {
            assert!(rate.allow(source(i), t + Duration::from_millis(i.into())));
        }
        // A new source still gets in, in place of the ones used longest ago, which start over ...
        let later = t + Duration::from_secs(30);
        assert!(rate.allow("192.0.2.1".parse().unwrap(), later));
        assert!(rate.allow(source(0), later));
        // ... while the others keep what they spent
        assert!(!rate.allow(source(MAX_SOURCES as u32 - 1), later));
        assert!(rate.buckets.len() <= MAX_SOURCES);
    }

    #[test]
    fn a_new_connection_takes_the_oldest_pending_ones_place() {
        use tokio::sync::oneshot::error::TryRecvError::{Closed, Empty};
        let mut pending = Pending::new(2);
        let mut first = pending.add();
        let done = pending.add();
        // One that completed the handshake frees its place
        drop(done);
        let mut third = pending.add();
        assert_eq!(first.try_recv(), Err(Empty));
        // Full: the next one takes the oldest one's place
        let mut fourth = pending.add();
        assert_eq!(first.try_recv(), Err(Closed));
        assert_eq!(third.try_recv(), Err(Empty));
        assert_eq!(fourth.try_recv(), Err(Empty));
    }

    #[test]
    fn first_message_size() {
        let (_, public) = keypair();
        let (mine, _) = keypair();
        let mut buf = vec![0u8; NOISE_MAX];
        let n = initiator(&token(), &mine, &public).write_message(&[], &mut buf).unwrap();
        assert_eq!(n, FIRST_MESSAGE);
    }

    /// Connections stalled in the handshake don't keep token holders out, or even waiting for
    /// them to time out, though they replayed a token holder's first message, which the node
    /// can't tell from a real one. They get none of the slots, and once they fill the pending
    /// places, a new one takes the oldest one's place.
    #[tokio::test]
    async fn stalled_handshakes_dont_keep_token_holders_out() {
        let token = token();
        let (private, public) = keypair();
        let (mine, my_key) = keypair();
        let mut buf = vec![0u8; NOISE_MAX];
        let n = initiator(&token, &mine, &public).write_message(&[], &mut buf).unwrap();
        let first = buf[..n].to_vec();

        // Twice as many as the slots, then twice as many as the pending places too
        for (max_concurrent, max_pending) in [(4, 16), (4, 4)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handler = Arc::new(Echo { members: 0 });
            tokio::spawn(serve_with(listener, private, token.clone(), 60, max_concurrent, max_pending, handler));
            let mut stalled = Vec::new();
            for _ in 0..8 {
                let mut stream = TcpStream::connect(addr).await.unwrap();
                write_frame(&mut stream, &first).await.unwrap();
                stalled.push(stream);
            }
            let soon = HANDSHAKE_TIMEOUT / 2;
            let answered = timeout(soon, request(addr, public, &mine, &token, &req(my_key))).await;
            assert!(matches!(answered, Ok(Ok(_))), "{max_pending} pending places: {answered:?}");
            let answered = timeout(soon, query(addr, public, &token, Query::Roster)).await;
            assert!(matches!(answered, Ok(Ok(_))), "{max_pending} pending places: {answered:?}");
        }
    }

    /// A connection that doesn't complete the handshake in time is closed long before
    /// IO_TIMEOUT, and one that starts with more than a first message at once
    #[tokio::test]
    async fn unfinished_handshakes_are_closed_early() {
        use tokio::io::AsyncWriteExt;
        let (private, _) = keypair();
        let addr = start(token(), private).await;
        let mut oversized = TcpStream::connect(addr).await.unwrap();
        oversized.write_u32(FIRST_MESSAGE as u32 + 1).await.unwrap();
        assert!(closed_within(&mut oversized, Duration::from_secs(1)).await);
        let mut silent = TcpStream::connect(addr).await.unwrap();
        assert!(closed_within(&mut silent, IO_TIMEOUT / 2).await);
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

        let mut hs = initiator(&token, &mine, &public);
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
