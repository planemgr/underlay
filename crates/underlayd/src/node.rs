//! The daemon. Every node runs the same code:
//!
//! - **join**: get admitted by a node that already is a member, found in the roster we still
//!   hold or in the cluster record. When nobody answers, a node with a public address starts
//!   the cluster itself (seeds it), unless it doesn't publish.
//! - **admit**: answer other nodes' admission requests and push the new member to everyone. A
//!   member asking again is moved if an older node holds its address.
//! - **gossip**: exchange rosters with a random peer every interval, so whatever a push missed
//!   still reaches everyone; heartbeats and endpoint changes travel this way too. A member that
//!   no peer answers, or that an older node holds the address of, asks to be admitted again:
//!   its peers may only accept it at an address it doesn't know of yet.
//! - **record**: keep the cluster record listing a few entry points, and ask entry points we
//!   don't know to admit us, which merges partitions (two seeds, say). A node that doesn't
//!   publish (Kubernetes workers, say) only reads the record, and takes itself out of it.
//! - **reconcile**: keep the WireGuard peers in line with the roster.
//!
//! The daemon keeps no state of its own. The WireGuard interface is left up at exit, and on
//! start the daemon adopts its key and gets the roster back from one of its peers, so a daemon
//! restart doesn't disturb the tunnels. A reboot takes the interface with it: the node rejoins
//! under the same name with a new key and gets the same mesh address back.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use ipnet::IpNet;
use rand::seq::SliceRandom;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use underlay::admission;
use underlay::endpoints::{has_public, is_public};
use underlay::proto::{AdmissionRequest, AdmissionResponse, ApiRequest, ApiResponse, Query, QueryResponse};
use underlay::record::{Discovery, EntryPoint, Sightings, fits};
use underlay::roster::{Claim, Member, Roster};
use underlay::token::JoinToken;
use underlay::util::{PrivateKey, PubKey, now_millis, now_secs};

use crate::net::InterfaceName;
use crate::{api, wg};

/// At most this many local addresses are reported per node
const MAX_ENDPOINTS: usize = 8;
/// Join rounds without an answer before a node with a public address seeds a new cluster,
/// when the record lists entry points (none answering may be our own network's fault)
const SEED_AFTER_ROUNDS: u32 = 3;
/// Peers tried per gossip round
const GOSSIP_TRIES: usize = 3;

pub struct Settings {
    pub name: String,
    pub interface: InterfaceName,
    pub listen_port: u16,
    pub mtu: u32,
    pub token: JoinToken,
    pub admission_port: u16,
    /// Admission connections each source address (IPv6: each /64, and each /48 eight times as
    /// many) may open a minute
    pub admission_per_minute: u32,
    pub api_port: u16,
    pub dht_bootstrap: Vec<String>,
    /// Addresses to report besides the interfaces' own (a public IP NATed 1:1 to the node)
    pub advertise: Vec<IpAddr>,
    /// Whether the node may list itself in the cluster record, and so start a cluster
    pub publish: bool,
    pub timings: Timings,
}

pub struct Timings {
    /// How often a node exchanges rosters with a random peer
    pub gossip: Duration,
    /// How often a node reads the cluster record
    pub record: Duration,
    /// Entry points not refreshed for this long are dropped from the record; each refreshes
    /// its own entry every third of it
    pub entry_ttl: Duration,
    /// How often peers and endpoints are reconciled
    pub tick: Duration,
    /// How long a peer gets on one endpoint before the next one is tried
    pub rotate: Duration,
    /// How often a name may change keys (two nodes sharing a name trade it this slowly)
    pub cooldown: Duration,
    /// How long a node may go without a heartbeat before it is removed
    pub expire_after: Duration,
}

struct Node {
    s: Settings,
    private_key: PrivateKey,
    public_key: PubKey,
    discovery: Discovery,
    inner: Mutex<Inner>,
    wake: Notify,
}

struct Inner {
    roster: Roster,
    iface: wg::Interface,
    /// The address last given to the interface; None until the first reconcile sets it up
    address: Option<IpNet>,
}

pub async fn run(s: Settings) -> Result<()> {
    let iface = wg::Interface::new(s.interface, s.timings.rotate);
    // An interface left by an earlier run: keep its key, so its tunnels stay up
    let (private_key, previous_peers) = match iface.existing() {
        Some((key, peers)) => {
            info!("adopting the running interface {} and its {} peers", s.interface, peers.len());
            (key, peers)
        }
        None => (PrivateKey::generate(), vec![]),
    };
    let public_key = private_key.public();
    let discovery = Discovery::new(s.token.clone(), &s.dht_bootstrap)?;
    info!("node {} with key {public_key}, mesh {}", s.name, s.token.mesh_cidr);
    if !s.publish {
        info!("not publishing: this node stays out of the cluster record and joins, and never starts a cluster");
    }

    // The mesh API listener binds to the interface, so it has to exist first
    iface.configure(&private_key, s.listen_port)?;
    let node = Arc::new(Node {
        private_key,
        public_key,
        discovery,
        inner: Mutex::new(Inner { roster: Roster::default(), iface, address: None }),
        wake: Notify::new(),
        s,
    });

    let listener = bind_admission(node.s.admission_port)?;
    tokio::spawn(admission::serve(
        listener,
        node.private_key.0,
        node.s.token.clone(),
        node.s.admission_per_minute,
        node.clone(),
    ));

    let any = match node.s.token.mesh_cidr {
        IpNet::V4(_) => IpAddr::from([0u8; 4]),
        IpNet::V6(_) => IpAddr::from([0u8; 16]),
    };
    let handler = node.clone();
    let mut api = api::Server::start(SocketAddr::new(any, node.s.api_port), node.s.interface, move |req, from| {
        handler.handle_api(req, from)
    })?;

    let n = node.clone();
    tokio::spawn(async move {
        n.recover(&previous_peers).await;
        n.membership_loop().await
    });
    let n = node.clone();
    tokio::spawn(async move { n.record_loop().await });
    let n = node.clone();
    tokio::spawn(async move {
        loop {
            if let Err(e) = n.reconcile() {
                warn!("reconcile failed: {e:#}");
            }
            // Reconcile creates a deleted interface again, under a new index
            if let Err(e) = api.follow_interface() {
                warn!("moving the mesh API to the new interface failed: {e:#}");
            }
            tokio::select! {
                _ = sleep(n.s.timings.tick) => {}
                _ = n.wake.notified() => {}
            }
        }
    });

    shutdown_signal().await;
    info!("stopping; the interface and its peers stay up");
    Ok(())
}

/// Listens on the admission port dual-stack where IPv6 is available, IPv4 only otherwise
fn bind_admission(port: u16) -> Result<TcpListener> {
    match listen(SocketAddr::new(IpAddr::from([0u8; 16]), port)) {
        Ok(l) => Ok(l),
        Err(e) => {
            debug!("no dual-stack admission listener ({e:#}), listening on IPv4 only");
            listen(SocketAddr::new(IpAddr::from([0u8; 4]), port)).context("binding the admission port")
        }
    }
}

fn listen(addr: SocketAddr) -> Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    // Explicitly: with net.ipv6.bindv6only=1 the default leaves IPv4 out
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into()).with_context(|| format!("binding {addr}"))?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from_std(socket.into())?)
}

async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

impl Node {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Our own live entry, if we are a member
    fn me(&self, inner: &Inner) -> Option<Member> {
        inner.roster.get(&self.s.name).filter(|m| !m.removed && m.wg_key == self.public_key).cloned()
    }

    fn is_member(&self) -> bool {
        self.me(&self.lock()).is_some()
    }

    /// This node's addresses with its WireGuard port, advertised ones first
    fn local_endpoints(&self) -> Vec<SocketAddr> {
        let discovered = crate::net::local_addrs(&self.s.interface).unwrap_or_else(|e| {
            warn!("listing local addresses failed: {e}");
            Vec::new()
        });
        endpoints(&self.s.advertise, discovered, self.s.listen_port)
    }

    /// An entry point for the record: a node's public endpoints only
    fn entry_point(&self, name: &str, wg_key: PubKey, endpoints: &[SocketAddr], updated: u64) -> EntryPoint {
        EntryPoint {
            name: name.to_string(),
            wg_key: wg_key.0,
            endpoints: endpoints.iter().filter(|a| is_public(a.ip())).copied().collect(),
            admission_port: self.s.admission_port,
            updated,
        }
    }

    /// Our own entry point, as we list it in the record: with the first public endpoint of each
    /// address family. One is enough to be asked for admission, and more would take room in the
    /// record that other entry points need.
    fn own_entry_point(&self, endpoints: &[SocketAddr]) -> EntryPoint {
        let mut entry = self.entry_point(&self.s.name, self.public_key, endpoints, now_secs());
        entry.endpoints = one_per_family(&entry.endpoints);
        entry
    }

    // Reconcile

    /// Keeps our entry and the interface in line with the roster
    fn reconcile(&self) -> Result<()> {
        let local = self.local_endpoints();
        let self_public = has_public(&local);
        let now = now_millis();
        let mesh = self.s.token.mesh_cidr;

        let mut inner = self.lock();
        if self.me(&inner).is_none() {
            return Ok(());
        }
        let name = self.s.name.clone();
        inner.roster.set_endpoints(&name, local, now);
        // Kept when an older node holds it: a move only reaches our peers through an admission
        let me = self.me(&inner).expect("checked above");

        let address = IpNet::new(me.mesh_ip, mesh.prefix_len())?;
        // Asked of the kernel every time: anything outside the daemon (`ip addr flush`, `ip link
        // set down`, deleting the interface) can take the address or the link away, and the mesh
        // is only routed to the interface while it is up with its address
        let set_up_before = inner.address == Some(address);
        let fault = if set_up_before { inner.iface.fault(address) } else { None };
        if !set_up_before || fault.is_some() {
            if let Some(fault) = fault {
                warn!("interface {} {fault}; setting it up again", self.s.interface);
            }
            inner.iface.configure(&self.private_key, self.s.listen_port)?;
            inner.iface.set_address(address, self.s.mtu)?;
            inner.address = Some(address);
        }

        // Of members contesting an address, only its owner is a peer until the other one moves
        let peers: Vec<Member> = inner
            .roster
            .live()
            .filter(|m| m.name != name && m.wg_key != self.public_key)
            .filter(|m| inner.roster.owner(m.mesh_ip).is_some_and(|o| o.name == m.name))
            .cloned()
            .collect();
        let refs: Vec<&Member> = peers.iter().collect();
        // A deleted interface is set up again on the next tick, as it has no address
        inner.iface.reconcile(&refs, self_public)
    }

    /// Tells every other member about `changed`, in the background
    fn push(&self, changed: Vec<Member>) {
        let targets: Vec<IpAddr> = {
            let inner = self.lock();
            inner
                .roster
                .live()
                .filter(|m| m.name != self.s.name && !changed.iter().any(|c| c.name == m.name))
                .map(|m| m.mesh_ip)
                .collect()
        };
        let (port, interface) = (self.s.api_port, self.s.interface);
        for ip in targets {
            let request = ApiRequest::Sync { members: changed.clone() };
            tokio::spawn(async move {
                if let Err(e) = api::call(SocketAddr::new(ip, port), interface, &request).await {
                    debug!("pushing to {ip} failed: {e:#}");
                }
            });
        }
    }

    /// Merges members `from` sent us, leaving out those stamped too far in the future
    fn merge_received(&self, roster: &mut Roster, members: &[Member], from: IpAddr) -> bool {
        let (changed, deferred) = roster.merge_received(members, now_millis());
        for (name, ahead) in deferred {
            warn!(
                "ignoring {name} from {from} until our clock catches up: stamped {ahead:?} ahead of ours (clock skew?)"
            );
        }
        changed
    }

    fn handle_api(&self, req: ApiRequest, from: IpAddr) -> ApiResponse {
        let ApiRequest::Sync { members } = req;
        let mut inner = self.lock();
        let changed = self.merge_received(&mut inner.roster, &members, from);
        // WireGuard only delivers from a peer's own address, so this is about a stale roster
        if inner.roster.owner(from).is_none() {
            return ApiResponse::Unknown { caller: from };
        }
        let members = inner.roster.to_vec();
        drop(inner);
        if changed {
            self.wake.notify_one();
        }
        ApiResponse::Sync { members }
    }

    // Membership

    /// After a daemon restart: the roster from any peer the interface still has, which makes us
    /// a member again without a new admission
    async fn recover(&self, peers: &[IpAddr]) {
        for ip in peers {
            match self.sync_with(*ip).await {
                Ok(()) if self.is_member() => {
                    info!("recovered the roster from {ip}");
                    return;
                }
                Ok(()) => {}
                Err(e) => debug!("recovering from {ip} failed: {e:#}"),
            }
        }
    }

    /// Joins when we aren't a member, gossips while we are, and asks to be admitted again when
    /// gossip finds our peers may have dropped us
    async fn membership_loop(self: Arc<Self>) {
        loop {
            if !self.is_member() {
                self.join().await;
            }
            if self.gossip().await {
                self.readmit().await;
            }
            sleep(self.s.timings.gossip).await;
        }
    }

    /// Asks to be admitted again while we are a member. The member that admits us moves us if
    /// an older node holds our address, and pushes the move to everyone. We can't announce a
    /// move ourselves: our peers only accept our packets from the address they know us by.
    async fn readmit(&self) {
        let (request, targets, _) = self.admission().await;
        if !self.ask(&targets, &request).await {
            debug!("no member admitted us again; asking again next round");
        }
    }

    /// Admission by any member that answers, retried until it succeeds; seeding the cluster
    /// when nobody answers and we can be reached
    async fn join(&self) {
        let mut backoff = Duration::from_secs(2);
        let mut round = 1;
        // Done once we are a member, whatever the last round returned (a roster exchange can bring us in too)
        while !self.is_member() {
            match self.try_join(round).await {
                Ok(true) => return,
                Ok(false) => debug!("join round {round} failed, retrying in {backoff:?}"),
                Err(e) => warn!("joining failed, retrying in {backoff:?}: {e:#}"),
            }
            round += 1;
            sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    }

    /// One join round. Returns whether we are a member now.
    async fn try_join(&self, round: u32) -> Result<bool> {
        let (request, targets, record_empty) = self.admission().await;
        if self.ask(&targets, &request).await {
            return Ok(true);
        }

        // Seeding lists us as the only entry point: a node that doesn't publish waits for one that does
        let can_seed = self.s.publish && has_public(&request.endpoints);
        if can_seed && (record_empty || round > SEED_AFTER_ROUNDS) {
            self.seed(request).await?;
            return Ok(true);
        }
        if targets.is_empty() && !can_seed {
            let why = if self.s.publish { "without a public address" } else { "not publishing" };
            debug!("no member to join yet, and {why} this node can't start the cluster");
        }
        Ok(false)
    }

    /// What to ask for admission, and whom: members we know of (from before a daemon restart, an
    /// eviction) and the record's entry points, in random order. Also whether the record is
    /// known to be empty.
    async fn admission(&self) -> (AdmissionRequest, Vec<EntryPoint>, bool) {
        let endpoints = self.local_endpoints();
        let (mut targets, hint) = {
            let inner = self.lock();
            // Members we still know of from before (a daemon restart, an eviction)
            let targets: Vec<EntryPoint> = inner
                .roster
                .live()
                .filter(|m| m.name != self.s.name && has_public(&m.endpoints))
                .map(|m| self.entry_point(&m.name, m.wg_key, &m.endpoints, 0))
                .collect();
            let hint = inner.roster.get(&self.s.name).map(|m| (m.probe, m.first_seen));
            (targets, hint)
        };
        let record = self.discovery.resolve().await;
        let record_empty = matches!(&record, Ok(entries) if entries.is_empty());
        match record {
            Ok(entries) => targets.extend(entries),
            Err(e) => warn!("reading the cluster record failed: {e:#}"),
        }
        targets.retain(|t| t.wg_key != self.public_key.0 && t.name != self.s.name);
        targets.sort_by_key(|t| t.wg_key);
        targets.dedup_by_key(|t| t.wg_key);
        targets.shuffle(&mut rand::rng());

        let request = AdmissionRequest { name: self.s.name.clone(), wg_key: self.public_key, endpoints, hint };
        (request, targets, record_empty)
    }

    /// Asks `targets` in turn until one admits us. Returns whether one did.
    async fn ask(&self, targets: &[EntryPoint], request: &AdmissionRequest) -> bool {
        for target in targets {
            match self.request_admission(target, request).await {
                Ok(true) => return true,
                Ok(false) => {}
                Err(e) => debug!("admission at {} failed: {e:#}", target.name),
            }
        }
        false
    }

    /// Asks `target` to admit us. Returns whether it did; refusals are logged.
    async fn request_admission(&self, target: &EntryPoint, request: &AdmissionRequest) -> Result<bool> {
        let mut last_error = None;
        for addr in target.admission_addrs() {
            match admission::request(addr, target.wg_key, &self.private_key.0, &self.s.token, request).await {
                Ok(AdmissionResponse::Accepted { member, admitter }) => {
                    let before = {
                        let mut inner = self.lock();
                        let before = self.me(&inner).map(|m| m.mesh_ip);
                        self.merge_received(&mut inner.roster, &[member.clone(), admitter.clone()], addr.ip());
                        before
                    };
                    let (name, ip) = (&admitter.name, member.mesh_ip);
                    match before {
                        None => info!("admitted by {name} as {ip}"),
                        Some(old) if old != ip => warn!("{name} moved us from {old} to {ip}: another node holds {old}"),
                        Some(_) => debug!("{name} admitted us again as {ip}"),
                    }
                    // Onto the address the admitter knows us by, which the sync has to come from
                    if let Err(e) = self.reconcile() {
                        warn!("reconcile failed: {e:#}");
                    }
                    // The rest of the roster, right away
                    if let Err(e) = self.sync_with(admitter.mesh_ip).await {
                        debug!("first sync with {} failed: {e:#}", admitter.name);
                    }
                    return Ok(true);
                }
                Ok(AdmissionResponse::Refused { reason }) => {
                    warn!("{} refused to admit us: {reason}", target.name);
                    return Ok(false);
                }
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("{} has no public endpoint", target.name)))
    }

    /// Starts the cluster: admits ourselves and lists ourselves as the only entry point (any
    /// listed ones didn't answer). If another node seeded at the same time, the record loop
    /// merges the two. Fails only when we can't admit ourselves: once we are a member, the
    /// record loop publishes again if this publish fails.
    async fn seed(&self, request: AdmissionRequest) -> Result<()> {
        let entry_point = self.own_entry_point(&request.endpoints);
        {
            let mut inner = self.lock();
            let claim =
                Claim { name: &self.s.name, wg_key: self.public_key, endpoints: request.endpoints, hint: request.hint };
            let me = inner
                .roster
                .admit(claim, self.s.token.mesh_cidr, now_millis(), Duration::ZERO)
                .map_err(|r| anyhow!("can't admit ourselves: {r}"))?;
            warn!("no member answered; starting the cluster as {}", me.mesh_ip);
        }
        self.wake.notify_one();
        if let Err(e) = self.discovery.publish(&[entry_point]).await {
            warn!("publishing the cluster record failed, retrying later: {e:#}");
        }
        Ok(())
    }

    /// Exchanges rosters with a random peer (ones with a live session first), heartbeat
    /// included, and expires silent nodes. Returns whether to ask to be admitted again: when an
    /// older node holds our address, or no peer answered (they may have dropped us for that
    /// reason before we heard of it, or expired us).
    async fn gossip(&self) -> bool {
        let now = now_millis();
        let peers: Vec<(String, IpAddr)> = {
            let mut inner = self.lock();
            let name = self.s.name.clone();
            inner.roster.heartbeat(&name, now);
            let expired = inner.roster.expire(&name, now, self.s.timings.expire_after);
            if !expired.is_empty() {
                info!("removed silent nodes: {}", expired.join(", "));
            }
            let fresh: Vec<PubKey> = inner
                .iface
                .device()
                .map(|d| d.peers.iter().filter(|p| wg::is_fresh(p)).map(|p| p.public_key).collect())
                .unwrap_or_default();
            let mut peers: Vec<(bool, String, IpAddr)> = inner
                .roster
                .live()
                .filter(|m| m.name != self.s.name)
                .map(|m| (fresh.contains(&m.wg_key), m.name.clone(), m.mesh_ip))
                .collect();
            peers.shuffle(&mut rand::rng());
            peers.sort_by_key(|(fresh, ..)| !fresh);
            peers.into_iter().map(|(_, name, ip)| (name, ip)).collect()
        };

        let mut answered = peers.is_empty();
        for (name, ip) in peers.into_iter().take(GOSSIP_TRIES) {
            match self.sync_with(ip).await {
                Ok(()) => {
                    answered = true;
                    break;
                }
                Err(e) => debug!("gossip with {name} failed: {e:#}"),
            }
        }

        let inner = self.lock();
        if self.me(&inner).is_none() {
            match inner.roster.get(&self.s.name) {
                Some(m) if !m.removed => warn!("another key holds our name (two nodes named {}?); rejoining", m.name),
                Some(_) => warn!("we were removed from the cluster; rejoining"),
                None => {}
            }
            return false;
        }
        if let Some(older) = inner.roster.displaced_by(&self.s.name) {
            warn!("{} joined before us and holds our mesh address {}; asking to be moved", older.name, older.mesh_ip);
            return true;
        }
        if !answered {
            debug!("no peer answered; asking to be admitted again in case they dropped us");
        }
        !answered
    }

    /// One roster exchange with the node at `ip`
    async fn sync_with(&self, ip: IpAddr) -> Result<()> {
        let members = self.lock().roster.to_vec();
        let addr = SocketAddr::new(ip, self.s.api_port);
        match api::call(addr, self.s.interface, &ApiRequest::Sync { members }).await? {
            ApiResponse::Sync { members } => {
                let changed = self.merge_received(&mut self.lock().roster, &members, ip);
                if changed {
                    self.wake.notify_one();
                }
                Ok(())
            }
            ApiResponse::Unknown { .. } => Err(anyhow!("{ip} doesn't know us")),
        }
    }

    // Record

    /// Reads the record every interval: asks entry points we don't know to admit us (merging
    /// partitions) and lists ourselves while there is room, or refreshes our entry
    async fn record_loop(self: Arc<Self>) {
        let mut sightings = Sightings::default();
        loop {
            sleep(self.s.timings.record).await;
            if !self.is_member() {
                continue;
            }
            match self.discovery.resolve().await {
                Ok(entries) => {
                    sightings.note(&entries, now_secs(), self.s.timings.entry_ttl);
                    self.merge_partitions(&entries).await;
                    if let Err(e) = self.maybe_publish(&entries, &sightings).await {
                        warn!("publishing the cluster record failed: {e:#}");
                    }
                }
                Err(e) => warn!("reading the cluster record failed: {e:#}"),
            }
        }
    }

    /// Entry points our roster doesn't know are another partition (or a node that just
    /// restarted): asking them to admit us and exchanging rosters merges the two
    async fn merge_partitions(&self, entries: &[EntryPoint]) {
        let (unknown, request) = {
            let inner = self.lock();
            let Some(me) = self.me(&inner) else { return };
            let unknown: Vec<EntryPoint> = entries
                .iter()
                .filter(|e| e.wg_key != self.public_key.0 && inner.roster.by_key(PubKey(e.wg_key)).is_none())
                .cloned()
                .collect();
            let request = AdmissionRequest {
                name: self.s.name.clone(),
                wg_key: self.public_key,
                endpoints: me.endpoints.clone(),
                hint: Some((me.probe, me.first_seen)),
            };
            (unknown, request)
        };
        for entry in unknown {
            match self.request_admission(&entry, &request).await {
                Ok(true) => info!("merged with {}'s view of the cluster", entry.name),
                Ok(false) => {}
                Err(e) => debug!("entry point {} unreachable: {e:#}", entry.name),
            }
        }
    }

    /// Lists us in the record while it has room, and refreshes our entry before it goes stale
    /// (see [`with_us`]). A node that doesn't publish takes itself out instead.
    async fn maybe_publish(&self, entries: &[EntryPoint], sightings: &Sightings) -> Result<()> {
        let (now, ttl) = (now_secs(), self.s.timings.entry_ttl);
        if !self.s.publish {
            if let Some(rest) = without_us(entries, &self.s.name, self.public_key, sightings, now, ttl) {
                self.discovery.publish(&rest).await?;
                info!("took this node out of the cluster record ({} entry points left)", rest.len());
            }
            return Ok(());
        }
        let (own, live) = {
            let inner = self.lock();
            let Some(me) = self.me(&inner) else { return Ok(()) };
            let live: Vec<(String, PubKey)> = inner.roster.live().map(|m| (m.name.clone(), m.wg_key)).collect();
            (self.own_entry_point(&me.endpoints), live)
        };
        if own.endpoints.is_empty() {
            return Ok(());
        }
        let Some(record) = with_us(entries, own, &live, sightings, now, ttl) else {
            return Ok(());
        };
        self.discovery.publish(&record).await?;
        debug!("published the cluster record ({} entry points)", record.len());
        Ok(())
    }
}

impl admission::Handler for Node {
    fn admit(&self, req: AdmissionRequest, from: SocketAddr) -> AdmissionResponse {
        let refuse = |reason: String| {
            warn!("refused admission of {:?} from {from}: {reason}", req.name);
            AdmissionResponse::Refused { reason }
        };
        if req.wg_key == self.public_key || req.name == self.s.name {
            return refuse("that is this node".into());
        }

        let now = now_millis();
        let mut inner = self.lock();
        let Some(admitter) = self.me(&inner) else {
            drop(inner);
            return refuse("this node isn't a member yet".into());
        };
        let previous = inner.roster.get(&req.name).filter(|m| !m.removed).cloned();
        let endpoints = req.endpoints.into_iter().take(MAX_ENDPOINTS).collect();
        let claim = Claim { name: &req.name, wg_key: req.wg_key, endpoints, hint: req.hint };
        match inner.roster.admit(claim, self.s.token.mesh_cidr, now, self.s.timings.cooldown) {
            Ok(member) => {
                drop(inner);
                let (name, ip) = (&member.name, member.mesh_ip);
                match &previous {
                    Some(p) if *p == member => {
                        // Nothing to tell anyone; it may have asked because its peers don't answer
                        debug!("{name} is already a member");
                        return AdmissionResponse::Accepted { member, admitter };
                    }
                    Some(p) if p.wg_key != member.wg_key => {
                        info!("{name} rejoined with a new key at {ip} (from {from})")
                    }
                    Some(p) => {
                        let old = p.mesh_ip;
                        info!("moved {name} from {old} to {ip}: an older node holds {old} (from {from})")
                    }
                    None => info!("admitted {name} as {ip} (from {from})"),
                }
                self.wake.notify_one();
                self.push(vec![member.clone()]);
                AdmissionResponse::Accepted { member, admitter }
            }
            Err(r) => {
                drop(inner);
                refuse(r.to_string())
            }
        }
    }

    /// Reads to token holders that don't join, so they leave no entry in the roster
    fn query(&self, query: Query, from: SocketAddr) -> QueryResponse {
        let Query::Roster = query;
        let inner = self.lock();
        if self.me(&inner).is_none() {
            return QueryResponse::Refused { reason: "this node isn't a member yet".into() };
        }
        let members = inner.roster.to_vec();
        drop(inner);
        debug!("answered a roster query from {from}");
        QueryResponse::Roster { members }
    }
}

/// The record with our entry `own` in it, for a node that publishes: `None` when it lists us as
/// we are and our entry is fresh enough, or when it has no room for us. Room is what one record
/// [`fits`]: long names leave room for fewer. Entry points that went stale (as we saw them, see
/// [`Sightings`]) or rejoined under a new key (`live` are the members we know of) are dropped on
/// the way. Once listed we keep our place: if our entry grows, entry points we don't know to be
/// members make room first.
fn with_us(
    entries: &[EntryPoint],
    own: EntryPoint,
    live: &[(String, PubKey)],
    sightings: &Sightings,
    now: u64,
    ttl: Duration,
) -> Option<Vec<EntryPoint>> {
    let mut others: Vec<EntryPoint> = entries
        .iter()
        .filter(|e| e.wg_key != own.wg_key && e.name != own.name && sightings.is_fresh(e, now, ttl))
        .filter(|e| !live.iter().any(|(name, key)| *name == e.name && key.0 != e.wg_key))
        .cloned()
        .collect();
    let due = match entries.iter().find(|e| e.wg_key == own.wg_key) {
        Some(e) => {
            *e != EntryPoint { updated: e.updated, ..own.clone() }
                || now.saturating_sub(e.updated) >= ttl.as_secs() / 3
                // Stamped ahead of our clock, which went back: it would go unrefreshed until our
                // clock caught up, and other nodes would take it as stale meanwhile
                || e.updated > now
                || others.len() + 1 != entries.len()
        }
        None => fits(&[others.as_slice(), std::slice::from_ref(&own)].concat()),
    };
    if !due {
        return None;
    }
    // Prefer entry points we know to be members
    others.sort_by_key(|e| !live.iter().any(|(_, key)| key.0 == e.wg_key));
    let mut record = vec![own];
    for e in others {
        record.push(e);
        if !fits(&record) {
            record.pop();
        }
    }
    record.sort_by(|a, b| a.name.cmp(&b.name));
    Some(record)
}

/// The advertised addresses, then the discovered ones with public ones first, each once on
/// `port`, at most `MAX_ENDPOINTS`. The kernel lists every IPv4 address before any IPv6 one, so
/// without the sort a host with many private IPv4 addresses (bridges, CNI) would cut its only
/// public IPv6 one, and count as behind NAT.
fn endpoints(advertise: &[IpAddr], mut discovered: Vec<IpAddr>, port: u16) -> Vec<SocketAddr> {
    // Stable, so each kind keeps the kernel's order
    discovered.sort_by_key(|ip| !is_public(*ip));
    let mut out: Vec<SocketAddr> = Vec::new();
    for ip in advertise.iter().copied().chain(discovered) {
        let addr = SocketAddr::new(ip, port);
        if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !out.contains(&addr) {
            out.push(addr);
        }
    }
    out.truncate(MAX_ENDPOINTS);
    out
}

/// The first of `endpoints` of each address family
fn one_per_family(endpoints: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for e in endpoints {
        if !out.iter().any(|o| o.is_ipv4() == e.is_ipv4()) {
            out.push(*e);
        }
    }
    out
}

/// The record without our entry, for a node that doesn't publish: `None` when we aren't listed,
/// or when no fresh entry point would be left. Then our entry stays until it goes stale, since a
/// record of none would make the next node with a public address start another cluster.
fn without_us(
    entries: &[EntryPoint],
    name: &str,
    key: PubKey,
    sightings: &Sightings,
    now: u64,
    ttl: Duration,
) -> Option<Vec<EntryPoint>> {
    let ours = |e: &EntryPoint| e.wg_key == key.0 || e.name == name;
    if !entries.iter().any(ours) {
        return None;
    }
    let rest: Vec<EntryPoint> =
        entries.iter().filter(|e| !ours(e) && sightings.is_fresh(e, now, ttl)).cloned().collect();
    (!rest.is_empty()).then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: Duration = Duration::from_secs(3600);
    const NOW: u64 = 10_000;
    const DAY: u64 = 24 * 60 * 60;

    /// Nothing noted: entry points are judged as in the first record a node reads
    fn unseen() -> Sightings {
        Sightings::default()
    }

    fn entry(name: &str, key: u8, updated: u64) -> EntryPoint {
        EntryPoint {
            name: name.into(),
            wg_key: [key; 32],
            endpoints: vec!["203.0.113.1:51820".parse().unwrap()],
            admission_port: 51821,
            updated,
        }
    }

    fn dual_stack(name: &str, key: u8) -> EntryPoint {
        let endpoints = vec!["203.0.113.1:51820".parse().unwrap(), "[2001:db8::1]:51820".parse().unwrap()];
        EntryPoint { endpoints, ..entry(name, key, NOW) }
    }

    /// A GKE-style node name, 44 characters
    fn gke(i: u8) -> String {
        format!("gke-prod-cluster-default-pool-1a2b3c4d-x7k{i}")
    }

    #[test]
    fn a_publishing_node_lists_itself_while_there_is_room() {
        let entries: Vec<_> = (0..5).map(|i| dual_stack(&format!("cp-{i}"), i)).collect();
        let record = with_us(&entries, dual_stack("cp-5", 5), &[], &unseen(), NOW, TTL).unwrap();
        assert_eq!(record.len(), 6);
        // Full
        assert_eq!(with_us(&record, dual_stack("cp-6", 6), &[], &unseen(), NOW, TTL), None);
    }

    #[test]
    fn long_names_fill_the_record_sooner() {
        // Five dual-stack nodes with GKE-style names leave no room for a sixth
        let entries: Vec<_> = (0..5).map(|i| dual_stack(&gke(i), i)).collect();
        assert_eq!(with_us(&entries, dual_stack(&gke(5), 5), &[], &unseen(), NOW, TTL), None);
        // Until one goes stale
        let mut entries = entries;
        entries[0].updated = NOW - TTL.as_secs();
        let record = with_us(&entries, dual_stack(&gke(5), 5), &[], &unseen(), NOW, TTL).unwrap();
        assert_eq!(record.iter().map(|e| e.wg_key[0]).collect::<Vec<_>>(), [1, 2, 3, 4, 5]);
    }

    #[test]
    fn a_listed_node_keeps_its_place_when_its_entry_grows() {
        // As long as names get
        let name = |i: u8| format!("node-{i}-{}", "x".repeat(56));
        // Listed with an IPv4 endpoint only, and room for no more
        let mut entries: Vec<_> = (1..5).map(|i| dual_stack(&name(i), i)).collect();
        entries.insert(0, entry(&name(0), 0, NOW));
        let grown = dual_stack(&name(0), 0);
        assert!(fits(&entries) && !fits(&[&entries[1..], std::slice::from_ref(&grown)].concat()));

        // node-4 is the one we don't know to be a member
        let live: Vec<_> = (0..4).map(|i| (name(i), PubKey([i; 32]))).collect();
        let record = with_us(&entries, grown.clone(), &live, &unseen(), NOW, TTL).unwrap();
        assert_eq!(record, [grown, entries[1].clone(), entries[2].clone(), entries[3].clone()]);
        // It waits for room instead of pushing another out in turn
        assert_eq!(with_us(&record, dual_stack(&name(4), 4), &live, &unseen(), NOW, TTL), None);
    }

    #[test]
    fn a_listed_node_refreshes_its_entry_when_due_or_changed() {
        let entries = [entry("cp-0", 1, NOW), entry("cp-1", 2, NOW)];
        assert_eq!(with_us(&entries, entry("cp-1", 2, NOW + 1), &[], &unseen(), NOW + 1, TTL), None);
        // A third of the way to stale
        let later = NOW + TTL.as_secs() / 3;
        assert!(with_us(&entries, entry("cp-1", 2, later), &[], &unseen(), later, TTL).is_some());
        // Restarted with another admission port
        let moved = EntryPoint { admission_port: 51822, ..entry("cp-1", 2, NOW + 1) };
        assert_eq!(
            with_us(&entries, moved.clone(), &[], &unseen(), NOW + 1, TTL).unwrap(),
            [entry("cp-0", 1, NOW), moved]
        );
    }

    #[test]
    fn our_entry_stamped_ahead_of_our_clock_is_rewritten() {
        // From before our clock went back: by it, the entry wouldn't be due for a while yet
        let entries = [entry("cp-0", 1, NOW), entry("cp-1", 2, NOW + 60)];
        let record = with_us(&entries, entry("cp-1", 2, NOW), &[], &unseen(), NOW, TTL).unwrap();
        assert_eq!(record, [entry("cp-0", 1, NOW), entry("cp-1", 2, NOW)]);
    }

    #[test]
    fn a_node_running_behind_keeps_the_others() {
        // Ten minutes behind, every other entry point is stamped ahead of our clock
        let now = NOW - 600;
        let entries: Vec<_> = (0..5).map(|i| entry(&format!("cp-{i}"), i, NOW)).collect();
        let mut seen = Sightings::default();
        seen.note(&entries, now, TTL);
        let record = with_us(&entries, entry("b", 9, now), &[], &seen, now, TTL).unwrap();
        assert_eq!(record.len(), 6);
        assert!(entries.iter().all(|e| record.contains(e)));
        // Not publishing, it takes itself out and leaves them
        let listed = [&entries[..], &[entry("worker-0", 9, now)][..]].concat();
        seen.note(&listed, now, TTL);
        assert_eq!(without_us(&listed, "worker-0", PubKey([9; 32]), &seen, now, TTL).unwrap(), entries);
    }

    #[test]
    fn a_node_running_ahead_stays_listed() {
        // cp-1's clock runs ten minutes ahead of ours; it refreshes its entry every third of TTL
        let mut seen = Sightings::default();
        for round in 0..6 {
            let now = NOW + round * TTL.as_secs() / 3;
            let entries = [entry("cp-0", 1, now), entry("cp-1", 2, now + 600)];
            seen.note(&entries, now, TTL);
            assert_eq!(with_us(&entries, entry("cp-0", 1, now), &[], &seen, now, TTL), None, "round {round}");
        }
    }

    #[test]
    fn a_node_running_far_ahead_drops_the_others_once() {
        // Two hours ahead, cp-0's entry looks long stale the first time we see it
        let ahead = 2 * TTL.as_secs();
        let mut seen = Sightings::default();
        let entries = [entry("cp-0", 1, NOW), entry("cp-1", 2, NOW + ahead)];
        seen.note(&entries, NOW + ahead, TTL);
        let record = with_us(&entries, entry("cp-1", 2, NOW + ahead), &[], &seen, NOW + ahead, TTL).unwrap();
        assert_eq!(record, [entry("cp-1", 2, NOW + ahead)]);
        // cp-0 adds itself back, and from then on stays while it refreshes
        for round in 1..6 {
            let t = round * TTL.as_secs() / 3;
            let entries = [entry("cp-0", 1, NOW + t), entry("cp-1", 2, NOW + ahead + t)];
            seen.note(&entries, NOW + ahead + t, TTL);
            let own = entry("cp-1", 2, NOW + ahead + t);
            assert_eq!(with_us(&entries, own, &[], &seen, NOW + ahead + t, TTL), None, "round {round}");
        }
    }

    #[test]
    fn an_entry_stamped_far_ahead_goes_stale_unrefreshed() {
        // cp-0's clock ran a day ahead, and cp-0 is gone: by its stamp, it would stay until then
        let gone = entry("cp-0", 1, NOW + DAY);
        let mut seen = Sightings::default();
        let entries = [gone.clone(), entry("cp-1", 2, NOW)];
        seen.note(&entries, NOW, TTL);
        assert_eq!(with_us(&entries, entry("cp-1", 2, NOW), &[], &seen, NOW, TTL), None);
        let later = NOW + TTL.as_secs();
        let entries = [gone.clone(), entry("cp-1", 2, later - 1)];
        seen.note(&entries, later, TTL);
        let record = with_us(&entries, entry("cp-1", 2, later), &[], &seen, later, TTL).unwrap();
        assert_eq!(record, [entry("cp-1", 2, later)]);
        // Nor does it count as the last fresh entry point
        let entries = [gone, entry("worker-0", 2, later - 1)];
        seen.note(&entries, later, TTL);
        assert_eq!(without_us(&entries, "worker-0", PubKey([2; 32]), &seen, later, TTL), None);
    }

    #[test]
    fn an_entry_point_lists_one_endpoint_per_family() {
        let endpoints: Vec<SocketAddr> =
            ["203.0.113.1:51820", "[2001:db8::1]:51820", "203.0.113.2:51820", "[2001:db8::2]:51820"]
                .iter()
                .map(|a| a.parse().unwrap())
                .collect();
        assert_eq!(one_per_family(&endpoints), endpoints[..2]);
        assert_eq!(one_per_family(&endpoints[2..3]), endpoints[2..3]);
    }

    #[test]
    fn a_node_that_doesnt_publish_takes_itself_out() {
        let entries = [entry("cp-0", 1, NOW), entry("worker-0", 2, NOW), entry("cp-1", 3, NOW)];
        let rest = without_us(&entries, "worker-0", PubKey([2; 32]), &unseen(), NOW, TTL).unwrap();
        assert_eq!(rest, [entry("cp-0", 1, NOW), entry("cp-1", 3, NOW)]);
    }

    #[test]
    fn an_entry_under_our_name_or_key_is_ours() {
        // Listed before a reboot gave us a new key
        let entries = [entry("cp-0", 1, NOW), entry("worker-0", 9, NOW)];
        assert_eq!(
            without_us(&entries, "worker-0", PubKey([2; 32]), &unseen(), NOW, TTL).unwrap(),
            [entry("cp-0", 1, NOW)]
        );
        // Listed under another name, with our key
        let entries = [entry("cp-0", 1, NOW), entry("old-name", 2, NOW)];
        assert_eq!(
            without_us(&entries, "worker-0", PubKey([2; 32]), &unseen(), NOW, TTL).unwrap(),
            [entry("cp-0", 1, NOW)]
        );
    }

    #[test]
    fn many_private_addresses_dont_crowd_out_a_public_one() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Dump order: every IPv4 address before any IPv6 one
        let mut discovered: Vec<IpAddr> = (1..=9).map(|i| ip(&format!("10.0.{i}.1"))).collect();
        discovered.extend([ip("fd00::1"), ip("2001:4860::1")]);
        let out = endpoints(&[], discovered.clone(), 51820);
        assert_eq!(out.len(), MAX_ENDPOINTS);
        assert_eq!(out[0], "[2001:4860::1]:51820".parse().unwrap());
        assert!(has_public(&out));
        // The private ones keep their order
        assert_eq!(out[1], "10.0.1.1:51820".parse().unwrap());

        // Advertised addresses stay first, even private ones
        let out = endpoints(&[ip("172.16.0.5"), ip("10.0.1.1")], discovered, 51820);
        assert_eq!(out[0], "172.16.0.5:51820".parse().unwrap());
        assert_eq!(out[1], "10.0.1.1:51820".parse().unwrap());
        assert_eq!(out[2], "[2001:4860::1]:51820".parse().unwrap());
        assert_eq!(out.iter().filter(|a| **a == out[1]).count(), 1);
    }

    #[test]
    fn nothing_to_do_when_not_listed() {
        let entries = [entry("cp-0", 1, NOW), entry("cp-1", 3, NOW)];
        assert_eq!(without_us(&entries, "worker-0", PubKey([2; 32]), &unseen(), NOW, TTL), None);
        assert_eq!(without_us(&[], "worker-0", PubKey([2; 32]), &unseen(), NOW, TTL), None);
    }

    #[test]
    fn the_last_fresh_entry_point_stays() {
        let entries = [entry("worker-0", 2, NOW)];
        assert_eq!(without_us(&entries, "worker-0", PubKey([2; 32]), &unseen(), NOW, TTL), None);
        // Stale ones don't count, and don't stay
        let entries = [entry("cp-0", 1, NOW - TTL.as_secs()), entry("worker-0", 2, NOW)];
        assert_eq!(without_us(&entries, "worker-0", PubKey([2; 32]), &unseen(), NOW, TTL), None);
        let entries = [entry("cp-0", 1, NOW - TTL.as_secs()), entry("worker-0", 2, NOW), entry("cp-1", 3, NOW)];
        assert_eq!(
            without_us(&entries, "worker-0", PubKey([2; 32]), &unseen(), NOW, TTL).unwrap(),
            [entry("cp-1", 3, NOW)]
        );
    }

    #[tokio::test]
    async fn admission_port_takes_ipv4_whatever_bindv6only_says() {
        let listener = bind_admission(0).unwrap();
        let addr = listener.local_addr().unwrap();
        if addr.is_ipv6() {
            assert!(!socket2::SockRef::from(&listener).only_v6().unwrap());
        }
        let connect = tokio::net::TcpStream::connect(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), addr.port()));
        let (accepted, _) = tokio::join!(listener.accept(), connect);
        accepted.unwrap();
    }
}
