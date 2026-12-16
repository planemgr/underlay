//! Cluster membership, held by every node and spread by gossip.
//!
//! The roster maps node names to members. Nodes exchange rosters and merge them; merging is
//! commutative and idempotent, so everyone converges whatever order updates arrive in:
//!
//! - a member's identity (key, address, removal) is last-writer-wins by `generation`, the clock
//!   of the node that changed it, ties broken by key, then address;
//! - its heartbeat only grows, its endpoints are last-writer-wins by their own stamp, ties broken
//!   by the endpoints.
//!
//! Removal is a tombstone that wins over the entry it replaces, so a removed node doesn't come
//! back from someone's stale copy.
//!
//! A node's mesh address is a hash of its name, so a name keeps its address across restarts,
//! new keys and even everyone losing their state. When two names hash to one address, the name
//! that joined first keeps it. The other one is moved to its next hash by the member it next asks
//! for admission. It can't move itself: its peers only accept its packets from the address they
//! know it by, so it couldn't tell them where it went.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::endpoints::is_public;
use crate::util::PubKey;

/// Tombstones are forgotten after this long; until then their address stays with their name
const TOMBSTONE_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How far ahead of ours another node's clock may run. Every timestamp in a member wins merges
/// by being larger, so one from far in the future would pin that member until the time came.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub wg_key: PubKey,
    pub mesh_ip: IpAddr,
    /// Which hash of the name the address is: 0 unless it collided
    pub probe: u32,
    /// Unix milliseconds the name first joined; the older name keeps a contested address
    pub first_seen: u64,
    /// Unix milliseconds of the identity's last change (join, new key, new address, removal)
    pub generation: u64,
    pub removed: bool,
    /// Unix seconds of the node's last heartbeat
    pub heartbeat: u64,
    /// The node's own interface addresses with its WireGuard port
    pub endpoints: Vec<SocketAddr>,
    /// Unix milliseconds of the endpoints' report
    pub endpoints_at: u64,
}

impl Member {
    /// The member's endpoints without their ports, public ones first, each once
    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut ips: Vec<IpAddr> = Vec::new();
        for ip in self.endpoints.iter().map(|e| e.ip().to_canonical()) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        // Stable, so each kind keeps the node's order
        ips.sort_by_key(|ip| !is_public(*ip));
        ips
    }

    fn same_identity(&self, other: &Member) -> bool {
        self.wg_key == other.wg_key
            && self.mesh_ip == other.mesh_ip
            && self.probe == other.probe
            && self.removed == other.removed
    }

    /// How many milliseconds the member's newest timestamp is past `now_ms`
    fn ahead_of(&self, now_ms: u64) -> u64 {
        let newest = self.generation.max(self.endpoints_at).max(self.heartbeat.saturating_mul(1000));
        newest.saturating_sub(now_ms)
    }

    /// Equal only for the same identity, so two copies stamped alike still settle on one. Of
    /// two moves, the further one wins: the nearer address was taken where it was made.
    fn identity_rank(&self) -> (u64, bool, PubKey, u32, IpAddr) {
        (self.generation, self.removed, self.wg_key, self.probe, self.mesh_ip)
    }

    /// Which of two members holding one address keeps it
    fn owns_before(&self, other: &Member) -> bool {
        (self.first_seen, &self.name) < (other.first_seen, &other.name)
    }
}

/// Why an admission was refused
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The name changed keys moments ago: two live nodes are likely sharing it
    Cooldown,
    InvalidName,
    MeshFull,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refusal::Cooldown => "the name changed keys moments ago (two nodes with the same name?)",
            Refusal::InvalidName => "names must be DNS labels",
            Refusal::MeshFull => "no free mesh address",
        })
    }
}

/// What a node asks to be admitted as
pub struct Claim<'a> {
    pub name: &'a str,
    pub wg_key: PubKey,
    pub endpoints: Vec<SocketAddr>,
    /// The address (probe, first seen) the node already has, from a partition that hasn't
    /// merged with ours yet
    pub hint: Option<(u32, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    members: BTreeMap<String, Member>,
}

impl Roster {
    pub fn get(&self, name: &str) -> Option<&Member> {
        self.members.get(name)
    }

    /// Members that haven't been removed
    pub fn live(&self) -> impl Iterator<Item = &Member> {
        self.members.values().filter(|m| !m.removed)
    }

    /// Everything, tombstones included, for exchanging with other nodes
    pub fn to_vec(&self) -> Vec<Member> {
        self.members.values().cloned().collect()
    }

    pub fn by_key(&self, key: PubKey) -> Option<&Member> {
        self.live().find(|m| m.wg_key == key)
    }

    /// The live member that holds `ip`
    pub fn owner(&self, ip: IpAddr) -> Option<&Member> {
        self.live().filter(|m| m.mesh_ip == ip).reduce(|a, b| if b.owns_before(a) { b } else { a })
    }

    /// The older member that holds the live member `name`'s address, if any: `name` has to move
    pub fn displaced_by(&self, name: &str) -> Option<&Member> {
        let m = self.members.get(name).filter(|m| !m.removed)?;
        self.owner(m.mesh_ip).filter(|o| o.name != name)
    }

    /// Merges one member's state. Returns whether anything changed.
    pub fn merge_member(&mut self, incoming: &Member) -> bool {
        let Some(current) = self.members.get_mut(&incoming.name) else {
            self.members.insert(incoming.name.clone(), incoming.clone());
            return true;
        };

        if !current.same_identity(incoming) {
            if incoming.identity_rank() <= current.identity_rank() {
                return false;
            }
            let (heartbeat, first_seen) = (current.heartbeat, current.first_seen);
            *current = incoming.clone();
            // A new key for the same name: the name's history carries over
            current.first_seen = first_seen.min(incoming.first_seen);
            current.heartbeat = heartbeat.max(incoming.heartbeat);
            return true;
        }

        let mut changed = false;
        if incoming.generation > current.generation {
            current.generation = incoming.generation;
            changed = true;
        }
        if incoming.first_seen < current.first_seen {
            current.first_seen = incoming.first_seen;
            changed = true;
        }
        if incoming.heartbeat > current.heartbeat {
            current.heartbeat = incoming.heartbeat;
            changed = true;
        }
        // Two writers can stamp different endpoints alike (an admitter and the node, say): the
        // endpoints themselves settle it, so every node keeps the same ones
        if (incoming.endpoints_at, &incoming.endpoints) > (current.endpoints_at, &current.endpoints) {
            current.endpoints = incoming.endpoints.clone();
            current.endpoints_at = incoming.endpoints_at;
            changed = true;
        }
        changed
    }

    /// Merges without checking clocks: for tests, where every clock is made up
    #[cfg(test)]
    pub fn merge(&mut self, members: &[Member]) -> bool {
        members.iter().fold(false, |changed, m| self.merge_member(m) | changed)
    }

    /// Merges members from another node, setting aside any stamped more than `MAX_CLOCK_SKEW`
    /// past `now_ms`. Those aren't kept or passed on; gossip offers them again, and they're taken
    /// once our clock catches up. Clamping them instead would differ from node to node, and the
    /// rosters wouldn't converge. Returns whether anything changed, and the set-aside members
    /// with how far ahead they were.
    pub fn merge_received(&mut self, members: &[Member], now_ms: u64) -> (bool, Vec<(String, Duration)>) {
        let limit = MAX_CLOCK_SKEW.as_millis() as u64;
        let mut changed = false;
        let mut deferred = Vec::new();
        for m in members {
            match m.ahead_of(now_ms) {
                ahead if ahead > limit => deferred.push((m.name.clone(), Duration::from_millis(ahead))),
                _ => changed |= self.merge_member(m),
            }
        }
        (changed, deferred)
    }

    /// Admits a node, or returns its entry when it is already a member with that key.
    ///
    /// A name always gets its own address back: a restarted node rejoins with a new key and
    /// keeps its address. A name may change keys at most once per `cooldown`, so two live nodes
    /// sharing a name trade it slowly instead of thrashing.
    ///
    /// A member whose address turned out to be an older name's (two members admitted them at
    /// once) is moved to its next free one here, when it asks again.
    pub fn admit(&mut self, claim: Claim<'_>, mesh: IpNet, now_ms: u64, cooldown: Duration) -> Result<Member, Refusal> {
        if !valid_name(claim.name) {
            return Err(Refusal::InvalidName);
        }
        let existing = self.members.get(claim.name).cloned();
        let live = existing.as_ref().filter(|m| !m.removed);
        if let Some(m) = live {
            if m.wg_key == claim.wg_key {
                let (mesh_ip, probe) = self.settle(m, mesh).ok_or(Refusal::MeshFull)?;
                let m = self.members.get_mut(claim.name).expect("a live member");
                if m.mesh_ip != mesh_ip {
                    m.mesh_ip = mesh_ip;
                    m.probe = probe;
                    m.generation = next_generation(m.generation, now_ms);
                }
                return Ok(m.clone());
            }
            // A generation from far in the future (our clock went back, say) would otherwise hold
            // the name in cooldown until then
            let ahead = m.generation.saturating_sub(now_ms) > MAX_CLOCK_SKEW.as_millis() as u64;
            if !ahead && now_ms.saturating_sub(m.generation) < cooldown.as_millis() as u64 {
                return Err(Refusal::Cooldown);
            }
        }

        // A key moving to another name leaves the old one
        let moved: Vec<String> =
            self.live().filter(|m| m.wg_key == claim.wg_key && m.name != claim.name).map(|m| m.name.clone()).collect();
        for name in moved {
            self.remove(&name, now_ms);
        }

        let (probe, first_seen) = match &existing {
            Some(m) => (m.probe, m.first_seen),
            None => claim.hint.unwrap_or((0, now_ms)),
        };
        let (mesh_ip, probe) = match live {
            // Taking over a live name: its address stays with it, unless an older name holds that
            Some(m) => self.settle(m, mesh),
            None => self.free_address(mesh, claim.name, probe),
        }
        .ok_or(Refusal::MeshFull)?;
        let generation = existing.as_ref().map_or(now_ms, |m| next_generation(m.generation, now_ms));
        let member = Member {
            name: claim.name.to_string(),
            wg_key: claim.wg_key,
            mesh_ip,
            probe,
            first_seen,
            generation,
            removed: false,
            heartbeat: now_ms / 1000,
            endpoints: claim.endpoints,
            endpoints_at: now_ms,
        };
        self.members.insert(member.name.clone(), member.clone());
        Ok(member)
    }

    /// The first address from `probe` on that no other name holds (tombstones keep theirs)
    fn free_address(&self, mesh: IpNet, name: &str, probe: u32) -> Option<(IpAddr, u32)> {
        let taken: Vec<IpAddr> = self.members.values().filter(|m| m.name != name).map(|m| m.mesh_ip).collect();
        (probe..probe.saturating_add(64)).map(|p| (address_for(mesh, name, p), p)).find(|(ip, _)| !taken.contains(ip))
    }

    /// Where the live member `m` belongs: at its address, or at its next free one when an older
    /// name holds that
    fn settle(&self, m: &Member, mesh: IpNet) -> Option<(IpAddr, u32)> {
        match self.displaced_by(&m.name) {
            Some(_) => self.free_address(mesh, &m.name, m.probe.saturating_add(1)),
            None => Some((m.mesh_ip, m.probe)),
        }
    }

    pub fn heartbeat(&mut self, name: &str, now_ms: u64) {
        if let Some(m) = self.members.get_mut(name) {
            m.heartbeat = m.heartbeat.max(now_ms / 1000);
        }
    }

    /// Sets a node's own addresses. Returns whether they changed.
    ///
    /// The new stamp is always past the old one, even when our clock is behind it (the admitter's
    /// ran ahead, or ours stepped back): otherwise peers would keep the old endpoints, and we'd
    /// never stamp them again because ours already match.
    pub fn set_endpoints(&mut self, name: &str, endpoints: Vec<SocketAddr>, now_ms: u64) -> bool {
        match self.members.get_mut(name) {
            Some(m) if m.endpoints != endpoints => {
                m.endpoints = endpoints;
                m.endpoints_at = now_ms.max(m.endpoints_at.saturating_add(1));
                true
            }
            _ => false,
        }
    }

    pub fn remove(&mut self, name: &str, now_ms: u64) -> bool {
        match self.members.get_mut(name) {
            Some(m) if !m.removed => {
                m.removed = true;
                m.generation = next_generation(m.generation, now_ms);
                true
            }
            _ => false,
        }
    }

    /// Removes members without a heartbeat for `expire_after` (never `own`) and forgets old
    /// tombstones. Returns the removed names.
    pub fn expire(&mut self, own: &str, now_ms: u64, expire_after: Duration) -> Vec<String> {
        let now = now_ms / 1000;
        let expired: Vec<String> = self
            .live()
            .filter(|m| m.name != own && now.saturating_sub(m.heartbeat) >= expire_after.as_secs())
            .map(|m| m.name.clone())
            .collect();
        for name in &expired {
            self.remove(name, now_ms);
        }
        let retention = TOMBSTONE_RETENTION.as_millis() as u64;
        self.members.retain(|_, m| !m.removed || now_ms.saturating_sub(m.generation) < retention);
        expired
    }
}

/// The generation that follows `previous`: later than it, unless it's further ahead of `now_ms`
/// than other nodes accept, then `now_ms` so they take the change
fn next_generation(previous: u64, now_ms: u64) -> u64 {
    if previous.saturating_sub(now_ms) > MAX_CLOCK_SKEW.as_millis() as u64 { now_ms } else { now_ms.max(previous + 1) }
}

/// The `probe`th candidate address of `name` in `mesh`: a hash of both, past the network address
/// (and short of the IPv4 broadcast address)
pub fn address_for(mesh: IpNet, name: &str, probe: u32) -> IpAddr {
    let digest = Sha256::new().chain_update(name.as_bytes()).chain_update(probe.to_be_bytes()).finalize();
    let hash = u128::from_be_bytes(digest[..16].try_into().expect("16 bytes"));
    let host_bits = u32::from(mesh.max_prefix_len() - mesh.prefix_len());
    match mesh.network() {
        IpAddr::V4(net) => {
            let usable = (1u128 << host_bits) - 2;
            let offset = 1 + (hash % usable) as u32;
            IpAddr::V4(Ipv4Addr::from(u32::from(net) + offset))
        }
        IpAddr::V6(net) => {
            let usable = if host_bits >= 128 { u128::MAX } else { (1u128 << host_bits) - 1 };
            let offset = 1 + hash % usable;
            IpAddr::V6(Ipv6Addr::from(u128::from(net) + offset))
        }
    }
}

/// Node names are DNS labels, so they can double as host names
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const COOLDOWN: Duration = Duration::from_secs(60);

    fn mesh() -> IpNet {
        "100.64.0.0/10".parse().unwrap()
    }

    fn claim(name: &str, key: u8) -> Claim<'_> {
        Claim { name, wg_key: PubKey([key; 32]), endpoints: vec![], hint: None }
    }

    /// Two names whose first address in `mesh` (a /24) is the same
    fn collision(mesh: IpNet) -> (String, String) {
        let names: Vec<String> = (0..64).map(|i| format!("n-{i}")).collect();
        names
            .iter()
            .enumerate()
            .find_map(|(i, a)| {
                let b = names[i + 1..].iter().find(|b| address_for(mesh, a, 0) == address_for(mesh, b, 0))?;
                Some((a.clone(), b.clone()))
            })
            .expect("a collision among 64 names in a /24")
    }

    #[test]
    fn member_addresses_put_public_ones_first() {
        let endpoints = ["10.0.0.5:51820", "203.0.113.7:51820", "[2001:db8::7]:51820", "10.0.0.5:51820"];
        let m = Member {
            name: "cp-0".into(),
            wg_key: PubKey([1; 32]),
            mesh_ip: "100.64.0.1".parse().unwrap(),
            probe: 0,
            first_seen: 0,
            generation: 0,
            removed: false,
            heartbeat: 0,
            endpoints: endpoints.iter().map(|e| e.parse().unwrap()).collect(),
            endpoints_at: 0,
        };
        let ips: Vec<String> = m.addresses().iter().map(ToString::to_string).collect();
        assert_eq!(ips, ["203.0.113.7", "2001:db8::7", "10.0.0.5"]);
    }

    #[test]
    fn addresses_are_stable_and_in_range() {
        let a = address_for(mesh(), "staging-cp-0", 0);
        assert_eq!(a, address_for(mesh(), "staging-cp-0", 0));
        assert_ne!(a, address_for(mesh(), "staging-cp-0", 1));
        assert!(mesh().contains(&a));
        let small: IpNet = "10.0.0.0/24".parse().unwrap();
        for p in 0..1000 {
            let ip = address_for(small, "x", p);
            assert!(small.contains(&ip) && ip != small.network() && ip != small.broadcast(), "{ip}");
        }
        assert!("fd00::/64".parse::<IpNet>().unwrap().contains(&address_for("fd00::/64".parse().unwrap(), "x", 0)));
    }

    #[test]
    fn a_name_keeps_its_address_under_a_new_key() {
        let mut r = Roster::default();
        let first = r.admit(claim("w-0", 1), mesh(), 1_000, COOLDOWN).unwrap();
        assert_eq!(first.mesh_ip, address_for(mesh(), "w-0", 0));
        // Idempotent
        assert_eq!(r.admit(claim("w-0", 1), mesh(), 2_000, COOLDOWN).unwrap(), first);
        // A restart with a new key: refused only within the cooldown
        assert_eq!(r.admit(claim("w-0", 2), mesh(), 30_000, COOLDOWN), Err(Refusal::Cooldown));
        let again = r.admit(claim("w-0", 2), mesh(), 100_000, COOLDOWN).unwrap();
        assert_eq!(again.mesh_ip, first.mesh_ip);
        assert_eq!(again.wg_key, PubKey([2; 32]));
        assert_eq!(again.first_seen, first.first_seen);
        // And after removal
        r.remove("w-0", 200_000);
        assert_eq!(r.admit(claim("w-0", 3), mesh(), 300_000, COOLDOWN).unwrap().mesh_ip, first.mesh_ip);
    }

    #[test]
    fn collisions_go_to_the_younger_name() {
        // In a /24, some pair of names collides quickly
        let small: IpNet = "10.9.0.0/24".parse().unwrap();
        let (a, b) = &collision(small);

        // Admitted one after the other: the second one probes past the first
        let mut r = Roster::default();
        let ma = r.admit(claim(a, 1), small, 1_000, COOLDOWN).unwrap();
        let mb = r.admit(claim(b, 2), small, 2_000, COOLDOWN).unwrap();
        assert_ne!(ma.mesh_ip, mb.mesh_ip);
        assert_eq!(mb.probe, 1);

        // Admitted by two members at once: after merging, the younger one is moved when it asks
        // to be admitted again
        let mut p = Roster::default();
        let mut q = Roster::default();
        p.admit(claim(a, 1), small, 1_000, COOLDOWN).unwrap();
        q.admit(claim(b, 2), small, 2_000, COOLDOWN).unwrap();
        p.merge(&q.to_vec());
        assert_eq!(p.owner(ma.mesh_ip).unwrap().name, *a);
        assert_eq!(p.displaced_by(b).unwrap().name, *a);
        assert_eq!(p.displaced_by(a), None);
        assert_eq!(p.admit(claim(a, 1), small, 3_000, COOLDOWN).unwrap().mesh_ip, ma.mesh_ip);
        let moved = p.admit(claim(b, 2), small, 3_000, COOLDOWN).unwrap();
        assert_eq!((moved.mesh_ip, moved.probe, moved.generation), (mb.mesh_ip, 1, 3_000));
        assert_eq!(p.displaced_by(b), None);
        // Asking again changes nothing
        assert_eq!(p.admit(claim(b, 2), small, 4_000, COOLDOWN).unwrap(), moved);
        // The move wins over the contested entry wherever it is pushed
        q.merge(&p.to_vec());
        assert_eq!(q.get(b).unwrap(), &moved);
    }

    #[test]
    fn moves_stamped_alike_converge() {
        let small: IpNet = "10.9.0.0/24".parse().unwrap();
        let (a, b) = &collision(small);
        let c = (0..1000)
            .map(|i| format!("c-{i}"))
            .find(|c| address_for(small, c, 0) == address_for(small, b, 1))
            .expect("a name at b's next address in a /24");

        // b was admitted by a member whose clock ran ahead, onto a's address
        let mut p = Roster::default();
        p.admit(claim(a, 1), small, 1_000, COOLDOWN).unwrap();
        let mut q = Roster::default();
        q.admit(claim(b, 2), small, 10_000, COOLDOWN).unwrap();
        p.merge(&q.to_vec());
        q.merge(&p.to_vec());
        // Only q has heard of c, which holds b's next address
        q.admit(claim(&c, 3), small, 5_000, COOLDOWN).unwrap();

        // Both move b (it asked again when the first answer was lost, say) with clocks behind
        // its generation: the same stamp, different addresses
        let at_p = p.admit(claim(b, 2), small, 5_000, COOLDOWN).unwrap();
        let at_q = q.admit(claim(b, 2), small, 5_000, COOLDOWN).unwrap();
        assert_eq!(at_p.generation, at_q.generation);
        assert_ne!(at_p.mesh_ip, at_q.mesh_ip);

        let mut pq = p.clone();
        pq.merge(&q.to_vec());
        let mut qp = q.clone();
        qp.merge(&p.to_vec());
        assert_eq!(pq, qp);
        // The further move wins: the nearer address was taken where it was made
        assert_eq!(pq.get(b).unwrap(), &at_q);
    }

    #[test]
    fn a_new_key_doesnt_keep_a_contested_address() {
        let small: IpNet = "10.9.0.0/24".parse().unwrap();
        let (a, b) = &collision(small);
        let mut p = Roster::default();
        let mut q = Roster::default();
        let ma = p.admit(claim(a, 1), small, 1_000, COOLDOWN).unwrap();
        q.admit(claim(b, 2), small, 2_000, COOLDOWN).unwrap();
        p.merge(&q.to_vec());

        // b rebooted before it was moved: its new key takes the name, but not a's address
        let rejoined = p.admit(claim(b, 3), small, 100_000, COOLDOWN).unwrap();
        assert_eq!(rejoined.wg_key, PubKey([3; 32]));
        assert_ne!(rejoined.mesh_ip, ma.mesh_ip);
        assert_eq!(p.displaced_by(b), None);
    }

    #[test]
    fn merge_converges() {
        let mut a = Roster::default();
        let mut b = Roster::default();
        a.admit(claim("w-0", 1), mesh(), 1_000, COOLDOWN).unwrap();
        b.admit(claim("w-1", 2), mesh(), 1_000, COOLDOWN).unwrap();
        b.set_endpoints("w-1", vec!["203.0.113.5:51820".parse().unwrap()], 5_000);
        b.heartbeat("w-1", 9_000);

        let mut ab = a.clone();
        ab.merge(&b.to_vec());
        let mut ba = b.clone();
        ba.merge(&a.to_vec());
        assert_eq!(ab, ba);
        assert!(!ab.clone().merge(&ba.to_vec()));

        // A removal wins over the stale copy
        ab.remove("w-0", 9_000);
        let mut stale = a.clone();
        stale.merge(&ab.to_vec());
        assert!(stale.get("w-0").unwrap().removed);
        ab.merge(&a.to_vec());
        assert!(ab.get("w-0").unwrap().removed);
    }

    #[test]
    fn endpoints_changed_behind_their_stamp_still_spread() {
        let old: SocketAddr = "203.0.113.5:51820".parse().unwrap();
        let new: SocketAddr = "203.0.113.6:51820".parse().unwrap();
        // Admitted by a member whose clock runs 5 s ahead of the node's
        let mut node = Roster::default();
        node.admit(Claim { endpoints: vec![old], ..claim("w-0", 1) }, mesh(), 10_000, COOLDOWN).unwrap();
        let mut peer = node.clone();

        // Within those 5 s the node's address changes, and again in the same millisecond
        assert!(node.set_endpoints("w-0", vec![new], 5_000));
        peer.merge(&node.to_vec());
        assert_eq!(peer.get("w-0").unwrap().endpoints, [new]);
        assert!(node.set_endpoints("w-0", vec![old], 5_000));
        peer.merge(&node.to_vec());
        assert_eq!(peer, node);
    }

    #[test]
    fn endpoints_stamped_alike_converge() {
        let theirs: SocketAddr = "203.0.113.9:51820".parse().unwrap();
        let own: SocketAddr = "203.0.113.5:51820".parse().unwrap();
        // The admitter and the node itself stamp different endpoints at the same moment
        let mut admitter = Roster::default();
        admitter.admit(claim("w-0", 1), mesh(), 1_000, COOLDOWN).unwrap();
        let mut node = admitter.clone();
        admitter.set_endpoints("w-0", vec![theirs], 5_000);
        node.set_endpoints("w-0", vec![own], 5_000);

        let mut a = admitter.clone();
        a.merge(&node.to_vec());
        let mut n = node.clone();
        n.merge(&admitter.to_vec());
        assert_eq!(a, n);

        // The node's own lost the tie: it stamps them again, and they spread
        assert_eq!(n.get("w-0").unwrap().endpoints, [theirs]);
        assert!(n.set_endpoints("w-0", vec![own], 5_000));
        a.merge(&n.to_vec());
        assert_eq!(a.get("w-0").unwrap().endpoints, [own]);
    }

    #[test]
    fn a_new_key_keeps_the_names_history() {
        let mut old = Roster::default();
        old.admit(claim("w-0", 1), mesh(), 1_000, COOLDOWN).unwrap();
        let mut new = old.clone();
        new.admit(claim("w-0", 2), mesh(), 100_000, COOLDOWN).unwrap();
        old.heartbeat("w-0", 150_000);
        old.merge(&new.to_vec());
        let m = old.get("w-0").unwrap();
        assert_eq!((m.wg_key, m.first_seen, m.heartbeat), (PubKey([2; 32]), 1_000, 150));
    }

    #[test]
    fn members_from_the_future_wait() {
        let skew = MAX_CLOCK_SKEW.as_millis() as u64;
        let mut theirs = Roster::default();
        theirs.admit(claim("w-0", 1), mesh(), 1_000, COOLDOWN).unwrap();
        let mut ours = theirs.clone();
        // Rejoined with a new key on a clock running far ahead
        let ahead = theirs.admit(claim("w-0", 2), mesh(), 1_000_000 + skew + 1, COOLDOWN).unwrap();

        let (changed, deferred) = ours.merge_received(&theirs.to_vec(), 1_000_000);
        assert!(!changed);
        assert_eq!(deferred, vec![("w-0".to_string(), Duration::from_millis(skew + 1))]);
        assert_eq!(ours.get("w-0").unwrap().wg_key, PubKey([1; 32]));

        // Within the skew it's taken
        let (changed, deferred) = ours.merge_received(&theirs.to_vec(), 1_000_001);
        assert!(changed && deferred.is_empty());
        assert_eq!(ours.get("w-0").unwrap(), &ahead);

        // Heartbeats and endpoints count too
        let mut beat = ahead.clone();
        beat.heartbeat = (1_000_001 + skew) / 1000 + 1;
        assert_eq!(ours.merge_received(&[beat], 1_000_001).1.len(), 1);
    }

    #[test]
    fn a_generation_far_ahead_holds_no_cooldown() {
        let mut r = Roster::default();
        r.admit(claim("w-0", 1), mesh(), 10_000_000, COOLDOWN).unwrap();
        // Our clock went back an hour: the name isn't stuck until it comes forward again
        let back = 10_000_000 - 3_600_000;
        let rejoined = r.admit(claim("w-0", 2), mesh(), back, COOLDOWN).unwrap();
        // And the change is stamped so other nodes take it
        assert_eq!(rejoined.generation, back);
    }

    #[test]
    fn expiry_spares_ourselves() {
        let mut r = Roster::default();
        r.admit(claim("me", 1), mesh(), 0, COOLDOWN).unwrap();
        r.admit(claim("w-0", 2), mesh(), 0, COOLDOWN).unwrap();
        let hour = Duration::from_secs(3600);
        assert_eq!(r.expire("me", 2 * 3600 * 1000, hour), vec!["w-0".to_string()]);
        assert!(!r.get("me").unwrap().removed);
    }

    #[test]
    fn names() {
        assert!(valid_name("staging-cp-0"));
        assert!(!valid_name("Staging"));
        assert!(!valid_name("-a"));
        assert!(!valid_name(""));
    }
}
