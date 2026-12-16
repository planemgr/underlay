//! The cluster record: a few nodes a joining node can be admitted by, on the Mainline DHT.
//!
//! It lives under the cluster key derived from the join token, so any node can write it and
//! nobody without the token can. Its content is encrypted, so the DHT only sees opaque bytes.
//! Nodes with a public address add themselves while the list is short, and keep their entry
//! fresh; whoever publishes merges into the latest version.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, Generate, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pkarr::dns::Name;
use pkarr::dns::rdata::{RData, TXT};
use pkarr::{Client, Keypair, ResolvePolicy, SignedPacket, Timestamp};
use serde::{Deserialize, Serialize};

use crate::token::JoinToken;

const RECORD_NAME: &str = "_underlay";
const RECORD_TTL: u32 = 300;
const RECORD_VERSION: u8 = 2;
/// Entry points per record at most. Fewer fit when their names are long: the record is one
/// pkarr packet, and with an IPv4 and an IPv6 endpoint each, 6 fit with names of up to 36
/// characters and 4 with any name. See [`fits`].
pub const MAX_ENTRY_POINTS: usize = 6;

/// A node that admits others.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPoint {
    pub name: String,
    /// WireGuard public key, also the static key of its admission handshake
    pub wg_key: [u8; 32],
    /// Its public WireGuard endpoints
    pub endpoints: Vec<SocketAddr>,
    pub admission_port: u16,
    /// Unix seconds of the entry's last refresh
    pub updated: u64,
}

impl EntryPoint {
    /// Where its admission endpoint listens, one per WireGuard endpoint
    pub fn admission_addrs(&self) -> Vec<SocketAddr> {
        self.endpoints.iter().map(|e| SocketAddr::new(e.ip(), self.admission_port)).collect()
    }
}

/// When this node saw each entry point refreshed, by its own clock. Entry points are stamped by
/// their nodes' clocks, and ours may be ahead of theirs or behind by any amount. Judged by our
/// clock, a node running behind would take every other entry point as stamped ahead and drop
/// them all from the record, and a node running ahead would take them all as long stale. Yet an
/// entry point stamped ahead can't count as fresh by its stamp: it would stay fresh until that
/// time came, long after its node is gone. So an entry point ages from when we see its stamp
/// change. Its stamp counts only when we first see it, and only to make it older: as old as
/// its stamp says if that is in our past, else just refreshed.
#[derive(Debug, Default)]
pub struct Sightings(HashMap<[u8; 32], Sighting>);

#[derive(Debug)]
struct Sighting {
    /// The latest stamp seen
    updated: u64,
    /// When it was refreshed, by our clock
    refreshed: u64,
    /// When a record last listed it, by our clock
    listed: u64,
}

impl Sightings {
    /// Notes the entry points of a record read at `now`. One left out of the record is forgotten
    /// `ttl` later: until then, if its node adds it back with a later stamp, it counts as
    /// refreshed then, whatever the stamp.
    pub fn note(&mut self, entries: &[EntryPoint], now: u64, ttl: Duration) {
        for e in entries {
            let refreshed = self.refreshed(e, now);
            let updated = self.0.get(&e.wg_key).map_or(e.updated, |s| s.updated.max(e.updated));
            self.0.insert(e.wg_key, Sighting { updated, refreshed, listed: now });
        }
        self.0.retain(|_, s| now.saturating_sub(s.listed) < ttl.as_secs());
    }

    /// Whether `e` was refreshed within `ttl` before `now`, as we saw it. One not noted yet is
    /// judged as if noted at `now`.
    pub fn is_fresh(&self, e: &EntryPoint, now: u64, ttl: Duration) -> bool {
        now.saturating_sub(self.refreshed(e, now)) < ttl.as_secs()
    }

    /// When `e` was refreshed, by our clock
    fn refreshed(&self, e: &EntryPoint, now: u64) -> u64 {
        match self.0.get(&e.wg_key) {
            // Unchanged, or an older copy of it (from a DHT node that missed later records)
            Some(s) if e.updated <= s.updated => s.refreshed,
            // Stamped later: its node refreshed it since
            Some(_) => now,
            None => e.updated.min(now),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RecordBody {
    version: u8,
    entry_points: Vec<EntryPoint>,
}

/// Reads and writes the cluster record.
pub struct Discovery {
    client: Client,
    token: JoinToken,
    /// The timestamp of the latest record seen, read or published: microseconds, 0 before any
    latest: AtomicU64,
}

impl Discovery {
    /// `bootstrap` overrides the Mainline bootstrap nodes; for a private DHT (tests)
    pub fn new(token: JoinToken, bootstrap: &[String]) -> Result<Self> {
        let mut builder = Client::builder();
        if !bootstrap.is_empty() {
            builder.bootstrap(bootstrap);
        }
        let client = builder.build().context("starting the DHT client")?;
        Ok(Self { client, token, latest: AtomicU64::new(0) })
    }

    /// The entry points in the latest record, or none if there is no record
    pub async fn resolve(&self) -> Result<Vec<EntryPoint>> {
        match self.client.resolve(&self.token.cluster_key(), ResolvePolicy::NetworkOnly).await {
            Ok(packet) => {
                self.latest.fetch_max(packet.timestamp().as_u64(), Ordering::Relaxed);
                decode(&packet, &self.token)
            }
            Err(pkarr::errors::ResolveError::NotFound) => Ok(vec![]),
            Err(e) => Err(e).context("resolving the cluster record"),
        }
    }

    /// Publishes a record of `entry_points`, stamped after the latest one seen. The timestamp is
    /// the record's sequence number on the DHT, and DHT nodes (and pkarr's cache) refuse one
    /// stamped earlier than what they hold: stamped by our clock alone, one record from a clock
    /// running ahead would lock every other node out until that time came.
    pub async fn publish(&self, entry_points: &[EntryPoint]) -> Result<()> {
        let timestamp = next_timestamp(self.latest.load(Ordering::Relaxed), Timestamp::now());
        let packet = encode(entry_points, &self.token, timestamp)?;
        self.client.publish(&packet).await.context("publishing the cluster record")?;
        self.latest.fetch_max(timestamp.as_u64(), Ordering::Relaxed);
        Ok(())
    }
}

/// The timestamp of a record that follows one stamped `latest`: `now`, unless that isn't later
fn next_timestamp(latest: u64, now: Timestamp) -> Timestamp {
    now.max(Timestamp::from(latest) + 1)
}

/// Whether one record can hold these entry points: at most [`MAX_ENTRY_POINTS`], in one
/// packet. The packet's size doesn't depend on the keys, so any will do to find out.
pub fn fits(entry_points: &[EntryPoint]) -> bool {
    let keypair = Keypair::from_secret_key(&[0; 32]);
    entry_points.len() <= MAX_ENTRY_POINTS && seal(entry_points, [0; 32], &keypair, Timestamp::from(0)).is_ok()
}

fn encode(entry_points: &[EntryPoint], token: &JoinToken, timestamp: Timestamp) -> Result<SignedPacket> {
    seal(entry_points, token.record_key(), &token.cluster_keypair(), timestamp)
}

/// The record, encrypted with `key`, stamped `timestamp` and signed with `keypair`
fn seal(entry_points: &[EntryPoint], key: [u8; 32], keypair: &Keypair, timestamp: Timestamp) -> Result<SignedPacket> {
    let body = RecordBody { version: RECORD_VERSION, entry_points: entry_points.to_vec() };
    let plain = postcard::to_stdvec(&body)?;
    let cipher = XChaCha20Poly1305::new(&key.into());
    let nonce = XNonce::generate();
    let mut sealed = nonce.to_vec();
    sealed.extend(cipher.encrypt(&nonce, plain.as_slice()).map_err(|_| anyhow::anyhow!("encrypting the record"))?);
    let text = STANDARD_NO_PAD.encode(sealed);

    let txt = TXT::try_from(text.as_str())?;
    SignedPacket::builder()
        .txt(Name::new_unchecked(RECORD_NAME), txt, RECORD_TTL)
        .timestamp(timestamp)
        .sign(keypair)
        .context("signing the cluster record (too many entry points for one packet?)")
}

fn decode(packet: &SignedPacket, token: &JoinToken) -> Result<Vec<EntryPoint>> {
    let Some(rr) = packet.resource_records(RECORD_NAME).next() else {
        bail!("the cluster record has no {RECORD_NAME} entry");
    };
    let RData::TXT(txt) = &rr.rdata else {
        bail!("the cluster record's {RECORD_NAME} entry is not TXT");
    };
    let text = String::try_from(txt.clone()).context("the cluster record is not text")?;
    let sealed = STANDARD_NO_PAD.decode(text).context("the cluster record is not base64")?;
    if sealed.len() < 24 {
        bail!("the cluster record is too short");
    }
    let (nonce, ciphertext) = sealed.split_at(24);
    let nonce = XNonce::try_from(nonce).context("the cluster record nonce is malformed")?;
    let cipher = XChaCha20Poly1305::new(&token.record_key().into());
    let plain = cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| anyhow::anyhow!("the cluster record doesn't decrypt with this join token"))?;
    let body: RecordBody = postcard::from_bytes(&plain).context("the cluster record is malformed")?;
    if body.version != RECORD_VERSION {
        bail!("unsupported cluster record version {}", body.version);
    }
    Ok(body.entry_points)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> JoinToken {
        crate::token::test_token()
    }

    fn entry_point(name: &str, key: u8) -> EntryPoint {
        EntryPoint {
            name: name.into(),
            wg_key: [key; 32],
            endpoints: vec!["203.0.113.1:51820".parse().unwrap(), "[2001:db8::1]:51820".parse().unwrap()],
            admission_port: 51821,
            updated: 1_800_000_000,
        }
    }

    #[test]
    fn round_trip() {
        let token = token();
        let entry_points = vec![entry_point("cp-0", 1), entry_point("cp-1", 2)];
        let packet = encode(&entry_points, &token, Timestamp::now()).unwrap();
        assert_eq!(decode(&packet, &token).unwrap(), entry_points);
        // Another cluster's token can't read it
        assert!(decode(&packet, &self::token()).is_err());
    }

    /// `count` entry points with names `len` characters long
    fn named(count: usize, len: usize) -> Vec<EntryPoint> {
        (0..count as u8).map(|i| entry_point(&format!("{:x<1$}{i}", "n", len - 1), i)).collect()
    }

    #[test]
    fn fits_max_entry_points() {
        let token = token();
        let entry_points: Vec<_> =
            (0..MAX_ENTRY_POINTS as u8).map(|i| entry_point(&format!("staging-worker-{i}"), i)).collect();
        assert!(fits(&entry_points));
        encode(&entry_points, &token, Timestamp::now()).unwrap();
        // The ones MAX_ENTRY_POINTS promises
        assert!(fits(&named(MAX_ENTRY_POINTS, 36)));
        assert!(fits(&named(4, 63)));
        // Never more, however short their names
        assert!(!fits(&named(MAX_ENTRY_POINTS + 1, 2)));
    }

    #[test]
    fn long_names_fit_fewer() {
        // Cloud hostnames such as GKE's: six don't fit, five do
        let gke = |i| entry_point(&format!("gke-prod-cluster-default-pool-1a2b3c4d-x7k{i}"), i);
        assert!(!fits(&(0..6).map(gke).collect::<Vec<_>>()));
        assert!(fits(&(0..5).map(gke).collect::<Vec<_>>()));
    }

    const TTL: Duration = Duration::from_secs(3600);
    const NOW: u64 = 1_800_000_000;
    const DAY: u64 = 24 * 60 * 60;

    fn stamped(updated: u64) -> EntryPoint {
        EntryPoint { updated, ..entry_point("cp-0", 1) }
    }

    #[test]
    fn a_stamp_in_our_past_ages_an_entry_point() {
        let ttl = TTL.as_secs();
        let mut seen = Sightings::default();
        seen.note(&[stamped(NOW - ttl + 1)], NOW, TTL);
        assert!(seen.is_fresh(&stamped(NOW - ttl + 1), NOW, TTL));
        assert!(!seen.is_fresh(&stamped(NOW - ttl + 1), NOW + 1, TTL));
        // One not noted is judged the same
        let none = Sightings::default();
        assert!(none.is_fresh(&stamped(NOW - ttl + 1), NOW, TTL));
        assert!(!none.is_fresh(&stamped(NOW - ttl), NOW, TTL));
    }

    #[test]
    fn a_stamp_ahead_of_us_ages_from_when_we_saw_it() {
        let ttl = TTL.as_secs();
        // Its node's clock runs a day ahead, or ours a day behind: we can't tell which
        let ahead = stamped(NOW + DAY);
        let mut seen = Sightings::default();
        seen.note(std::slice::from_ref(&ahead), NOW, TTL);
        assert!(seen.is_fresh(&ahead, NOW, TTL));
        // Left as it is, it goes stale like any other, not a day later
        seen.note(std::slice::from_ref(&ahead), NOW + ttl - 1, TTL);
        assert!(seen.is_fresh(&ahead, NOW + ttl - 1, TTL));
        assert!(!seen.is_fresh(&ahead, NOW + ttl, TTL));

        // Refreshed by its node, it stays fresh
        let mut seen = Sightings::default();
        seen.note(std::slice::from_ref(&ahead), NOW, TTL);
        let refreshed = stamped(NOW + DAY + ttl / 3);
        seen.note(std::slice::from_ref(&refreshed), NOW + ttl / 3, TTL);
        assert!(seen.is_fresh(&refreshed, NOW + ttl, TTL));
        assert!(!seen.is_fresh(&refreshed, NOW + ttl / 3 + ttl, TTL));
    }

    #[test]
    fn a_refresh_we_saw_counts_whatever_the_stamp() {
        let ttl = TTL.as_secs();
        // Its node's clock runs two hours behind ours: by its stamp, stale when we first see it
        let behind = |at: u64| stamped(at - 2 * ttl);
        let mut seen = Sightings::default();
        seen.note(&[behind(NOW)], NOW, TTL);
        assert!(!seen.is_fresh(&behind(NOW), NOW, TTL));
        // So we drop it, and its node adds it back
        seen.note(&[], NOW + 120, TTL);
        seen.note(&[behind(NOW + 120)], NOW + 240, TTL);
        assert!(seen.is_fresh(&behind(NOW + 120), NOW + 240 + ttl - 1, TTL));
        assert!(!seen.is_fresh(&behind(NOW + 120), NOW + 240 + ttl, TTL));
    }

    #[test]
    fn an_older_copy_is_no_refresh() {
        let ttl = TTL.as_secs();
        let mut seen = Sightings::default();
        seen.note(&[stamped(NOW)], NOW, TTL);
        seen.note(&[stamped(NOW + 600)], NOW + 600, TTL);
        // A DHT node that missed the latest record serves the one before, then the latest again
        seen.note(&[stamped(NOW)], NOW + 720, TTL);
        seen.note(&[stamped(NOW + 600)], NOW + 840, TTL);
        for e in [stamped(NOW), stamped(NOW + 600)] {
            assert!(seen.is_fresh(&e, NOW + 600 + ttl - 1, TTL));
            assert!(!seen.is_fresh(&e, NOW + 600 + ttl, TTL));
        }
    }

    #[test]
    fn one_left_out_is_forgotten_a_ttl_later() {
        let ttl = TTL.as_secs();
        let behind = |at: u64| stamped(at - 2 * ttl);
        let mut seen = Sightings::default();
        seen.note(&[behind(NOW)], NOW, TTL);
        seen.note(&[], NOW + ttl, TTL);
        // Added back, it is seen as for the first time: by its stamp
        seen.note(&[behind(NOW + ttl)], NOW + ttl, TTL);
        assert!(!seen.is_fresh(&behind(NOW + ttl), NOW + ttl, TTL));
    }

    #[test]
    fn records_follow_the_latest_one_seen() {
        let now = Timestamp::from(1_800_000_000_000_000);
        // None seen, or an older one
        assert_eq!(next_timestamp(0, now), now);
        assert_eq!(next_timestamp(now.as_u64() - 1, now), now);
        // Stamped by a clock running ahead, or by ours before it went back
        assert_eq!(next_timestamp(now.as_u64(), now), now + 1);
        let a_year_ahead = now.as_u64() + YEAR_MICROS;
        assert_eq!(next_timestamp(a_year_ahead, now).as_u64(), a_year_ahead + 1);
        assert_eq!(next_timestamp(u64::MAX, now).as_u64(), u64::MAX);
    }

    const YEAR_MICROS: u64 = 365 * 24 * 60 * 60 * 1_000_000;

    /// A Discovery on `testnet`, its DHT socket on loopback at a port the OS picks. Left to
    /// mainline, it binds 0.0.0.0:6881 if it can, and Windows lets it while a testnet node
    /// holds 127.0.0.1:6881: replies to it then go to that node, and it hears none.
    fn on_testnet(token: JoinToken, testnet: &mainline::Testnet) -> Discovery {
        let client = Client::builder()
            .bootstrap(&testnet.bootstrap)
            .dht(|dht| {
                dht.bind_address = Some(std::net::Ipv4Addr::LOCALHOST);
                dht.port = Some(0);
                dht
            })
            .build()
            .unwrap();
        Discovery { client, token, latest: AtomicU64::new(0) }
    }

    /// A record stamped by a clock a year ahead doesn't lock other nodes out of the record
    #[tokio::test(flavor = "multi_thread")]
    async fn a_record_from_the_future_doesnt_freeze_the_record() {
        let testnet = mainline::Testnet::builder(5).bind_address(std::net::Ipv4Addr::LOCALHOST).build().unwrap();
        let token = token();
        let ahead = on_testnet(token.clone(), &testnet);
        let packet = encode(&[entry_point("ahead", 1)], &token, Timestamp::now() + YEAR_MICROS).unwrap();
        ahead.client.publish(&packet).await.unwrap();

        let other = on_testnet(token, &testnet);
        assert_eq!(other.resolve().await.unwrap(), [entry_point("ahead", 1)]);
        other.publish(&[entry_point("other", 2)]).await.unwrap();
        assert_eq!(other.resolve().await.unwrap(), [entry_point("other", 2)]);
        // And again, on top of its own
        other.publish(&[entry_point("other", 2), entry_point("third", 3)]).await.unwrap();
        assert_eq!(ahead.resolve().await.unwrap(), [entry_point("other", 2), entry_point("third", 3)]);
    }

    #[test]
    fn fits_agrees_with_encode() {
        let token = token();
        for count in 1..=MAX_ENTRY_POINTS {
            for len in [8, 30, 36, 37, 45, 58, 59, 63] {
                let entry_points = named(count, len);
                assert_eq!(
                    fits(&entry_points),
                    encode(&entry_points, &token, Timestamp::now()).is_ok(),
                    "{count} x {len}"
                );
            }
        }
    }
}
