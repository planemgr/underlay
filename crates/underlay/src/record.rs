//! The cluster record: a few nodes a joining node can be admitted by, on the Mainline DHT.
//!
//! It lives under the cluster key derived from the join token, so any node can write it and
//! nobody without the token can. Its content is encrypted, so the DHT only sees opaque bytes.
//! Nodes with a public address add themselves while the list is short, and keep their entry
//! fresh; whoever publishes merges into the latest version.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chacha20poly1305::aead::{Aead, Generate, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pkarr::dns::Name;
use pkarr::dns::rdata::{RData, TXT};
use pkarr::{Client, Keypair, ResolvePolicy, SignedPacket};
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

    pub fn is_fresh(&self, now: u64, ttl: Duration) -> bool {
        now.saturating_sub(self.updated) < ttl.as_secs()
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
}

impl Discovery {
    /// `bootstrap` overrides the Mainline bootstrap nodes; for a private DHT (tests)
    pub fn new(token: JoinToken, bootstrap: &[String]) -> Result<Self> {
        let mut builder = Client::builder();
        if !bootstrap.is_empty() {
            builder.bootstrap(bootstrap);
        }
        let client = builder.build().context("starting the DHT client")?;
        Ok(Self { client, token })
    }

    /// The entry points in the latest record, or none if there is no record
    pub async fn resolve(&self) -> Result<Vec<EntryPoint>> {
        match self.client.resolve(&self.token.cluster_key(), ResolvePolicy::NetworkOnly).await {
            Ok(packet) => decode(&packet, &self.token),
            Err(pkarr::errors::ResolveError::NotFound) => Ok(vec![]),
            Err(e) => Err(e).context("resolving the cluster record"),
        }
    }

    pub async fn publish(&self, entry_points: &[EntryPoint]) -> Result<()> {
        let packet = encode(entry_points, &self.token)?;
        self.client.publish(&packet).await.context("publishing the cluster record")?;
        Ok(())
    }
}

/// Whether one record can hold these entry points: at most [`MAX_ENTRY_POINTS`], in one
/// packet. The packet's size doesn't depend on the keys, so any will do to find out.
pub fn fits(entry_points: &[EntryPoint]) -> bool {
    entry_points.len() <= MAX_ENTRY_POINTS && seal(entry_points, [0; 32], &Keypair::from_secret_key(&[0; 32])).is_ok()
}

fn encode(entry_points: &[EntryPoint], token: &JoinToken) -> Result<SignedPacket> {
    seal(entry_points, token.record_key(), &token.cluster_keypair())
}

/// The record, encrypted with `key` and signed with `keypair`
fn seal(entry_points: &[EntryPoint], key: [u8; 32], keypair: &Keypair) -> Result<SignedPacket> {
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
        let packet = encode(&entry_points, &token).unwrap();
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
        encode(&entry_points, &token).unwrap();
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

    #[test]
    fn fits_agrees_with_encode() {
        let token = token();
        for count in 1..=MAX_ENTRY_POINTS {
            for len in [8, 30, 36, 37, 45, 58, 59, 63] {
                let entry_points = named(count, len);
                assert_eq!(fits(&entry_points), encode(&entry_points, &token).is_ok(), "{count} x {len}");
            }
        }
    }
}
