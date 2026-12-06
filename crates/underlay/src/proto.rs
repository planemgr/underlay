//! Messages between nodes, and their framing.
//!
//! Two channels carry them:
//!
//! - **admission** (TCP on a node's public address): a joining node isn't a WireGuard peer yet,
//!   so it can't use the mesh. One Noise handshake carries the request and the answer (see
//!   `admission`). A token holder that doesn't join (the Terraform provider) asks its queries
//!   here too, the only port open to non-members.
//! - **the mesh API** (TCP on a node's mesh address, over WireGuard): nodes exchange rosters
//!   through it. WireGuard already authenticates the sender, so the source address identifies
//!   the caller, as in innernet.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::roster::Member;
use crate::util::PubKey;

/// Requests and responses larger than this are refused (a roster of thousands of nodes fits)
pub const MAX_FRAME: usize = 8 << 20;
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The pause after a failed accept. Errors like running out of file descriptors last, and
/// would otherwise turn the accept loop into a busy loop that floods the log.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionRequest {
    pub name: String,
    pub wg_key: PubKey,
    /// The node's own interface addresses with its WireGuard port
    pub endpoints: Vec<SocketAddr>,
    /// The address (probe, first seen) the node already holds in another partition
    pub hint: Option<(u32, u64)>,
}

#[derive(Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant, reason = "built once per admission")]
pub enum AdmissionResponse {
    Accepted {
        /// The node's own entry
        member: Member,
        /// The admitting node, the first peer to bring up and pull the roster from
        admitter: Member,
    },
    Refused {
        reason: String,
    },
}

/// A question for a member, from a token holder that doesn't join: reading the roster this way
/// leaves no entry behind, where joining would add one to every node's roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "query", rename_all = "snake_case")]
pub enum Query {
    /// Every member the node knows, tombstones included
    Roster,
}

#[derive(Debug, Serialize, Deserialize)]
pub enum QueryResponse {
    Roster { members: Vec<Member> },
    Refused { reason: String },
}

/// What the third message of the admission handshake carries. Untagged, so an admission request
/// reads the same as before queries existed, both ways: nodes of either version admit each other.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant, reason = "built once per connection")]
pub enum AdmissionMessage {
    Admission(AdmissionRequest),
    Query(Query),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ApiRequest {
    /// Here are members (all of ours, or the ones that just changed); send yours back
    Sync { members: Vec<Member> },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ApiResponse {
    Sync {
        members: Vec<Member>,
    },
    /// The caller isn't a live member
    Unknown {
        caller: IpAddr,
    },
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= MAX_FRAME, "frame too large");
    w.write_u32(bytes.len() as u32).await?;
    w.write_all(bytes).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let len = r.read_u32().await? as usize;
    ensure!(len <= max.min(MAX_FRAME), "frame of {len} bytes is too large");
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn write_json<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, value: &T) -> Result<()> {
    write_frame(w, &serde_json::to_vec(value)?).await
}

pub async fn read_json<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<T> {
    let bytes = read_frame(r, MAX_FRAME).await?;
    serde_json::from_slice(&bytes).context("malformed message")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::PubKey;

    #[test]
    fn admission_requests_read_as_before() {
        let req = AdmissionRequest { name: "w-0".into(), wg_key: PubKey([1; 32]), endpoints: vec![], hint: None };
        let before = serde_json::to_vec(&req).unwrap();
        assert_eq!(serde_json::to_vec(&AdmissionMessage::Admission(req)).unwrap(), before);
        assert!(matches!(serde_json::from_slice(&before).unwrap(), AdmissionMessage::Admission(r) if r.name == "w-0"));

        let query = serde_json::to_vec(&AdmissionMessage::Query(Query::Roster)).unwrap();
        assert_eq!(query, br#"{"query":"roster"}"#);
        assert!(matches!(serde_json::from_slice(&query).unwrap(), AdmissionMessage::Query(Query::Roster)));
        // What a node that predates queries makes of one: a malformed request, which it drops
        assert!(serde_json::from_slice::<AdmissionRequest>(&query).is_err());
    }
}
