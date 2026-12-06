//! Reading the cluster without joining it, for token holders that aren't nodes (the CLI and the
//! Terraform provider).
//!
//! Joining to read the roster would leave an entry for every reader in every node's roster
//! until it expired. Instead the reader asks the entry points in the cluster record over the
//! admission handshake, which answers token holders only and only with the key the record
//! names. It writes nothing: not the roster, not the record.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::net::TcpStream;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, timeout_at};

use crate::admission;
use crate::endpoints::is_public;
use crate::proto::{Query, QueryResponse};
use crate::record::{Discovery, EntryPoint};
use crate::roster::{Member, Roster};
use crate::token::JoinToken;

/// Once one entry point answered, how much longer the others get. Their rosters are merged in,
/// in case the first one's view is behind (it just restarted, say).
const GRACE: Duration = Duration::from_secs(1);
/// How long one reachability probe waits for a connection. Across the internet one takes well
/// under a second; this leaves room for two retransmitted SYNs (at one and three seconds).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The roster as the entry points in the cluster record know it, tombstones included
pub async fn roster(discovery: &Discovery, token: &JoinToken) -> Result<Roster> {
    let entries = discovery.resolve().await?;
    if entries.is_empty() {
        bail!(
            "there is no cluster record for this join token: no node with a public address has started the \
             cluster yet, or the token is another cluster's"
        );
    }
    let mut asking = JoinSet::new();
    for entry in entries {
        let token = token.clone();
        asking.spawn(async move { (entry.name.clone(), ask(&entry, &token).await) });
    }

    let mut roster = Roster::default();
    let mut errors = Vec::new();
    let mut until = None;
    loop {
        let next = match until {
            Some(until) => match timeout_at(until, asking.join_next()).await {
                Ok(next) => next,
                Err(_) => break,
            },
            None => asking.join_next().await,
        };
        let Some(joined) = next else { break };
        match joined? {
            (_, Ok(members)) => {
                for m in &members {
                    roster.merge_member(m);
                }
                until.get_or_insert_with(|| Instant::now() + GRACE);
            }
            (name, Err(e)) => errors.push(format!("{name}: {e:#}")),
        }
    }
    if until.is_none() {
        bail!("no entry point answered ({})", errors.join("; "));
    }
    Ok(roster)
}

/// The roster from one entry point, at the first of its addresses that answers
async fn ask(entry: &EntryPoint, token: &JoinToken) -> Result<Vec<Member>> {
    let mut last_error = None;
    for addr in entry.admission_addrs() {
        match admission::query(addr, entry.wg_key, token, Query::Roster).await {
            Ok(QueryResponse::Roster { members }) => return Ok(members),
            Ok(QueryResponse::Refused { reason }) => bail!("refused: {reason}"),
            Err(e) => last_error = Some(e),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no public endpoint")))
}

/// The first public address, of the first of `names` with one, that accepts a TCP connection
/// on `port`. Every address is probed at once; the answer still follows the order given.
pub async fn first_reachable(roster: &Roster, names: &[String], port: u16, deadline: Instant) -> Option<IpAddr> {
    let candidates: Vec<IpAddr> = names
        .iter()
        .filter_map(|name| roster.get(name).filter(|m| !m.removed))
        .flat_map(|m| m.addresses().into_iter().filter(|ip| is_public(*ip)))
        .collect();
    let mut probes =
        Probes(candidates.iter().map(|ip| tokio::spawn(connects(SocketAddr::new(*ip, port), deadline))).collect());
    for (ip, probe) in candidates.iter().zip(probes.0.iter_mut()) {
        if probe.await.unwrap_or(false) {
            return Some(*ip);
        }
    }
    None
}

async fn connects(addr: SocketAddr, deadline: Instant) -> bool {
    let until = deadline.min(Instant::now() + CONNECT_TIMEOUT);
    matches!(timeout_at(until, TcpStream::connect(addr)).await, Ok(Ok(_)))
}

/// Probes still running once the answer is known are stopped
struct Probes(Vec<JoinHandle<bool>>);

impl Drop for Probes {
    fn drop(&mut self) {
        self.0.iter().for_each(JoinHandle::abort);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::PubKey;

    fn member_at(name: &str, endpoint: &str) -> Member {
        Member {
            name: name.into(),
            wg_key: PubKey([1; 32]),
            mesh_ip: "100.64.0.1".parse().unwrap(),
            probe: 0,
            first_seen: 0,
            generation: 0,
            removed: false,
            heartbeat: 0,
            endpoints: vec![endpoint.parse().unwrap()],
            endpoints_at: 0,
        }
    }

    #[tokio::test]
    async fn first_reachable_follows_the_order_given() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // 127.0.0.1 isn't public, so it is never probed; 192.0.2.1 (TEST-NET-1) never answers
        let mut roster = Roster::default();
        roster.merge_member(&member_at("private", "127.0.0.1:51820"));
        roster.merge_member(&member_at("silent", "192.0.2.1:51820"));
        let names = ["missing", "private"].map(String::from);
        let soon = Instant::now() + Duration::from_millis(300);
        assert_eq!(first_reachable(&roster, &names, port, soon).await, None);
        let names = ["silent"].map(String::from);
        let started = Instant::now();
        assert_eq!(first_reachable(&roster, &names, port, Instant::now() + Duration::from_millis(300)).await, None);
        assert!(started.elapsed() < Duration::from_secs(2), "the deadline bounds the probes");
    }
}
