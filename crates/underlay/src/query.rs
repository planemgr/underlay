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
use tokio::time::{Instant, timeout, timeout_at};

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
/// How long one address of an entry point gets before the next is tried alongside it: room for
/// the handshake and answer over a long round trip, short next to the read timeouts callers set
const STAGGER: Duration = Duration::from_millis(500);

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
    gather(asking).await
}

/// The entry points' answers merged: all of them, or what arrived within `GRACE` of the first
async fn gather(mut asking: JoinSet<(String, Result<Vec<Member>>)>) -> Result<Roster> {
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
        match joined {
            Ok((_, Ok(members))) => {
                for m in &members {
                    roster.merge_member(m);
                }
                until.get_or_insert_with(|| Instant::now() + GRACE);
            }
            Ok((name, Err(e))) => errors.push(format!("{name}: {e:#}")),
            // A panic asking one entry point costs only its answer
            Err(e) => errors.push(format!("asking an entry point failed: {e}")),
        }
    }
    if until.is_none() {
        bail!("no entry point answered ({})", errors.join("; "));
    }
    Ok(roster)
}

/// The roster from one entry point, at the first of its addresses that answers
async fn ask(entry: &EntryPoint, token: &JoinToken) -> Result<Vec<Member>> {
    ask_at(entry.admission_addrs(), entry.wg_key, token).await
}

/// The roster from the first of `addrs` (all one node's) that answers. As in Happy Eyeballs,
/// the addresses are tried in order, each `STAGGER` after the last or as soon as it fails, so
/// one that silently drops packets delays the answer by `STAGGER`, not by a whole timeout.
async fn ask_at(addrs: Vec<SocketAddr>, wg_key: [u8; 32], token: &JoinToken) -> Result<Vec<Member>> {
    let mut waiting = addrs.into_iter();
    // Attempts still running when an answer arrives are aborted with the set
    let mut attempts = JoinSet::new();
    let mut last_error = None;
    loop {
        if let Some(addr) = waiting.next() {
            let token = token.clone();
            attempts.spawn(async move { admission::query(addr, wg_key, &token, Query::Roster).await });
        }
        let finished = if waiting.len() == 0 {
            match attempts.join_next().await {
                Some(finished) => finished,
                None => break,
            }
        } else {
            match timeout(STAGGER, attempts.join_next()).await {
                Ok(Some(finished)) => finished,
                // Time to start the next address alongside
                _ => continue,
            }
        };
        match finished {
            Ok(Ok(QueryResponse::Roster { members })) => return Ok(members),
            Ok(Ok(QueryResponse::Refused { reason })) => bail!("refused: {reason}"),
            Ok(Err(e)) => last_error = Some(e),
            Err(e) => last_error = Some(e.into()),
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

    /// Answers queries with one member
    struct OneMember;

    impl admission::Handler for OneMember {
        fn admit(&self, _: crate::proto::AdmissionRequest, _: SocketAddr) -> crate::proto::AdmissionResponse {
            unreachable!()
        }

        fn query(&self, _: Query, _: SocketAddr) -> QueryResponse {
            QueryResponse::Roster { members: vec![member_at("node-0", "203.0.113.1:51820")] }
        }
    }

    /// A port nothing listens on
    async fn closed_port() -> SocketAddr {
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap()
    }

    #[tokio::test]
    async fn ask_doesnt_wait_out_an_address_that_never_answers() {
        let token = crate::token::test_token();
        let private = crate::util::PrivateKey::generate();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let answers = listener.local_addr().unwrap();
        tokio::spawn(admission::serve(listener, private.0, token.clone(), 60, std::sync::Arc::new(OneMember)));
        // Takes the connection (into its backlog) but never says a word, like a node behind a
        // firewall that drops packets would never answer either
        let stalls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

        let started = Instant::now();
        let addrs = vec![stalls.local_addr().unwrap(), closed_port().await, answers];
        let members = ask_at(addrs, private.public().0, &token).await.unwrap();
        assert_eq!(members.len(), 1);
        assert!(started.elapsed() < Duration::from_secs(3), "took {:?}", started.elapsed());

        let err = ask_at(vec![closed_port().await], private.public().0, &token).await.unwrap_err();
        assert!(format!("{err:#}").contains("connecting to"), "{err:#}");
        drop(stalls);
    }

    #[tokio::test]
    async fn gather_keeps_the_answers_when_a_task_fails() {
        let mut asking = JoinSet::new();
        asking.spawn(async { (String::from("node-0"), Ok(vec![member_at("node-0", "203.0.113.1:51820")])) });
        asking.spawn(async { panic!("deserializing") });
        assert!(gather(asking).await.unwrap().get("node-0").is_some());

        let mut asking = JoinSet::new();
        asking.spawn(async { (String::from("node-0"), Err(anyhow!("refused: nope"))) });
        asking.spawn(async { panic!("deserializing") });
        let err = format!("{:#}", gather(asking).await.unwrap_err());
        assert!(err.contains("node-0: refused: nope") && err.contains("panicked"), "{err}");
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
