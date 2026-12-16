//! underlay: reads an underlay cluster from the shell without joining it, like the Terraform
//! provider does, over the admission handshake to the entry points in the cluster record (see
//! `underlay::query`). It needs the join token, not WireGuard, root or a running daemon.

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use serde_json::json;
use tokio::time::{Instant, timeout_at};
use underlay::record::Discovery;
use underlay::roster::{Member, Roster, valid_name};
use underlay::token::JoinToken;
use underlay::util::now_secs;

/// Far more than a read needs, and far from where adding it to the clock could overflow
const MAX_TIMEOUT_SECS: u64 = 24 * 3600;

/// Read an underlay cluster's roster without joining it.
///
/// The join token is read from UNDERLAY_JOIN_TOKEN, or from --join-token-file. It is never taken
/// on the command line, where every user on the machine could read it.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// A file holding the join token, `-` for standard input [default: UNDERLAY_JOIN_TOKEN]
    #[arg(long, global = true, value_name = "PATH")]
    join_token_file: Option<PathBuf>,

    /// DHT bootstrap nodes, for a private DHT [default: public Mainline nodes]
    #[arg(long, global = true, env = "UNDERLAY_DHT_BOOTSTRAP", value_name = "HOST:PORT", value_delimiter = ',')]
    dht_bootstrap: Vec<String>,

    /// Seconds to wait for the query, and the probing, altogether (at most a day)
    #[arg(long, global = true, value_name = "SECS", default_value_t = 30, value_parser = clap::value_parser!(u64).range(..=MAX_TIMEOUT_SECS))]
    timeout: u64,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the cluster's members
    Roster {
        /// Include removed members
        #[arg(long)]
        all: bool,
        /// One JSON object per member, with the fields of the Terraform provider's `members`
        #[arg(long)]
        json: bool,
    },
    /// Print the first public address of NAMES that accepts a TCP connection
    ///
    /// The first public address, of the first of NAMES with one, that accepts a TCP connection
    /// on PORT. Only a connect: nothing is assumed about what listens there. Exits with 1 if
    /// none does.
    Reachable {
        /// The port to connect to
        #[arg(long, short)]
        port: u16,
        /// Node names, in order of preference
        #[arg(required = true, value_parser = node_name)]
        names: Vec<String>,
    },
}

/// A node name as the daemon reads UNDERLAY_NAME
fn node_name(name: &str) -> Result<String, String> {
    let name = name.trim().to_lowercase();
    match valid_name(&name) {
        true => Ok(name),
        false => Err("node names are DNS labels: letters, digits and dashes".into()),
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                // The DHT client logs what the query reports anyway, or doesn't matter to it
                .unwrap_or_else(|_| "warn,mainline=off,pkarr=off".into()),
        )
        .init();
    let cli = Cli::parse();
    let result = tokio::runtime::Runtime::new().map_err(anyhow::Error::from).and_then(|rt| rt.block_on(run(cli)));
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("underlay: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let token = join_token(cli.join_token_file.as_deref())?;
    let timeout = Duration::from_secs(cli.timeout);
    let deadline = Instant::now() + timeout;
    let discovery = Discovery::new(token.clone(), &bootstrap_nodes(&cli.dht_bootstrap))?;
    let roster = timeout_at(deadline, underlay::query::roster(&discovery, &token))
        .await
        .map_err(|_| anyhow!("no member answered within {timeout:?}"))?
        .context("reading the roster")?;

    match cli.command {
        Command::Roster { all, json } => {
            let members: Vec<Member> = roster.to_vec().into_iter().filter(|m| all || !m.removed).collect();
            if json {
                for m in &members {
                    println!("{}", member_json(m));
                }
            } else {
                print_table(&members, all);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Reachable { port, names } => {
            match underlay::query::first_reachable(&roster, &names, port, deadline).await {
                Some(ip) => {
                    println!("{ip}");
                    Ok(ExitCode::SUCCESS)
                }
                None => {
                    eprintln!("underlay: {}", unreachable_reason(&roster, &names, port));
                    Ok(ExitCode::FAILURE)
                }
            }
        }
    }
}

/// The bootstrap nodes as the daemon reads UNDERLAY_DHT_BOOTSTRAP, so one underlay.conf serves both
fn bootstrap_nodes(given: &[String]) -> Vec<String> {
    given.iter().map(|node| node.trim()).filter(|node| !node.is_empty()).map(String::from).collect()
}

fn join_token(file: Option<&std::path::Path>) -> Result<JoinToken> {
    let text = match file {
        Some(path) if path.as_os_str() == "-" => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).context("reading the join token from standard input")?;
            text
        }
        Some(path) => {
            std::fs::read_to_string(path).with_context(|| format!("reading the join token from {}", path.display()))?
        }
        None => match std::env::var("UNDERLAY_JOIN_TOKEN") {
            Ok(text) => text,
            Err(_) => bail!("no join token: set UNDERLAY_JOIN_TOKEN or pass --join-token-file"),
        },
    };
    JoinToken::decode(text.trim())
}

/// The Terraform provider's member object, so scripts and HCL see the same fields
fn member_json(m: &Member) -> serde_json::Value {
    json!({
        "name": m.name,
        "mesh_ip": m.mesh_ip.to_string(),
        "probe": m.probe,
        "first_seen": m.first_seen,
        "generation": m.generation,
        "removed": m.removed,
        "heartbeat": m.heartbeat,
        "endpoints_at": m.endpoints_at,
        "wg_key": m.wg_key.to_string(),
        "endpoints": m.endpoints.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "addresses": m.addresses().iter().map(ToString::to_string).collect::<Vec<_>>(),
    })
}

fn print_table(members: &[Member], all: bool) {
    let now = now_secs();
    let mut rows = vec![["NAME".to_string(), "MESH IP".into(), "HEARTBEAT".into(), "ADDRESSES".into()]];
    for m in members {
        let seen = match m.removed {
            true => "removed".to_string(),
            false => ago(now.saturating_sub(m.heartbeat)),
        };
        let addresses = m.addresses().iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
        rows.push([m.name.clone(), m.mesh_ip.to_string(), seen, addresses]);
    }
    if rows.len() == 1 {
        eprintln!("underlay: the roster is empty{}", if all { "" } else { " (--all shows removed members)" });
        return;
    }
    let widths: Vec<usize> = (0..3).map(|i| rows.iter().map(|r| r[i].len()).max().unwrap_or(0)).collect();
    for [name, ip, seen, addresses] in &rows {
        println!("{name:w0$}  {ip:w1$}  {seen:w2$}  {addresses}", w0 = widths[0], w1 = widths[1], w2 = widths[2]);
    }
}

fn ago(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s ago"),
        60..3600 => format!("{}m ago", secs / 60),
        3600..86400 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86400),
    }
}

/// Why no address answered, as specific as the roster allows
fn unreachable_reason(roster: &Roster, names: &[String], port: u16) -> String {
    let known: Vec<&str> =
        names.iter().filter(|n| roster.get(n).is_some_and(|m| !m.removed)).map(String::as_str).collect();
    match known.is_empty() {
        true => format!("none of {} is a member of the cluster", names.join(", ")),
        false => format!("no public address of {} accepted a connection on port {port}", known.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages() {
        assert_eq!(ago(0), "0s ago");
        assert_eq!(ago(59), "59s ago");
        assert_eq!(ago(61), "1m ago");
        assert_eq!(ago(2 * 3600 + 5), "2h ago");
        assert_eq!(ago(3 * 86400), "3d ago");
    }

    #[test]
    fn names_are_checked() {
        assert!(node_name("cp-0").is_ok());
        assert_eq!(node_name("Staging-CP-0").unwrap(), "staging-cp-0");
        assert!(node_name("CP 0").is_err());
    }

    #[test]
    fn arguments_parse() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn bootstrap_nodes_read_as_the_daemon_reads_them() {
        let cli = Cli::try_parse_from(["underlay", "--dht-bootstrap", "10.0.0.2:6881, 10.0.0.3:6881,", "roster"]);
        assert_eq!(bootstrap_nodes(&cli.unwrap().dht_bootstrap), ["10.0.0.2:6881", "10.0.0.3:6881"]);
    }

    #[test]
    fn timeouts_are_bounded() {
        assert!(Cli::try_parse_from(["underlay", "--timeout", "86400", "roster"]).is_ok());
        assert!(Cli::try_parse_from(["underlay", "--timeout", "86401", "roster"]).is_err());
        assert!(Cli::try_parse_from(["underlay", "--timeout", "10000000000000000000", "roster"]).is_err());
    }
}
