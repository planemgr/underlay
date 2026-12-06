//! The `underlay_roster` ephemeral resource: the cluster's roster, read without joining (see
//! `underlay::query`), and optionally the first of some nodes that a TCP port answers on.

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use tokio::time::{Instant, timeout_at};
use underlay::record::Discovery;
use underlay::roster::{Member, valid_name};
use underlay::token::JoinToken;

use crate::cty::Value;

pub const TYPE_NAME: &str = "underlay_roster";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
/// Far more than a read needs, and far from where adding it to the clock could overflow
const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 3600);

/// A problem with one attribute of the configuration
#[derive(Debug)]
pub struct Invalid {
    pub attribute: &'static str,
    pub message: String,
}

fn invalid(attribute: &'static str, message: impl Into<String>) -> Invalid {
    Invalid { attribute, message: message.into() }
}

pub struct Config {
    token: JoinToken,
    probe_names: Vec<String>,
    probe_port: Option<u16>,
    timeout: Duration,
}

impl Config {
    /// Reads the configuration. `None` while some of it is unknown (validation during plan).
    pub fn parse(config: &Value) -> Result<Option<Config>, Vec<Invalid>> {
        if !config.is_wholly_known() {
            return Ok(None);
        }
        let mut problems = Vec::new();

        let token = match config.get("join_token") {
            Value::String(token) => {
                JoinToken::decode(token).map_err(|e| problems.push(invalid("join_token", e.to_string()))).ok()
            }
            _ => {
                problems.push(invalid("join_token", "the join token is required"));
                None
            }
        };

        let mut probe_names = Vec::new();
        match config.get("probe_names") {
            Value::Null => {}
            Value::List(names) => {
                for name in names {
                    // As the daemon reads UNDERLAY_NAME, and as address() reads its name
                    match name {
                        Value::String(name) if valid_name(&name.trim().to_lowercase()) => {
                            probe_names.push(name.trim().to_lowercase())
                        }
                        other => problems.push(invalid(
                            "probe_names",
                            format!("{other:?} is not a node name (a DNS label: letters, digits and dashes)"),
                        )),
                    }
                }
            }
            _ => problems.push(invalid("probe_names", "must be a list of node names")),
        }

        let probe_port = match config.get("probe_port") {
            Value::Null => None,
            Value::Number(n) if n.fract() == 0.0 && (1.0..=65535.0).contains(n) => Some(*n as u16),
            Value::String(s) if s.parse::<u16>().is_ok_and(|p| p > 0) => s.parse().ok(),
            _ => {
                problems.push(invalid("probe_port", "must be a port number, 1 to 65535"));
                None
            }
        };
        let names_given = matches!(config.get("probe_names"), Value::List(names) if !names.is_empty());
        if names_given && *config.get("probe_port") == Value::Null {
            problems.push(invalid("probe_port", "probe_names needs the port to probe"));
        }

        let timeout = match config.get("timeout") {
            Value::Null => Some(DEFAULT_TIMEOUT),
            Value::String(s) => match parse_duration(s) {
                Some(d) if d > MAX_TIMEOUT => {
                    problems.push(invalid("timeout", format!("{s:?} is longer than a day")));
                    None
                }
                Some(d) if !d.is_zero() => Some(d),
                _ => {
                    problems
                        .push(invalid("timeout", format!("{s:?} is not a duration like \"30s\", \"2m\" or \"1m30s\"")));
                    None
                }
            },
            _ => {
                problems.push(invalid("timeout", "must be a duration like \"30s\""));
                None
            }
        };

        match (token, timeout) {
            (Some(token), Some(timeout)) if problems.is_empty() => {
                Ok(Some(Config { token, probe_names, probe_port, timeout }))
            }
            _ => Err(problems),
        }
    }
}

/// The resource's value: the configuration with `members` and `first_reachable` filled in
pub async fn open(config: &Value, raw: Config, bootstrap: &[String]) -> Result<Value> {
    let deadline = Instant::now() + raw.timeout;
    let discovery = Discovery::new(raw.token.clone(), bootstrap)?;
    let roster = timeout_at(deadline, underlay::query::roster(&discovery, &raw.token))
        .await
        .map_err(|_| anyhow!("no member answered within {:?}", raw.timeout))?
        .context("reading the roster")?;

    let first_reachable = match raw.probe_port {
        Some(port) => underlay::query::first_reachable(&roster, &raw.probe_names, port, deadline).await,
        None => None,
    };
    let members = roster.to_vec().iter().map(|m| (m.name.clone(), member(m))).collect();

    let Value::Map(mut value) = config.clone() else { unreachable!("parsed as an object") };
    value.insert("members".into(), Value::Map(members));
    value.insert("first_reachable".into(), first_reachable.map_or(Value::Null, |ip| Value::string(ip.to_string())));
    Ok(Value::Map(value))
}

/// The resource's value while its configuration isn't known yet
pub fn unknown(config: &Value) -> Value {
    let mut value = match config {
        Value::Map(map) => map.clone(),
        _ => Default::default(),
    };
    value.insert("members".into(), Value::Unknown);
    value.insert("first_reachable".into(), Value::Unknown);
    Value::Map(value)
}

fn member(m: &Member) -> Value {
    let strings = |items: Vec<String>| Value::List(items.into_iter().map(Value::String).collect());
    Value::object([
        ("name", Value::string(&m.name)),
        ("mesh_ip", Value::string(m.mesh_ip.to_string())),
        ("probe", Value::Number(m.probe.into())),
        ("first_seen", Value::Number(m.first_seen as f64)),
        ("generation", Value::Number(m.generation as f64)),
        ("removed", Value::Bool(m.removed)),
        ("heartbeat", Value::Number(m.heartbeat as f64)),
        ("endpoints_at", Value::Number(m.endpoints_at as f64)),
        ("wg_key", Value::string(m.wg_key.to_string())),
        ("endpoints", strings(m.endpoints.iter().map(ToString::to_string).collect())),
        ("addresses", strings(m.addresses().iter().map(ToString::to_string).collect())),
    ])
}

/// A duration as Terraform (Go) writes them: "30s", "1.5m", "1h30m", "500ms", "1500000us"
fn parse_duration(s: &str) -> Option<Duration> {
    let mut rest = s.trim();
    if rest.is_empty() {
        return None;
    }
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let number_end = rest.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len());
        let unit_end =
            rest[number_end..].find(|c: char| c.is_ascii_digit() || c == '.').map_or(rest.len(), |i| number_end + i);
        let number: f64 = rest[..number_end].parse().ok()?;
        let unit = match &rest[number_end..unit_end] {
            "ns" => 1e-9,
            // Go takes the micro sign and the Greek mu alike
            "us" | "\u{b5}s" | "\u{3bc}s" => 1e-6,
            "ms" => 0.001,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total = total.checked_add(Duration::try_from_secs_f64(number * unit).ok()?)?;
        rest = &rest[unit_end..];
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(attributes: Vec<(&str, Value)>) -> Value {
        let token = "ul2:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=:100.64.0.0/10";
        let mut value = Value::object([
            ("join_token", Value::string(token)),
            ("probe_names", Value::Null),
            ("probe_port", Value::Null),
            ("timeout", Value::Null),
            ("members", Value::Null),
            ("first_reachable", Value::Null),
        ]);
        let Value::Map(map) = &mut value else { unreachable!() };
        for (k, v) in attributes {
            map.insert(k.into(), v);
        }
        value
    }

    fn problems(value: Value) -> Vec<&'static str> {
        match Config::parse(&value) {
            Ok(_) => vec![],
            Err(problems) => problems.iter().map(|p| p.attribute).collect(),
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration("1m30s"), Some(Duration::from_secs(90)));
        assert_eq!(parse_duration("1.5h"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("250ms"), Some(Duration::from_millis(250)));
        assert_eq!(parse_duration("1500000us"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_duration("1500000\u{b5}s"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_duration("1500000\u{3bc}s"), Some(Duration::from_millis(1500)));
        assert_eq!(parse_duration("2s500000000ns"), Some(Duration::from_millis(2500)));
        // Too long for a Duration, or only once added up
        for bad in ["", "30", "s", "30x", "1m30", "-1s", "1e30h", "10000000000000000000s10000000000000000000s"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn validates() {
        let names = Value::List(vec![Value::string("cp-0")]);
        assert!(Config::parse(&config(vec![])).unwrap().is_some());
        assert!(
            problems(config(vec![("probe_names", names.clone()), ("probe_port", Value::Number(6443.0))])).is_empty()
        );
        assert_eq!(problems(config(vec![("probe_names", names)])), ["probe_port"]);
        let mixed_case = config(vec![
            ("probe_names", Value::List(vec![Value::string(" Staging-CP-0 ")])),
            ("probe_port", Value::Number(6443.0)),
        ]);
        assert_eq!(Config::parse(&mixed_case).unwrap().unwrap().probe_names, ["staging-cp-0"]);
        assert_eq!(problems(config(vec![("probe_port", Value::Number(70000.0))])), ["probe_port"]);
        assert_eq!(
            problems(config(vec![("probe_names", Value::List(vec![Value::string("CP 0")]))])),
            ["probe_names", "probe_port"]
        );
        assert_eq!(problems(config(vec![("timeout", Value::string("soon"))])), ["timeout"]);
        assert!(problems(config(vec![("timeout", Value::string("24h"))])).is_empty());
        assert_eq!(problems(config(vec![("timeout", Value::string("3000000000000000h"))])), ["timeout"]);
        assert_eq!(problems(config(vec![("join_token", Value::string("ul2:nope"))])), ["join_token"]);
        // Unknown until apply: nothing to check yet
        assert!(Config::parse(&config(vec![("join_token", Value::Unknown)])).unwrap().is_none());
    }
}
