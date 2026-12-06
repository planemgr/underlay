//! Terraform values as the plugin protocol carries them: cty's MessagePack encoding.
//!
//! Objects and maps are both MessagePack maps, lists are arrays, and an unknown value (one only
//! known after apply) is an extension. Only the types this provider's schema uses appear.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use rmpv::Value as Mp;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Unknown,
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    List(Vec<Value>),
    /// An object or a map
    Map(BTreeMap<String, Value>),
}

static NULL: Value = Value::Null;

impl Value {
    pub fn decode(bytes: &[u8]) -> Result<Value> {
        let mp = rmpv::decode::read_value(&mut &bytes[..]).context("malformed MessagePack")?;
        from_mp(mp)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        rmpv::encode::write_value(&mut out, &self.to_mp()).expect("writing to a Vec doesn't fail");
        out
    }

    fn to_mp(&self) -> Mp {
        match self {
            // What cty writes: extension 0 with one zero byte
            Value::Unknown => Mp::Ext(0, vec![0]),
            Value::Null => Mp::Nil,
            Value::Bool(b) => Mp::Boolean(*b),
            Value::Number(n) if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 => Mp::from(*n as i64),
            Value::Number(n) => Mp::F64(*n),
            Value::String(s) => Mp::from(s.as_str()),
            Value::List(items) => Mp::Array(items.iter().map(Value::to_mp).collect()),
            Value::Map(map) => Mp::Map(map.iter().map(|(k, v)| (Mp::from(k.as_str()), v.to_mp())).collect()),
        }
    }

    /// An object's attribute (null when absent)
    pub fn get(&self, key: &str) -> &Value {
        match self {
            Value::Map(map) => map.get(key).unwrap_or(&NULL),
            _ => &NULL,
        }
    }

    pub fn is_known(&self) -> bool {
        !matches!(self, Value::Unknown)
    }

    /// Whether nothing in the value is unknown
    pub fn is_wholly_known(&self) -> bool {
        match self {
            Value::Unknown => false,
            Value::List(items) => items.iter().all(Value::is_wholly_known),
            Value::Map(map) => map.values().all(Value::is_wholly_known),
            _ => true,
        }
    }

    pub fn string(s: impl Into<String>) -> Value {
        Value::String(s.into())
    }

    pub fn object<const N: usize>(attributes: [(&str, Value); N]) -> Value {
        Value::Map(attributes.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
}

fn from_mp(mp: Mp) -> Result<Value> {
    Ok(match mp {
        // Extension 0 is an unknown value; 12 one with refinements (what it's known not to be)
        Mp::Ext(..) => Value::Unknown,
        Mp::Nil => Value::Null,
        Mp::Boolean(b) => Value::Bool(b),
        Mp::Integer(i) => Value::Number(i.as_f64().context("an integer")?),
        Mp::F32(f) => Value::Number(f.into()),
        Mp::F64(f) => Value::Number(f),
        // Numbers too precise for a float64 come as strings too; readers of numbers take both
        Mp::String(s) => Value::String(s.into_str().context("a string that isn't UTF-8")?),
        Mp::Array(items) => Value::List(items.into_iter().map(from_mp).collect::<Result<_>>()?),
        Mp::Map(entries) => Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| {
                    let Mp::String(k) = k else { bail!("a map key that isn't a string") };
                    Ok((k.into_str().context("a map key that isn't UTF-8")?, from_mp(v)?))
                })
                .collect::<Result<_>>()?,
        ),
        Mp::Binary(_) => bail!("unexpected binary value"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let value = Value::object([
            ("s", Value::string("x")),
            ("n", Value::Number(1_765_000_000_000.0)),
            ("f", Value::Number(0.5)),
            ("b", Value::Bool(true)),
            ("l", Value::List(vec![Value::Null, Value::Unknown])),
        ]);
        assert_eq!(Value::decode(&value.encode()).unwrap(), value);
        assert!(!value.is_wholly_known());
        assert_eq!(value.get("missing"), &Value::Null);
    }

    #[test]
    fn reads_what_terraform_writes() {
        // cty's unknown value, with and without refinements
        assert_eq!(Value::decode(&[0xd4, 0, 0]).unwrap(), Value::Unknown);
        assert_eq!(Value::decode(&[0xc7, 2, 12, 0x81, 0x01]).unwrap(), Value::Unknown);
        assert_eq!(Value::Unknown.encode(), vec![0xd4, 0, 0]);
        // Integers come as the smallest MessagePack integer that holds them
        assert_eq!(Value::decode(&[0xcd, 0x19, 0x2b]).unwrap(), Value::Number(6443.0));
    }
}
