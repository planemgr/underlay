//! The provider's side of Terraform's plugin protocol (version 6): its schema, the
//! `underlay_roster` ephemeral resource and the `address` function.

use std::collections::HashMap;
use std::sync::Mutex;

use ipnet::IpNet;
use serde_json::json;
use tokio::sync::watch;
use tonic::{Request, Response, Status};
use tracing::{debug, info};
use underlay::roster::{address_for, valid_name};
use underlay::token::check_mesh_cidr;

use crate::cty::Value;
use crate::proto::tfplugin6::{
    self, AttributePath, Diagnostic, DynamicValue, Function, FunctionError, Schema, ServerCapabilities, StringKind,
    attribute_path, call_function, close_ephemeral_resource, configure_provider, diagnostic, function, get_functions,
    get_metadata, get_provider_schema, open_ephemeral_resource, renew_ephemeral_resource, schema, stop_provider,
    validate_ephemeral_resource_config, validate_provider_config,
};
use crate::roster::{self, Config, Invalid};

pub struct Underlay {
    /// The DHT nodes to bootstrap from, once the provider is configured; empty for Mainline's own
    bootstrap: Mutex<Bootstrap>,
    /// Set when Terraform asks the provider to stop what it is doing
    stop: watch::Sender<bool>,
}

#[derive(Clone)]
enum Bootstrap {
    Known(Vec<String>),
    /// The configuration depends on something not created yet
    Unknown,
}

impl Underlay {
    pub fn new() -> Self {
        Self { bootstrap: Mutex::new(Bootstrap::Known(vec![])), stop: watch::Sender::new(false) }
    }
}

// Schema

enum Use {
    Required,
    Optional,
    Computed,
}

fn attribute(name: &str, ty: serde_json::Value, usage: Use, description: &str) -> schema::Attribute {
    schema::Attribute {
        name: name.into(),
        r#type: ty.to_string().into_bytes(),
        description: description.into(),
        description_kind: StringKind::Plain.into(),
        required: matches!(usage, Use::Required),
        optional: matches!(usage, Use::Optional),
        computed: matches!(usage, Use::Computed),
        ..Default::default()
    }
}

fn block(attributes: Vec<schema::Attribute>, description: &str) -> Schema {
    Schema {
        version: 0,
        block: Some(schema::Block {
            attributes,
            description: description.into(),
            description_kind: StringKind::Plain.into(),
            ..Default::default()
        }),
    }
}

fn provider_schema() -> Schema {
    block(
        vec![attribute(
            "dht_bootstrap",
            json!(["list", "string"]),
            Use::Optional,
            "DHT nodes to bootstrap from, as host:port, like UNDERLAY_DHT_BOOTSTRAP. The public Mainline DHT when unset.",
        )],
        "Reads underlay clusters.",
    )
}

fn roster_schema() -> Schema {
    let member = json!(["object", {
        "name": "string",
        "mesh_ip": "string",
        "probe": "number",
        "first_seen": "number",
        "generation": "number",
        "removed": "bool",
        "heartbeat": "number",
        "endpoints_at": "number",
        "wg_key": "string",
        "endpoints": ["list", "string"],
        "addresses": ["list", "string"],
    }]);
    let mut join_token =
        attribute("join_token", json!("string"), Use::Required, "The cluster's join token, as UNDERLAY_JOIN_TOKEN.");
    join_token.sensitive = true;
    block(
        vec![
            join_token,
            attribute(
                "probe_names",
                json!(["list", "string"]),
                Use::Optional,
                "Node names to probe, in order: first_reachable is the first public address of the first of them \
                 that accepts a TCP connection on probe_port. Only a connection is made; nothing is assumed about \
                 what listens there.",
            ),
            attribute("probe_port", json!("number"), Use::Optional, "The TCP port to probe, needed with probe_names."),
            attribute(
                "timeout",
                json!("string"),
                Use::Optional,
                "How long reading the roster and probing may take together, like \"30s\" (the default) or \"2m\", \
                 at most a day. Units as in Go: ns, us, ms, s, m and h.",
            ),
            attribute(
                "members",
                json!(["map", member]),
                Use::Computed,
                "Every member by name, removed ones included (removed = true). Timestamps are Unix milliseconds, \
                 except heartbeat (Unix seconds). endpoints are as the node reports them; addresses are the same \
                 without ports, public ones first.",
            ),
            attribute(
                "first_reachable",
                json!("string"),
                Use::Computed,
                "The address found by probing probe_names, or null.",
            ),
        ],
        "The cluster's roster, read from its members without joining the cluster.",
    )
}

fn functions() -> HashMap<String, Function> {
    let parameter = |name: &str, description: &str| function::Parameter {
        name: name.into(),
        r#type: json!("string").to_string().into_bytes(),
        description: description.into(),
        description_kind: StringKind::Plain.into(),
        ..Default::default()
    };
    let address = Function {
        parameters: vec![
            parameter("cidr", "The mesh's address range, as in the join token"),
            parameter("name", "The node's name"),
        ],
        r#return: Some(function::Return { r#type: json!("string").to_string().into_bytes() }),
        summary: "The mesh address underlay gives a node name".into(),
        description: "The address a node gets unless another name took it first (its first candidate, probe 0). \
                      It doesn't change with the node's key or across reboots."
            .into(),
        description_kind: StringKind::Plain.into(),
        ..Default::default()
    };
    HashMap::from([("address".to_string(), address)])
}

// Diagnostics

fn error(summary: impl Into<String>, detail: impl Into<String>) -> Diagnostic {
    Diagnostic {
        severity: diagnostic::Severity::Error.into(),
        summary: summary.into(),
        detail: detail.into(),
        attribute: None,
    }
}

fn attribute_error(problem: &Invalid) -> Diagnostic {
    Diagnostic {
        attribute: Some(AttributePath {
            steps: vec![attribute_path::Step {
                selector: Some(attribute_path::step::Selector::AttributeName(problem.attribute.into())),
            }],
        }),
        ..error(format!("Invalid {}", problem.attribute), &problem.message)
    }
}

fn decode(value: Option<&DynamicValue>) -> Result<Value, Diagnostic> {
    let bytes = value.map(|v| v.msgpack.as_slice()).unwrap_or_default();
    Value::decode(bytes).map_err(|e| error("Malformed value from Terraform", format!("{e:#}")))
}

fn encode(value: &Value) -> DynamicValue {
    DynamicValue { msgpack: value.encode(), json: vec![] }
}

fn wrong_type(type_name: &str) -> Diagnostic {
    error("Unknown ephemeral resource type", format!("this provider has no {type_name:?}"))
}

/// The DHT bootstrap nodes in the provider configuration
fn bootstrap(config: &Value) -> Result<Bootstrap, Diagnostic> {
    match config.get("dht_bootstrap") {
        Value::Null => Ok(Bootstrap::Known(vec![])),
        Value::List(items) if !items.iter().all(Value::is_known) => Ok(Bootstrap::Unknown),
        Value::List(items) => items
            .iter()
            .map(|item| match item {
                Value::String(s)
                    if s.rsplit_once(':')
                        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok()) =>
                {
                    Ok(s.clone())
                }
                other => Err(attribute_error(&Invalid {
                    attribute: "dht_bootstrap",
                    message: format!("{other:?} is not host:port"),
                })),
            })
            .collect::<Result<_, _>>()
            .map(Bootstrap::Known),
        Value::Unknown => Ok(Bootstrap::Unknown),
        _ => Err(attribute_error(&Invalid { attribute: "dht_bootstrap", message: "must be a list".into() })),
    }
}

/// The address function
fn address(args: &[Value]) -> Result<Value, FunctionError> {
    let argument = |index: i64, text: String| FunctionError { text, function_argument: Some(index) };
    let [Value::String(cidr), Value::String(name)] = args else {
        return Err(FunctionError { text: "expects a CIDR and a name".into(), function_argument: None });
    };
    let mesh: IpNet = cidr.trim().parse().map_err(|_| argument(0, format!("{cidr:?} is not a CIDR")))?;
    check_mesh_cidr(mesh).map_err(|e| argument(0, e.to_string()))?;
    // As the daemon reads UNDERLAY_NAME
    let name = name.trim().to_lowercase();
    if !valid_name(&name) {
        return Err(argument(1, format!("{name:?} is not a node name (a DNS label: letters, digits and dashes)")));
    }
    Ok(Value::string(address_for(mesh, &name, 0).to_string()))
}

#[tonic::async_trait]
impl tfplugin6::provider_server::Provider for Underlay {
    async fn get_metadata(
        &self,
        _: Request<get_metadata::Request>,
    ) -> Result<Response<get_metadata::Response>, Status> {
        Ok(Response::new(get_metadata::Response {
            server_capabilities: Some(ServerCapabilities::default()),
            ephemeral_resources: vec![get_metadata::EphemeralMetadata { type_name: roster::TYPE_NAME.into() }],
            functions: functions().into_keys().map(|name| get_metadata::FunctionMetadata { name }).collect(),
            ..Default::default()
        }))
    }

    async fn get_provider_schema(
        &self,
        _: Request<get_provider_schema::Request>,
    ) -> Result<Response<get_provider_schema::Response>, Status> {
        Ok(Response::new(get_provider_schema::Response {
            provider: Some(provider_schema()),
            ephemeral_resource_schemas: HashMap::from([(roster::TYPE_NAME.to_string(), roster_schema())]),
            functions: functions(),
            server_capabilities: Some(ServerCapabilities::default()),
            ..Default::default()
        }))
    }

    async fn get_functions(
        &self,
        _: Request<get_functions::Request>,
    ) -> Result<Response<get_functions::Response>, Status> {
        Ok(Response::new(get_functions::Response { functions: functions(), diagnostics: vec![] }))
    }

    async fn validate_provider_config(
        &self,
        request: Request<validate_provider_config::Request>,
    ) -> Result<Response<validate_provider_config::Response>, Status> {
        let diagnostics = decode(request.get_ref().config.as_ref()).and_then(|c| bootstrap(&c)).err();
        Ok(Response::new(validate_provider_config::Response { diagnostics: diagnostics.into_iter().collect() }))
    }

    async fn configure_provider(
        &self,
        request: Request<configure_provider::Request>,
    ) -> Result<Response<configure_provider::Response>, Status> {
        let request = request.into_inner();
        debug!("configured by Terraform {}", request.terraform_version);
        let diagnostics = match decode(request.config.as_ref()).and_then(|c| bootstrap(&c)) {
            Ok(bootstrap) => {
                *self.bootstrap.lock().unwrap_or_else(|e| e.into_inner()) = bootstrap;
                vec![]
            }
            Err(diagnostic) => vec![diagnostic],
        };
        Ok(Response::new(configure_provider::Response { diagnostics }))
    }

    async fn validate_ephemeral_resource_config(
        &self,
        request: Request<validate_ephemeral_resource_config::Request>,
    ) -> Result<Response<validate_ephemeral_resource_config::Response>, Status> {
        let request = request.into_inner();
        let diagnostics = if request.type_name != roster::TYPE_NAME {
            vec![wrong_type(&request.type_name)]
        } else {
            match decode(request.config.as_ref()) {
                Ok(config) => match Config::parse(&config) {
                    Ok(_) => vec![],
                    Err(problems) => problems.iter().map(attribute_error).collect(),
                },
                Err(diagnostic) => vec![diagnostic],
            }
        };
        Ok(Response::new(validate_ephemeral_resource_config::Response { diagnostics }))
    }

    async fn open_ephemeral_resource(
        &self,
        request: Request<open_ephemeral_resource::Request>,
    ) -> Result<Response<open_ephemeral_resource::Response>, Status> {
        let request = request.into_inner();
        let respond = |result: Option<Value>, diagnostics: Vec<Diagnostic>| {
            Ok(Response::new(open_ephemeral_resource::Response {
                result: result.as_ref().map(encode),
                diagnostics,
                ..Default::default()
            }))
        };
        if request.type_name != roster::TYPE_NAME {
            return respond(None, vec![wrong_type(&request.type_name)]);
        }
        let config = match decode(request.config.as_ref()) {
            Ok(config) => config,
            Err(diagnostic) => return respond(None, vec![diagnostic]),
        };
        let parsed = match Config::parse(&config) {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return respond(Some(roster::unknown(&config)), vec![]),
            Err(problems) => return respond(None, problems.iter().map(attribute_error).collect()),
        };
        let bootstrap = match self.bootstrap.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            Bootstrap::Known(nodes) => nodes,
            Bootstrap::Unknown => return respond(Some(roster::unknown(&config)), vec![]),
        };

        let mut stop = self.stop.subscribe();
        let opened = tokio::select! {
            opened = roster::open(&config, parsed, &bootstrap) => opened,
            _ = stop.wait_for(|stop| *stop) => return respond(None, vec![error("Stopped", "Terraform stopped the provider")]),
        };
        match opened {
            Ok(value) => {
                if let Value::Map(members) = value.get("members") {
                    info!("read the roster: {} members", members.len());
                }
                respond(Some(value), vec![])
            }
            Err(e) => respond(None, vec![error("Reading the underlay roster failed", format!("{e:#}"))]),
        }
    }

    async fn renew_ephemeral_resource(
        &self,
        _: Request<renew_ephemeral_resource::Request>,
    ) -> Result<Response<renew_ephemeral_resource::Response>, Status> {
        // Never asked for: open sets no renew_at
        Ok(Response::new(Default::default()))
    }

    async fn close_ephemeral_resource(
        &self,
        _: Request<close_ephemeral_resource::Request>,
    ) -> Result<Response<close_ephemeral_resource::Response>, Status> {
        // Nothing stays open
        Ok(Response::new(Default::default()))
    }

    async fn call_function(
        &self,
        request: Request<call_function::Request>,
    ) -> Result<Response<call_function::Response>, Status> {
        let request = request.into_inner();
        let args: Result<Vec<Value>, _> = request
            .arguments
            .iter()
            .enumerate()
            .map(|(i, arg)| {
                Value::decode(&arg.msgpack)
                    .map_err(|e| FunctionError { text: format!("{e:#}"), function_argument: Some(i as i64) })
            })
            .collect();
        let result = match request.name.as_str() {
            "address" => args.and_then(|args| address(&args)),
            other => {
                Err(FunctionError { text: format!("this provider has no function {other:?}"), function_argument: None })
            }
        };
        Ok(Response::new(match result {
            Ok(value) => call_function::Response { result: Some(encode(&value)), error: None },
            Err(error) => call_function::Response { result: None, error: Some(error) },
        }))
    }

    async fn stop_provider(
        &self,
        _: Request<stop_provider::Request>,
    ) -> Result<Response<stop_provider::Response>, Status> {
        self.stop.send_replace(true);
        Ok(Response::new(Default::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(cidr: &str, name: &str) -> Result<String, Option<i64>> {
        match address(&[Value::string(cidr), Value::string(name)]) {
            Ok(Value::String(ip)) => Ok(ip),
            Ok(other) => panic!("{other:?}"),
            Err(e) => Err(e.function_argument),
        }
    }

    #[test]
    fn address_is_the_daemons() {
        let mesh: IpNet = "100.64.0.0/10".parse().unwrap();
        assert_eq!(call("100.64.0.0/10", "staging-cp-0"), Ok(address_for(mesh, "staging-cp-0", 0).to_string()));
        assert_eq!(call("100.64.0.0/10", " Staging-CP-0 "), call("100.64.0.0/10", "staging-cp-0"));
        assert_eq!(call("100.64.0.1/10", "cp-0"), Err(Some(0)));
        assert_eq!(call("10.0.0.0/30", "cp-0"), Err(Some(0)));
        assert_eq!(call("100.64.0.0/10", "cp_0"), Err(Some(1)));
    }

    #[test]
    fn schemas_are_valid_json_types() {
        for attr in roster_schema().block.unwrap().attributes.iter().chain(&provider_schema().block.unwrap().attributes)
        {
            serde_json::from_slice::<serde_json::Value>(&attr.r#type).unwrap();
        }
    }

    #[test]
    fn bootstrap_nodes() {
        let config = |items: Vec<Value>| Value::object([("dht_bootstrap", Value::List(items))]);
        assert!(
            matches!(bootstrap(&config(vec![Value::string("198.51.100.2:6881")])), Ok(Bootstrap::Known(n)) if n.len() == 1)
        );
        assert!(matches!(bootstrap(&config(vec![Value::Unknown])), Ok(Bootstrap::Unknown)));
        assert!(bootstrap(&config(vec![Value::string("dht.example")])).is_err());
    }
}
