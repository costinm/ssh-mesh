//! Shared JSON-lines request/response helpers.
//!
//! Each JSON message is a JSON-RPC 2.0 object terminated by `\n`. Text
//! records remain supported for human and script clients.

use std::future::Future;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::protocol::Response;
pub use crate::registry::{JsonSource, ResourceSpec, ServiceRegistry};

/// Wire format detected for an incoming JSON-lines request.
#[derive(Debug, Clone)]
pub enum ProtocolFormat {
    /// JSON-RPC-shaped request/response.
    JsonRpc { id: Option<serde_json::Value> },
    /// Mesh text record request/response.
    Text,
}

/// A parsed JSON-lines request before deserializing into a component request enum.
#[derive(Debug, Clone)]
pub struct RawRequest {
    pub method: String,
    pub params: serde_json::Map<String, Value>,
}

/// Parse a JSON-RPC request without binding it to a component enum.
pub fn parse_raw_request(trimmed: &str) -> (ProtocolFormat, Result<RawRequest, String>) {
    if !trimmed.starts_with('{') {
        return raw_from_text(trimmed);
    }
    let val: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return (
                ProtocolFormat::JsonRpc { id: None },
                Err(format!("Invalid JSON: {}", e)),
            );
        }
    };

    raw_from_value(val)
}

fn raw_from_text(trimmed: &str) -> (ProtocolFormat, Result<RawRequest, String>) {
    let record = match crate::message::TextRecord::parse(trimmed) {
        Ok(record) => record,
        Err(error) => return (ProtocolFormat::Text, Err(error.to_string())),
    };
    let mut params = serde_json::Map::new();
    for (key, value) in record.fields {
        params.insert(key, text_json_value(&value));
    }
    if !record.args.is_empty() {
        params.insert(
            "args".to_string(),
            Value::Array(record.args.into_iter().map(Value::String).collect()),
        );
    }
    (
        ProtocolFormat::Text,
        Ok(RawRequest {
            method: record.kind,
            params,
        }),
    )
}

fn text_json_value(value: &str) -> Value {
    if value.eq_ignore_ascii_case("true") {
        return Value::Bool(true);
    }
    if value.eq_ignore_ascii_case("false") {
        return Value::Bool(false);
    }
    if value.eq_ignore_ascii_case("null") || value.eq_ignore_ascii_case("none") {
        return Value::Null;
    }
    if let Ok(number) = value.parse::<i64>() {
        return json!(number);
    }
    if let Ok(number) = value.parse::<f64>() {
        return json!(number);
    }
    Value::String(value.to_string())
}

fn raw_from_value(val: Value) -> (ProtocolFormat, Result<RawRequest, String>) {
    let Some(obj) = val.as_object() else {
        return (
            ProtocolFormat::JsonRpc { id: None },
            Err("JSON payload is not an object".to_string()),
        );
    };

    let id = obj.get("id").cloned();
    let format = ProtocolFormat::JsonRpc { id };
    if obj.get("jsonrpc") != Some(&Value::String("2.0".to_string())) {
        return (
            format,
            Err("JSON requests must use JSON-RPC 2.0".to_string()),
        );
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return (
            format,
            Err("Missing or invalid 'method' in JSON-RPC request".to_string()),
        );
    };
    let params = match obj.get("params") {
        Some(Value::Object(params)) => params.clone(),
        Some(Value::Null) | None => serde_json::Map::new(),
        Some(_) => {
            return (
                format,
                Err("JSON-RPC 'params' must be an object".to_string()),
            );
        }
    };
    (
        format,
        Ok(RawRequest {
            method: method.to_string(),
            params,
        }),
    )
}

/// Dispatch common mesh methods or a component-specific request.
pub async fn dispatch_request<T, F, Fut>(
    trimmed: &str,
    registry: &ServiceRegistry,
    handler: F,
) -> (ProtocolFormat, Option<Response>)
where
    T: DeserializeOwned,
    F: Fn(T) -> Fut,
    Fut: Future<Output = Response>,
{
    let (format, raw) = parse_raw_request(trimmed);
    let raw = match raw {
        Ok(raw) => raw,
        Err(e) => return (format, Some(Response::err(e))),
    };
    // mesh-cli addresses a service as `service method`. Keep the wire method
    // service-qualified for multi-service routing, but let each service strip
    // its own prefix without disturbing methods that legitimately contain
    // dots, such as `wifi.raw.listen`.
    let mut raw = raw;
    let service_prefix = format!("{}.", registry.name());
    if raw.method.starts_with(&service_prefix) {
        raw.method = raw.method[service_prefix.len()..].to_string();
    }

    // Activity tracking (phase 2a): every dispatched request counts toward
    // supervisor idle decisions for its full duration.
    let _activity = crate::activity::request();

    let response = match registry.dispatch(&raw.method, &raw.params).await {
        crate::registry::CommonDispatch::Response(response) => response,
        crate::registry::CommonDispatch::NotHandled => {
            let mut direct = raw.params;
            direct.insert("method".to_string(), json!(raw.method));
            match serde_json::from_value::<T>(Value::Object(direct)) {
                Ok(request) => handler(request).await,
                Err(e) => Response::err(format!("Failed to deserialize request: {e}")),
            }
        }
    };

    (format, Some(response))
}

/// Parse a JSON-RPC-shaped JSON-lines request.
pub fn parse_request<T>(trimmed: &str) -> (ProtocolFormat, Result<T, String>)
where
    T: DeserializeOwned,
{
    if !trimmed.starts_with('{') {
        let (format, raw) = parse_raw_request(trimmed);
        let raw = match raw {
            Ok(raw) => raw,
            Err(error) => return (format, Err(error)),
        };
        let mut direct = raw.params;
        direct.insert("method".to_string(), json!(raw.method));
        return match serde_json::from_value::<T>(serde_json::Value::Object(direct)) {
            Ok(req) => (format, Ok(req)),
            Err(e) => (format, Err(format!("Failed to deserialize request: {}", e))),
        };
    }
    let val: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return (
                ProtocolFormat::JsonRpc { id: None },
                Err(format!("Invalid JSON: {}", e)),
            );
        }
    };

    let Some(obj) = val.as_object() else {
        return (
            ProtocolFormat::JsonRpc { id: None },
            Err("JSON payload is not an object".to_string()),
        );
    };

    let id = obj.get("id").cloned();
    let format = ProtocolFormat::JsonRpc { id };
    if obj.get("jsonrpc") != Some(&Value::String("2.0".to_string())) {
        return (
            format,
            Err("JSON requests must use JSON-RPC 2.0".to_string()),
        );
    }
    let method = match obj.get("method").and_then(Value::as_str) {
        Some(method) => method,
        None => {
            return (
                format,
                Err("Missing or invalid 'method' in JSON-RPC request".to_string()),
            );
        }
    };
    let mut request = serde_json::Map::new();
    request.insert("method".to_string(), json!(method));
    match obj.get("params") {
        Some(Value::Object(params)) => request.extend(params.clone()),
        Some(Value::Null) | None => {}
        Some(_) => {
            return (
                format,
                Err("JSON-RPC 'params' must be an object".to_string()),
            );
        }
    }
    match serde_json::from_value::<T>(Value::Object(request)) {
        Ok(req) => (format, Ok(req)),
        Err(e) => (format, Err(format!("Failed to deserialize request: {}", e))),
    }
}

/// Format a protocol response in the same shape as the incoming request.
pub fn format_response(response: Response, format: &ProtocolFormat) -> anyhow::Result<String> {
    match format {
        ProtocolFormat::JsonRpc { id } => {
            let mut map = serde_json::Map::new();
            map.insert("jsonrpc".to_string(), serde_json::json!("2.0"));
            if response.success {
                // JSON-RPC permits every JSON value as `result`; preserve
                // array and scalar handler values exactly. A no-payload mesh
                // response remains the established empty-object result so
                // callers can safely inspect it.
                map.insert(
                    "result".to_string(),
                    response.data.unwrap_or_else(|| serde_json::json!({})),
                );
            } else {
                let mut err_map = serde_json::Map::new();
                err_map.insert("code".to_string(), serde_json::json!(-32603));
                err_map.insert(
                    "message".to_string(),
                    serde_json::json!(
                        response
                            .error
                            .clone()
                            .unwrap_or_else(|| "Unknown error".to_string())
                    ),
                );
                map.insert("error".to_string(), serde_json::Value::Object(err_map));
            }
            map.insert(
                "id".to_string(),
                id.clone().unwrap_or(serde_json::Value::Null),
            );
            Ok(serde_json::to_string(&serde_json::Value::Object(map))?)
        }
        ProtocolFormat::Text => Ok(crate::message::format_text_response(
            response.success,
            response.error.as_deref(),
            response.data.as_ref(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    #[serde(tag = "method")]
    enum TestRequest {
        #[serde(rename = "status")]
        Status { name: Option<String> },
    }

    #[test]
    fn rejects_flat_json() {
        let (format, parsed) =
            parse_request::<TestRequest>(r#"{"method":"status","name":"x","id":"req-id"}"#);
        assert!(matches!(format, ProtocolFormat::JsonRpc { .. }));
        assert_eq!(parsed.unwrap_err(), "JSON requests must use JSON-RPC 2.0");
    }

    #[test]
    fn parses_json_rpc() {
        let (format, parsed) = parse_request::<TestRequest>(
            r#"{"jsonrpc":"2.0","method":"status","params":{"name":"x"},"id":100}"#,
        );
        assert!(
            matches!(format, ProtocolFormat::JsonRpc { id: Some(serde_json::Value::Number(ref n)) } if n.as_i64() == Some(100))
        );
        let TestRequest::Status { name } = parsed.unwrap();
        assert_eq!(name.as_deref(), Some("x"));
    }

    #[test]
    fn formats_json_rpc_response() {
        let response = Response::ok_with_data(serde_json::json!({"pid": 42}));
        let formatted = format_response(
            response,
            &ProtocolFormat::JsonRpc {
                id: Some(serde_json::json!(100)),
            },
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&formatted).unwrap();
        assert_eq!(val["jsonrpc"], "2.0");
        assert_eq!(val["result"]["pid"], 42);
        assert_eq!(val["id"], 100);
    }

    #[test]
    fn preserves_array_json_rpc_result() {
        let formatted = format_response(
            Response::ok_with_data(serde_json::json!([{"pid": 42}])),
            &ProtocolFormat::JsonRpc {
                id: Some(serde_json::json!(100)),
            },
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&formatted).unwrap();
        assert_eq!(val["result"], serde_json::json!([{"pid": 42}]));
    }

    #[test]
    fn formats_no_payload_json_rpc_response_as_empty_object() {
        let formatted = format_response(
            Response::ok(),
            &ProtocolFormat::JsonRpc {
                id: Some(serde_json::json!(100)),
            },
        )
        .unwrap();
        let val: serde_json::Value = serde_json::from_str(&formatted).unwrap();
        assert_eq!(val["result"], serde_json::json!({}));
    }

    #[tokio::test]
    async fn dispatches_initialize() {
        let registry = ServiceRegistry::new("test-service");
        let (format, response) = dispatch_request::<TestRequest, _, _>(
            r#"{"jsonrpc":"2.0","id":1,"method":"mesh.initialize","params":{}}"#,
            &registry,
            |_| async { Response::err("should not call direct handler") },
        )
        .await;
        let response = response.unwrap();
        let formatted = format_response(response, &format).unwrap();
        let val: serde_json::Value = serde_json::from_str(&formatted).unwrap();
        assert_eq!(val["result"]["name"], "test-service");
        assert_eq!(val["result"]["version"], env!("CARGO_PKG_VERSION"));
    }

    #[tokio::test]
    async fn registry_reads_static_tools_json_without_mesh_tools_rpc() {
        let registry = ServiceRegistry::new("test-service").with_tools_json(serde_json::json!([
            {
                "name": "echo",
                "description": "Echo a value",
                "inputSchema": {"type": "object"}
            }
        ]));
        let tools_data = registry.tools().await.data.unwrap();
        assert_eq!(tools_data["tools"][0]["name"], "echo");

        let (_format, response) = dispatch_request::<TestRequest, _, _>(
            r#"{"jsonrpc":"2.0","id":1,"method":"mesh.tools","params":{}}"#,
            &registry,
            |_| async { Response::err("not handled") },
        )
        .await;
        let response = response.unwrap();
        assert!(!response.success, "mesh.tools must not dispatch as a common RPC");
    }

    #[tokio::test]
    async fn lifecycle_requests_publish_to_service_subscribers() {
        let registry = ServiceRegistry::new("test-service");
        let mut lifecycle = crate::lifecycle::subscribe();
        let (format, response) = dispatch_request::<TestRequest, _, _>(
            r#"{"jsonrpc":"2.0","id":9,"method":"mesh.lifecycle","params":{"action":"unfreeze","cause":"external","observed":false}}"#,
            &registry,
            |_| async { Response::err("should not call component handler") },
        )
        .await;
        let response = response.expect("correlated response");
        assert!(response.success);
        assert!(matches!(format, ProtocolFormat::JsonRpc { .. }));
        assert_eq!(response.data.unwrap()["subscribers"], 1);
        assert_eq!(
            lifecycle.recv().await.unwrap(),
            crate::lifecycle::LifecycleEvent {
                action: crate::lifecycle::LifecycleAction::Unfreeze,
                cause: crate::lifecycle::LifecycleCause::External,
                observed: false,
            }
        );
    }
}
