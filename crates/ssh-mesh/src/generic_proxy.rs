use axum::{
    Json, Router,
    extract::{Path, Query},
    http::StatusCode,
    response::IntoResponse,
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{future::Future, pin::Pin, sync::Arc};

use crate::{AppState, handlers::Assets};

type BridgeFuture = Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;
type BridgeHandler = Arc<dyn Fn(String, String, Value) -> BridgeFuture + Send + Sync>;

static GENERIC_PROXY_BRIDGE: std::sync::OnceLock<BridgeHandler> = std::sync::OnceLock::new();

/// Register an optional in-process proxy bridge.
///
/// Android uses this to route web-admin commands into the Java `MsgMux` instead
/// of attempting to connect to Linux UDS paths. Normal Linux deployments leave
/// this unset and continue to use `/_m/proxy/*/:app` over UDS.
pub fn set_generic_proxy_bridge<F, Fut>(handler: F) -> bool
where
    F: Fn(String, String, Value) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value, String>> + Send + 'static,
{
    GENERIC_PROXY_BRIDGE
        .set(Arc::new(move |app, method, params| {
            Box::pin(handler(app, method, params))
        }))
        .is_ok()
}

async fn call_bridge(app: &str, method: &str, params: Value) -> Option<Result<Value, String>> {
    let bridge = GENERIC_PROXY_BRIDGE.get()?.clone();
    Some(bridge(app.to_string(), method.to_string(), params).await)
}

#[derive(Debug, Deserialize)]
struct ProxyQuery {
    socket: Option<String>,
    tools: Option<String>,
}

fn resolve_app_endpoint(
    app: &str,
    explicit: Option<&str>,
) -> Result<mesh::rpc::RpcEndpoint, anyhow::Error> {
    if let Some(socket) = explicit.filter(|s| !s.is_empty()) {
        if socket.contains("://") {
            return mesh::rpc::RpcEndpoint::detect_destination(socket, None);
        }
        return Ok(mesh::rpc::RpcEndpoint::detect_unix(socket));
    }

    let env_name = format!("{}_UDS", app.to_uppercase().replace('-', "_"));
    if let Ok(socket) = std::env::var(env_name) {
        return Ok(mesh::rpc::RpcEndpoint::detect_unix(&socket));
    }

    Ok(mesh::rpc::RpcEndpoint::detect_service(app))
}

fn build_record(
    endpoint: &mesh::rpc::RpcEndpoint,
    app: &str,
    method: &str,
    params: Value,
    catalog: Option<&mesh::tagged::TaggedCatalog>,
) -> Result<mesh::tagged::TaggedRecord, anyhow::Error> {
    let params_obj = if params.is_null() { json!({}) } else { params };
    let mut record = if let Some(catalog) = catalog {
        if catalog.method(method).is_some() {
            catalog.record_from_value(method, &params_obj)?
        } else if !app.is_empty() && catalog.method(&format!("{app}.{method}")).is_some() {
            catalog.record_from_value(&format!("{app}.{method}"), &params_obj)?
        } else {
            mesh::tagged::TaggedCatalog::default().record_from_value(method, &params_obj)?
        }
    } else if endpoint.encoding == mesh::rpc::RpcEncoding::TaggedCbor
        && !method.contains('.')
        && !app.is_empty()
    {
        mesh::tagged::TaggedCatalog::default()
            .record_from_value(&format!("{app}.{method}"), &params_obj)?
    } else {
        mesh::tagged::TaggedCatalog::default().record_from_value(method, &params_obj)?
    };
    record.id = Some(json!(1));
    Ok(record)
}

pub(crate) async fn call_socket_rpc(
    socket: &str,
    method: &str,
    params: Value,
) -> Result<Value, anyhow::Error> {
    let endpoint = if socket.contains("://") {
        mesh::rpc::RpcEndpoint::detect_destination(socket, None)?
    } else {
        mesh::rpc::RpcEndpoint::detect_unix(socket)
    };
    let catalog = mesh::rpc::resolve_catalog_for_target(socket, Some(method))?;
    let candidates = mesh::rpc::catalog_components_for_target(socket, Some(method));
    let app = candidates.first().map(String::as_str).unwrap_or("");
    let record = build_record(&endpoint, app, method, params, catalog.as_deref())?;
    let reply = mesh::rpc::call_endpoint(&endpoint, &record, catalog.as_deref())
        .await?
        .ok_or_else(|| anyhow::anyhow!("service closed without a response"))?;
    mesh::rpc::unwrap_rpc_result(&reply)
}

async fn call_app_rpc(
    app: &str,
    explicit_socket: Option<&str>,
    method: &str,
    params: Value,
) -> Result<Value, anyhow::Error> {
    let endpoint = resolve_app_endpoint(app, explicit_socket)?;
    let resolved = mesh::catalog::service_catalog_resolver()
        .resolve(app)
        .transpose()?;
    let catalog = resolved.as_ref().map(|resolved| resolved.catalog.as_ref());
    let record = build_record(&endpoint, app, method, params, catalog)?;
    let reply = mesh::rpc::call_endpoint(&endpoint, &record, catalog)
        .await?
        .ok_or_else(|| anyhow::anyhow!("service closed without a response"))?;
    mesh::rpc::unwrap_rpc_result(&reply)
}

async fn proxy_json_rpc(
    Path(app): Path<String>,
    Query(query): Query<ProxyQuery>,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    if payload.get("jsonrpc") != Some(&json!("2.0")) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "JSON-RPC payload requires jsonrpc: 2.0"})),
        )
            .into_response();
    }
    let Some(method) = payload.get("method").and_then(Value::as_str) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "JSON-RPC payload requires method"})),
        )
            .into_response();
    };
    let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));
    if !params.is_object() && !params.is_null() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "JSON-RPC params must be an object"})),
        )
            .into_response();
    }
    if let Some(result) = call_bridge(&app, method, params.clone()).await {
        return match result {
            Ok(value) => (StatusCode::OK, Json(value)).into_response(),
            Err(e) => (StatusCode::BAD_GATEWAY, Json(json!({"error": e}))).into_response(),
        };
    }
    match call_app_rpc(&app, query.socket.as_deref(), method, params).await {
        Ok(value) => (StatusCode::OK, Json(value)).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn proxy_mcp(
    Path(app): Path<String>,
    Query(query): Query<ProxyQuery>,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    let line = match serde_json::to_string(&payload) {
        Ok(line) => line,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid JSON-RPC payload: {e}")})),
            )
                .into_response();
        }
    };

    let mut registry = mesh::registry::ServiceRegistry::new(&app);
    if let Some(tools_path) = query.tools.as_deref()
        && let Some(asset) = Assets::get(tools_path.trim_start_matches('/'))
        && let Ok(tools) = serde_json::from_slice::<Value>(&asset.data)
    {
        registry = registry.with_tools_json(tools);
    }

    let explicit_socket = query.socket.clone();
    if payload
        .get("method")
        .and_then(Value::as_str)
        .map(mesh::message::canonical_method_name)
        .as_deref()
        == Some("tools/call")
    {
        let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "tools/call requires name"})),
            )
                .into_response();
        };
        let name = mesh::message::canonical_method_name(name);
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(result) = call_bridge(&app, &name, arguments.clone()).await {
            return match result {
                Ok(value) => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": payload.get("id").cloned().unwrap_or(Value::Null),
                        "result": {
                            "content": [{ "type": "text", "text": value.to_string() }],
                            "structuredContent": value,
                            "isError": false
                        }
                    })),
                )
                    .into_response(),
                Err(e) => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": payload.get("id").cloned().unwrap_or(Value::Null),
                        "result": {
                            "content": [{ "type": "text", "text": e }],
                            "isError": true
                        }
                    })),
                )
                    .into_response(),
            };
        }
        return match call_app_rpc(&app, explicit_socket.as_deref(), &name, arguments).await {
            Ok(value) => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": payload.get("id").cloned().unwrap_or(Value::Null),
                    "result": {
                        "content": [{ "type": "text", "text": value.to_string() }],
                        "structuredContent": value,
                        "isError": false
                    }
                })),
            )
                .into_response(),
            Err(e) => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": payload.get("id").cloned().unwrap_or(Value::Null),
                    "result": {
                        "content": [{ "type": "text", "text": e.to_string() }],
                        "isError": true
                    }
                })),
            )
                .into_response(),
        };
    }

    let (format, response) =
        mesh_mcp::dispatch_request::<GenericMcpRequest, _, _>(&line, &registry, move |request| {
            let app = app.clone();
            let explicit_socket = explicit_socket.clone();
            async move {
                match request {
                    GenericMcpRequest::JsonlCall {
                        method_name,
                        params,
                    } => {
                        let method_name = mesh::message::canonical_method_name(&method_name);
                        if let Some(result) = call_bridge(&app, &method_name, params.clone()).await
                        {
                            return match result {
                                Ok(value) => mesh::protocol::Response::ok_with_data(value),
                                Err(e) => mesh::protocol::Response::err(e),
                            };
                        }
                        match call_app_rpc(&app, explicit_socket.as_deref(), &method_name, params)
                            .await
                        {
                            Ok(value) => mesh::protocol::Response::ok_with_data(value),
                            Err(e) => mesh::protocol::Response::err(e.to_string()),
                        }
                    }
                }
            }
        })
        .await;

    let Some(response) = response else {
        return StatusCode::NO_CONTENT.into_response();
    };
    match mesh::jsonl::format_response(response, &format)
        .ok()
        .and_then(|line| serde_json::from_str::<Value>(&line).ok())
    {
        Some(value) => (StatusCode::OK, Json(value)).into_response(),
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "failed to format JSON-RPC response"})),
        )
            .into_response(),
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "method")]
enum GenericMcpRequest {
    #[serde(rename = "jsonl_call")]
    JsonlCall {
        method_name: String,
        #[serde(default)]
        params: Value,
    },
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/jsonrpc/:app", post(proxy_json_rpc))
        .route("/mcp/:app", post(proxy_mcp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh::tagged::{NameOrTag, TaggedRecord};
    use mesh::wire::{TaggedRecordHandler, response_ok, serve_line_session};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    struct CustomPingTextHandler(Value);

    #[async_trait::async_trait]
    impl TaggedRecordHandler for CustomPingTextHandler {
        async fn handle_record(
            &self,
            record: TaggedRecord,
        ) -> Result<Option<TaggedRecord>, anyhow::Error> {
            assert_eq!(record.component, NameOrTag::Name("custom".to_string()));
            assert_eq!(record.method, NameOrTag::Name("ping".to_string()));
            assert_eq!(
                record.env.get(&NameOrTag::Name("name".to_string())),
                Some(&json!("x"))
            );
            Ok(Some(response_ok(
                record.id.expect("request id"),
                self.0.clone(),
            )))
        }
    }

    #[tokio::test]
    async fn call_socket_rpc_detects_seqpacket_cbor_by_suffix_and_probe() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("svc")).unwrap();

        // 1. Explicit `.cbor` socket
        let cbor_path = dir.path().join("svc").join("mesh.sock.cbor");
        let cbor_listener = mesh::seqpacket::UnixSeqpacketListener::bind(&cbor_path).unwrap();
        let cbor_server = tokio::spawn(async move {
            let stream = cbor_listener.accept().await.unwrap();
            let (record, fds) = stream.recv_cbor_record().await.unwrap().unwrap();
            assert!(fds.is_empty());
            assert_eq!(record.component, NameOrTag::Name("custom".to_string()));
            assert_eq!(record.method, NameOrTag::Name("ping".to_string()));
            assert_eq!(
                record.env.get(&NameOrTag::Name("name".to_string())),
                Some(&json!("x"))
            );
            let reply = TaggedRecord {
                id: record.id,
                result: Some(json!({"success": true, "data": {"ok": 1}})),
                ..Default::default()
            };
            stream.send_cbor_record(&reply, &[]).await.unwrap();
        });
        let result = call_socket_rpc(
            cbor_path.to_str().unwrap(),
            "custom.ping",
            json!({"name": "x"}),
        )
        .await
        .unwrap();
        assert_eq!(result, json!({"ok": 1}));
        cbor_server.await.unwrap();

        // 2. Non-`.cbor` live `SOCK_SEQPACKET` socket (detected by socket probe)
        let probed_path = dir.path().join("svc").join("custom.sock");
        let probed_listener = mesh::seqpacket::UnixSeqpacketListener::bind(&probed_path).unwrap();
        let probed_server = tokio::spawn(async move {
            loop {
                let stream = probed_listener.accept().await.unwrap();
                let Some((record, fds)) = stream.recv_cbor_record().await.unwrap() else {
                    continue;
                };
                assert!(fds.is_empty());
                assert_eq!(record.component, NameOrTag::Name("custom".to_string()));
                assert_eq!(record.method, NameOrTag::Name("ping".to_string()));
                let reply = TaggedRecord {
                    id: record.id,
                    result: Some(json!({"success": true, "data": {"ok": 2}})),
                    ..Default::default()
                };
                stream.send_cbor_record(&reply, &[]).await.unwrap();
                break;
            }
        });
        let result = call_socket_rpc(
            probed_path.to_str().unwrap(),
            "custom.ping",
            json!({"name": "x"}),
        )
        .await
        .unwrap();
        assert_eq!(result, json!({"ok": 2}));
        probed_server.await.unwrap();
    }

    #[tokio::test]
    async fn call_socket_rpc_detects_jsonrpc_and_text_streams() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("svc")).unwrap();

        // 1. JSON-RPC 2.0 stream on `.sock`
        let sock_path = dir.path().join("svc").join("mesh.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["jsonrpc"], "2.0");
            assert_eq!(req["method"], "custom.ping");
            assert_eq!(req["params"]["name"], "x");
            let resp = json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"ok": 3}
            });
            writer
                .write_all(format!("{resp}\n").as_bytes())
                .await
                .unwrap();
            writer.flush().await.unwrap();
        });
        let result = call_socket_rpc(
            sock_path.to_str().unwrap(),
            "custom.ping",
            json!({"name": "x"}),
        )
        .await
        .unwrap();
        assert_eq!(result, json!({"ok": 3}));
        server.await.unwrap();

        // 2. Structured text stream on `.text`
        let text_path = dir.path().join("svc").join("mesh.text");
        let text_listener = tokio::net::UnixListener::bind(&text_path).unwrap();
        let text_server = tokio::spawn(async move {
            let (mut stream, _) = text_listener.accept().await.unwrap();
            serve_line_session(
                &mut stream,
                &CustomPingTextHandler(json!({"ok": 4})),
                None,
            )
            .await
            .unwrap();
        });
        let result = call_socket_rpc(
            text_path.to_str().unwrap(),
            "custom.ping",
            json!({"name": "x"}),
        )
        .await
        .unwrap();
        assert_eq!(result, json!({"ok": 4}));
        text_server.await.unwrap();
    }
}
