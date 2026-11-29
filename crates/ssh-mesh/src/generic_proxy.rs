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

fn app_socket_path(app: &str, explicit: Option<&str>) -> String {
    if let Some(socket) = explicit
        && !socket.is_empty()
    {
        return socket.to_string();
    }

    let env_name = format!("{}_UDS", app.to_uppercase().replace('-', "_"));
    if let Ok(socket) = std::env::var(env_name) {
        return socket;
    }

    if app == "mesh-init" {
        return mesh::paths::AppPaths::for_app("mesh-init")
            .mesh_socket()
            .to_string_lossy()
            .into_owned();
    }

    mesh::paths::AppPaths::for_app(app)
        .mesh_socket()
        .to_string_lossy()
        .into_owned()
}

async fn send_seqpacket_cbor_rpc(
    cbor_socket: &str,
    record: &mesh::tagged::TaggedRecord,
) -> Result<Value, anyhow::Error> {
    let stream = mesh::seqpacket::UnixSeqpacket::connect(cbor_socket).await?;
    stream.send_cbor_record(record, &[]).await?;
    let (reply, fds) = stream
        .recv_cbor_record()
        .await?
        .ok_or_else(|| anyhow::anyhow!("seqpacket service closed without a response"))?;
    anyhow::ensure!(fds.is_empty(), "unexpected file descriptors in RPC reply");
    if let Some(error) = reply.error {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("CBOR RPC failed")
            .to_string();
        anyhow::bail!("{}", message);
    }
    let result = reply.result.unwrap_or(Value::Null);
    if let Some(success) = result.get("success").and_then(Value::as_bool) {
        if success {
            return Ok(result.get("data").cloned().unwrap_or_else(|| json!({})));
        }
        let message = result
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("CBOR RPC failed")
            .to_string();
        anyhow::bail!("{}", message);
    }
    Ok(result)
}

fn infer_app_candidates(socket: &str, method: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some((prefix, _)) = method.split_once('.')
        && !prefix.is_empty()
    {
        candidates.push(prefix.to_owned());
    }
    if let Some(parent) = std::path::Path::new(socket)
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        && !parent.is_empty()
        && !candidates.iter().any(|existing| existing == parent)
    {
        candidates.push(parent.to_owned());
    }
    candidates
}

pub(crate) async fn call_socket_rpc(
    socket: &str,
    method: &str,
    params: Value,
) -> Result<Value, anyhow::Error> {
    let candidates = infer_app_candidates(socket, method);
    let resolver = mesh::catalog::service_catalog_resolver();
    let app = candidates
        .iter()
        .find(|candidate| matches!(resolver.resolve(candidate), Some(Ok(_))))
        .or_else(|| candidates.first())
        .map(String::as_str)
        .unwrap_or("");
    call_app_rpc(app, socket, method, params).await
}

pub(crate) async fn call_app_rpc(
    app: &str,
    socket: &str,
    method: &str,
    params: Value,
) -> Result<Value, anyhow::Error> {
    let cbor_socket = if socket.ends_with(".cbor") {
        socket.to_owned()
    } else {
        format!("{socket}.cbor")
    };
    if std::path::Path::new(&cbor_socket).exists() {
        if !app.is_empty()
            && let Some(Ok(resolved)) = mesh::catalog::service_catalog_resolver().resolve(app)
        {
            let qualified = if resolved.catalog.method(method).is_some() {
                Some(method.to_owned())
            } else {
                let dot = format!("{app}.{method}");
                resolved.catalog.method(&dot).is_some().then_some(dot)
            };
            if let Some(qualified) = qualified {
                let params_obj = if params.is_null() { json!({}) } else { params };
                let mut record = resolved.catalog.record_from_value(&qualified, &params_obj)?;
                record.id = Some(json!(1));
                return send_seqpacket_cbor_rpc(&cbor_socket, &record).await;
            }
        }
        if socket.ends_with(".cbor") {
            let qualified = if method.contains('.') || app.is_empty() {
                method.to_owned()
            } else {
                format!("{app}.{method}")
            };
            let params_obj = if params.is_null() { json!({}) } else { params };
            let mut record =
                mesh::tagged::TaggedCatalog::default().record_from_value(&qualified, &params_obj)?;
            record.id = Some(json!(1));
            return send_seqpacket_cbor_rpc(&cbor_socket, &record).await;
        }
    }
    crate::jsonl_proxy::call_json_rpc(socket, method, params)
        .await
        .and_then(crate::jsonl_proxy::jsonl_response_payload)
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
    let socket = app_socket_path(&app, query.socket.as_deref());
    match call_app_rpc(&app, &socket, method, params).await {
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

    let socket = app_socket_path(&app, query.socket.as_deref());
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
        return match call_app_rpc(&app, &socket, &name, arguments).await {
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
            let socket = socket.clone();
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
                        match call_app_rpc(&app, &socket, &method_name, params).await {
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
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[test]
    fn infer_app_candidates_extracts_method_prefix_and_parent_dir() {
        assert_eq!(
            infer_app_candidates("/run/mesh/lmesh/mesh.sock", "mesh-init.status"),
            vec!["mesh-init".to_string(), "lmesh".to_string()]
        );
        assert_eq!(
            infer_app_candidates("/run/mesh/mesh-init/mesh.sock.cbor", "mesh-init.status"),
            vec!["mesh-init".to_string()]
        );
        assert_eq!(
            infer_app_candidates("/run/mesh/lmesh/mesh.sock", "nodes"),
            vec!["lmesh".to_string()]
        );
    }

    #[tokio::test]
    async fn call_socket_rpc_uses_seqpacket_cbor_when_explicit_cbor_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("svc").join("mesh.sock.cbor");
        std::fs::create_dir_all(sock_path.parent().unwrap()).unwrap();
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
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
            sock_path.to_str().unwrap(),
            "custom.ping",
            json!({"name": "x"}),
        )
        .await
        .unwrap();
        assert_eq!(result, json!({"ok": 1}));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn call_socket_rpc_falls_back_to_jsonrpc_stream_without_cbor() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("svc").join("mesh.sock");
        std::fs::create_dir_all(sock_path.parent().unwrap()).unwrap();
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
                "result": {"ok": 2}
            });
            writer
                .write_all(format!("{}\n", resp).as_bytes())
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
        assert_eq!(result, json!({"ok": 2}));
        server.await.unwrap();
    }
}
