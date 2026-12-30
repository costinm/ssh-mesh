use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use serde_json::{Value, json};

use crate::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().route("/", post(handle_mcp_json_rpc))
}

async fn handle_mcp_json_rpc(
    State(state): State<AppState>,
    headers: HeaderMap,
    identity: Option<axum::Extension<crate::httpauth::Identity>>,
    Json(payload): Json<Value>,
) -> impl IntoResponse {
    if identity.is_none()
        && let Err(error) = state.mesh_services().authorize(None, &headers)
    {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "jsonrpc": "2.0",
                "id": payload.get("id").cloned().unwrap_or(Value::Null),
                "error": { "code": -32001, "message": error.to_string() }
            })),
        )
            .into_response();
    }

    if payload
        .get("method")
        .and_then(Value::as_str)
        .map(mesh::message::canonical_method_name)
        .as_deref()
        == Some("tools/call")
    {
        let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));
        let Some(raw_name) = params.get("name").and_then(Value::as_str) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "tools/call requires name"})),
            )
                .into_response();
        };
        let canonical = mesh::message::canonical_method_name(raw_name);
        let method = if canonical.contains('.') {
            canonical
        } else {
            format!("ssh-mesh.{canonical}")
        };
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let caller = crate::mesh_rest::resolved_http_caller(
            identity.as_ref().map(|ext| &ext.0),
            state.mesh_services().has_api_key(),
        );
        let rpc_id = payload.get("id").cloned();
        let response_id = rpc_id.clone().unwrap_or(Value::Null);
        return match crate::mesh_rest::dispatch_json_rpc_method(
            &state, caller, &method, arguments, None, rpc_id,
        )
        .await
        {
            Ok(rpc) => {
                if let Some(error) = rpc.get("error") {
                    let message = error
                        .get("message")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                        .unwrap_or_else(|| error.to_string());
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": response_id,
                            "result": {
                                "content": [{ "type": "text", "text": message }],
                                "isError": true
                            }
                        })),
                    )
                        .into_response()
                } else {
                    let value = rpc.get("result").cloned().unwrap_or(Value::Null);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": response_id,
                            "result": {
                                "content": [{ "type": "text", "text": value.to_string() }],
                                "structuredContent": value,
                                "isError": false
                            }
                        })),
                    )
                        .into_response()
                }
            }
            Err(error) => (
                StatusCode::OK,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": response_id,
                    "result": {
                        "content": [{ "type": "text", "text": error.to_string() }],
                        "isError": true
                    }
                })),
            )
                .into_response(),
        };
    }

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
    let catalog = mesh_mcp::DynamicMcpCatalog::from_env("ssh-mesh");
    let (format, response) =
        mesh_mcp::dispatch_request::<Value, _, _, _>(&line, &catalog, |_| async {
            mesh::protocol::Response::err("unknown MCP method")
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    struct McpDirGuard(Option<std::ffi::OsString>);

    impl McpDirGuard {
        fn set(path: &std::path::Path) -> Self {
            let prev = std::env::var_os("MESH_MCP_DIR");
            unsafe {
                std::env::set_var("MESH_MCP_DIR", path);
            }
            Self(prev)
        }
    }

    impl Drop for McpDirGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.0 {
                    Some(prev) => std::env::set_var("MESH_MCP_DIR", prev),
                    None => std::env::remove_var("MESH_MCP_DIR"),
                }
            }
        }
    }

    async fn post_mcp(state: &AppState, body: Value) -> Value {
        let resp = handle_mcp_json_rpc(State(state.clone()), HeaderMap::new(), None, Json(body))
            .await
            .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn dynamic_mcp_serves_resources_live_updates_and_drop_ins() {
        let setup = crate::test_utils::setup_test_environment(None, false)
            .await
            .unwrap();
        let state = AppState {
            ssh_server: setup.mesh_node.clone(),
            target_http_address: None,
            ssh_client_manager: setup.mesh_node.route_client_manager.clone(),
            web_root: None,
        };

        let dir = tempfile::tempdir().unwrap();
        let _guard = McpDirGuard::set(dir.path());
        let doc = mesh::api_schema::SchemaDoc::from_tools_json(
            "ssh-mesh",
            &[
                json!({
                    "name": "ssh-mesh.certs_reload",
                    "description": "Reload TLS certificates",
                    "x-component-index": 4,
                    "x-method-index": 2,
                    "x-mcp": true,
                    "inputSchema": {"type": "object", "properties": {}}
                }),
                json!({
                    "name": "ssh-mesh.sshc_connect",
                    "description": "Open outbound SSH client connection",
                    "x-component-index": 4,
                    "x-method-index": 3,
                    "x-mcp": true,
                    "inputSchema": {"type": "object", "properties": {}}
                }),
                json!({
                    "name": "ssh-mesh.internal_only",
                    "description": "Hidden from MCP",
                    "x-component-index": 4,
                    "x-method-index": 99,
                    "x-mcp": false,
                    "inputSchema": {"type": "object", "properties": {}}
                }),
            ],
        );
        std::fs::write(dir.path().join("schema.fval"), doc.encode_cbor().unwrap()).unwrap();

        let listed = post_mcp(&state, json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).await;
        let names: Vec<String> = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.iter().any(|n| n == "ssh-mesh.certs_reload"));
        assert!(names.iter().any(|n| n == "ssh-mesh.sshc_connect"));

        // Drop in a new JSON tool file without restarting.
        let extra = dir.path().join("extra.json");
        std::fs::write(&extra, json!([{"name": "dynamic.ping"}]).to_string()).unwrap();
        let listed_after =
            post_mcp(&state, json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).await;
        let names_after: Vec<String> = listed_after["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect();
        assert!(names_after.iter().any(|n| n == "dynamic.ping"));

        let res_list =
            post_mcp(&state, json!({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})).await;
        let extra_uri = res_list["result"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "extra.json")
            .unwrap()["uri"]
            .as_str()
            .unwrap()
            .to_owned();
        let read = post_mcp(
            &state,
            json!({"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": extra_uri}}),
        )
        .await;
        assert!(
            read["result"]["contents"][0]["text"]
                .as_str()
                .unwrap()
                .contains("dynamic.ping")
        );

        // Live-edit the dropped file.
        std::fs::write(&extra, json!([{"name": "dynamic.pong"}]).to_string()).unwrap();
        let listed_edit =
            post_mcp(&state, json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list"})).await;
        let names_edit: Vec<String> = listed_edit["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect();
        assert!(names_edit.iter().any(|n| n == "dynamic.pong"));
        assert!(!names_edit.iter().any(|n| n == "dynamic.ping"));
    }

    #[tokio::test]
    async fn tools_call_dispatches_registered_direct_service() {
        struct EchoService;

        #[async_trait::async_trait]
        impl mesh::wire::TaggedRecordHandler for EchoService {
            async fn handle_record(
                &self,
                record: mesh::tagged::TaggedRecord,
            ) -> anyhow::Result<Option<mesh::tagged::TaggedRecord>> {
                Ok(Some(mesh::wire::response_ok(
                    record.id.unwrap_or_else(|| json!(1)),
                    json!({
                        "method": record.method.text(),
                        "msg": record.env.get(&mesh::tagged::NameOrTag::Name("msg".into()))
                    }),
                )))
            }
        }

        let setup = crate::test_utils::setup_test_environment(None, false)
            .await
            .unwrap();
        setup.mesh_node.mesh_services.register(
            "echo",
            crate::mesh_rest::MeshService {
                component: "echo".into(),
                backend: crate::mesh_rest::MeshServiceBackend::Direct(Arc::new(EchoService)),
                encoding: mesh::rpc::RpcEncoding::TaggedCbor,
            },
        );
        let state = AppState {
            ssh_server: setup.mesh_node.clone(),
            target_http_address: None,
            ssh_client_manager: setup.mesh_node.route_client_manager.clone(),
            web_root: None,
        };
        let resp = post_mcp(
            &state,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "echo.ping", "arguments": {"msg": "hi"}}
            }),
        )
        .await;
        assert_eq!(resp["id"], 9);
        assert_eq!(resp["result"]["isError"], false, "{resp}");
        assert_eq!(resp["result"]["structuredContent"]["method"], "ping");
        assert_eq!(resp["result"]["structuredContent"]["msg"], "hi");
    }
}
