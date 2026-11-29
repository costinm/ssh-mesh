use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::AppState;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method")]
enum SshMeshMcpRequest {
    #[serde(rename = "jsonl_call")]
    JsonlCall {
        socket_path: String,
        method_name: String,
        #[serde(default)]
        params: Value,
    },
}

static SERVICE_REGISTRY: std::sync::LazyLock<mesh::registry::ServiceRegistry> =
    std::sync::LazyLock::new(|| {
        let tools: Value = serde_json::from_str(include_str!("../resources/tools.json"))
            .expect("ssh-mesh generated tools.json must be valid JSON");
        mesh::registry::ServiceRegistry::new("ssh-mesh").with_tools_json(tools)
    });

/// Shared service metadata registry backed by the embedded `tools.json` catalog.
pub fn service_registry() -> &'static mesh::registry::ServiceRegistry {
    &SERVICE_REGISTRY
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/", post(handle_mcp_json_rpc))
}

async fn handle_mcp_json_rpc(Json(payload): Json<Value>) -> impl IntoResponse {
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
    let registry = service_registry();
    let (format, response) =
        mesh_mcp::dispatch_request::<SshMeshMcpRequest, _, _>(&line, registry, |request| async {
            match request {
                SshMeshMcpRequest::JsonlCall {
                    socket_path,
                    method_name,
                    params,
                } => {
                    let method_name = mesh::message::canonical_method_name(&method_name);
                    match crate::generic_proxy::call_socket_rpc(&socket_path, &method_name, params)
                        .await
                    {
                        Ok(value) => mesh::protocol::Response::ok_with_data(value),
                        Err(e) => mesh::protocol::Response::err(e.to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn embedded_service_registry_serves_tools_catalog() {
        let resp = service_registry().tools().await;
        assert!(resp.success, "expected embedded tools response: {resp:?}");
        let tools = resp.data.unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(tools.iter().any(|name| name == "ssh-mesh.jsonl_call"));
        assert!(tools.iter().any(|name| name == "ssh-mesh.certs/reload"));
        assert!(tools.iter().any(|name| name == "ssh-mesh.sshc/connect"));
    }
}
