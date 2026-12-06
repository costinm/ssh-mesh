//! `ssh-mesh` trigger catalog and ingress hook helpers.
//!
//! Default builds expose pure synchronous admission predicates across `ssh.auth`,
//! `ssh.exec`, `ssh.channel_open`, `router.check`, and `http.request` with
//! `allow_active_calls: false`. Enabling `advanced-hooks` attaches [`SshMeshHookCaller`]
//! retaining only sub-handles (`RouteTable`, `connected_clients`, `MeshServiceRegistry`)
//! rather than `Arc<MeshNode>` so no reference cycles exist.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
#[cfg(feature = "advanced-hooks")]
use std::time::Duration;

use anyhow::Result;
#[cfg(feature = "advanced-hooks")]
use async_trait::async_trait;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
#[cfg(feature = "advanced-hooks")]
use mesh::hooks::{HookError, cel_cbor_to_json, json_to_cel_cbor_sanitized};
use mesh::hooks::{HookRegistry, TriggerConfig, TriggerSpec};
#[cfg(feature = "advanced-hooks")]
use micro_cel::hooks::{AsyncMeshCaller, MeshCallDescriptor};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::ConnectedClientInfo;
use crate::mesh_rest::MeshServiceRegistry;
use crate::router::RouteTable;

/// Wire component ID for local node inspection calls exposed to CEL hooks.
#[cfg(feature = "advanced-hooks")]
pub const COMPONENT_NODE_ID: i32 = 10;
#[cfg(feature = "advanced-hooks")]
const METHOD_NODE_ROUTES: i32 = 1;
#[cfg(feature = "advanced-hooks")]
const METHOD_NODE_CLIENTS: i32 = 2;
#[cfg(feature = "advanced-hooks")]
const METHOD_NODE_SERVICES: i32 = 3;

/// Wire component ID for `mesh-init` actions forwarded over the control socket.
#[cfg(feature = "advanced-hooks")]
pub const COMPONENT_MESH_INIT_ID: i32 = 3;
#[cfg(feature = "advanced-hooks")]
const METHOD_MESH_INIT_START: i32 = 3;
#[cfg(feature = "advanced-hooks")]
const METHOD_MESH_INIT_STOP: i32 = 4;
#[cfg(feature = "advanced-hooks")]
const METHOD_MESH_INIT_RESTART: i32 = 5;

/// Passive compile-time table of hook triggers supported by `ssh-mesh`.
pub const SSH_MESH_TRIGGERS: &[TriggerSpec] = &[
    TriggerSpec {
        name: "ssh.auth",
        id: Some(1),
        description: "Evaluated before accepting an SSH authentication attempt",
        fields: &[
            ("user", 1),
            ("method", 2),
            ("remote_addr", 3),
            ("key_fingerprint", 4),
            ("cert_principals", 5),
            ("accepted", 6),
        ],
        fail_closed: true,
        allow_active_calls: cfg!(feature = "advanced-hooks"),
    },
    TriggerSpec {
        name: "ssh.exec",
        id: Some(2),
        description: "Evaluated before starting an SSH exec command or interactive shell",
        fields: &[
            ("user", 1),
            ("command", 2),
            ("is_shell", 3),
            ("route", 4),
            ("env", 5),
        ],
        fail_closed: true,
        allow_active_calls: cfg!(feature = "advanced-hooks"),
    },
    TriggerSpec {
        name: "ssh.channel_open",
        id: Some(3),
        description: "Evaluated before accepting a direct-tcpip or UDS forwarding channel",
        fields: &[
            ("user", 1),
            ("host", 2),
            ("port", 3),
            ("originator_ip", 4),
            ("originator_port", 5),
        ],
        fail_closed: true,
        allow_active_calls: cfg!(feature = "advanced-hooks"),
    },
    TriggerSpec {
        name: "router.check",
        id: Some(4),
        description: "Evaluated after route table lookup during async stream admission",
        fields: &[
            ("protocol", 1),
            ("host", 2),
            ("port", 3),
            ("path", 4),
            ("method", 5),
            ("user", 6),
            ("route", 7),
            ("allowed", 8),
        ],
        fail_closed: true,
        allow_active_calls: cfg!(feature = "advanced-hooks"),
    },
    TriggerSpec {
        name: "http.request",
        id: Some(5),
        description: "Evaluated before forwarding or routing an HTTP/HTTPS ingress request",
        fields: &[
            ("host", 1),
            ("path", 2),
            ("method", 3),
            ("user", 4),
            ("scheme", 5),
            ("route", 6),
        ],
        fail_closed: true,
        allow_active_calls: cfg!(feature = "advanced-hooks"),
    },
];

/// Non-blocking active call adapter exposing node inspection and `mesh-init` actions to CEL.
#[cfg(feature = "advanced-hooks")]
pub struct SshMeshHookCaller {
    table: Arc<RouteTable>,
    connected_clients: Arc<Mutex<HashMap<u64, ConnectedClientInfo>>>,
    mesh_services: MeshServiceRegistry,
    mesh_init_socket: Option<String>,
}

#[cfg(feature = "advanced-hooks")]
impl SshMeshHookCaller {
    /// Create a caller referencing only sub-handles (never owning `Arc<MeshNode>`).
    pub fn new(
        table: Arc<RouteTable>,
        connected_clients: Arc<Mutex<HashMap<u64, ConnectedClientInfo>>>,
        mesh_services: MeshServiceRegistry,
    ) -> Self {
        Self {
            table,
            connected_clients,
            mesh_services,
            mesh_init_socket: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_mesh_init_socket(mut self, socket_path: impl Into<String>) -> Self {
        self.mesh_init_socket = Some(socket_path.into());
        self
    }

    async fn send_mesh_init(&self, req: &mesh::protocol::Request) -> Result<()> {
        match &self.mesh_init_socket {
            Some(socket_path) => crate::sshd::mesh_init_request_on_socket(socket_path, req).await,
            None => crate::sshd::mesh_init_request(req).await,
        }
    }
}

#[cfg(feature = "advanced-hooks")]
fn parse_stop_signal(params: &Value) -> std::result::Result<Option<i32>, HookError> {
    match params.get("signal") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .and_then(|s| i32::try_from(s).ok())
            .map(Some)
            .ok_or(HookError::Type),
    }
}

#[cfg(feature = "advanced-hooks")]
#[async_trait]
impl AsyncMeshCaller for SshMeshHookCaller {
    fn descriptors(&self) -> Vec<MeshCallDescriptor> {
        vec![
            MeshCallDescriptor {
                component: "node".to_owned(),
                method: "routes".to_owned(),
                alias: None,
                component_id: COMPONENT_NODE_ID,
                method_id: METHOD_NODE_ROUTES,
                max_timeout_ms: 250,
            },
            MeshCallDescriptor {
                component: "node".to_owned(),
                method: "clients".to_owned(),
                alias: None,
                component_id: COMPONENT_NODE_ID,
                method_id: METHOD_NODE_CLIENTS,
                max_timeout_ms: 250,
            },
            MeshCallDescriptor {
                component: "node".to_owned(),
                method: "services".to_owned(),
                alias: None,
                component_id: COMPONENT_NODE_ID,
                method_id: METHOD_NODE_SERVICES,
                max_timeout_ms: 250,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "start".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_MESH_INIT_START,
                max_timeout_ms: 2_000,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "stop".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_MESH_INIT_STOP,
                max_timeout_ms: 2_000,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "restart".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_MESH_INIT_RESTART,
                max_timeout_ms: 2_000,
            },
        ]
    }

    async fn call(
        &self,
        component_id: i32,
        method_id: i32,
        params_cbor: &[u8],
        _timeout: Duration,
    ) -> std::result::Result<Vec<u8>, HookError> {
        let params = if params_cbor.is_empty() {
            Value::Null
        } else {
            cel_cbor_to_json(params_cbor)?
        };
        let service_name = params
            .get("name")
            .or_else(|| params.get("service"))
            .and_then(Value::as_str);

        let result_val = match (component_id, method_id) {
            (COMPONENT_NODE_ID, METHOD_NODE_ROUTES) => {
                let routes = self.table.snapshot_entries();
                json!({ "count": routes.len(), "routes": routes })
            }
            (COMPONENT_NODE_ID, METHOD_NODE_CLIENTS) => {
                let guard = self.connected_clients.lock().await;
                let mut clients: Vec<Value> = guard
                    .values()
                    .map(|c| json!({ "id": c.id, "user": c.user, "comment": c.comment }))
                    .collect();
                clients.sort_by(|a, b| a["id"].as_u64().cmp(&b["id"].as_u64()));
                json!({ "count": clients.len(), "clients": clients })
            }
            (COMPONENT_NODE_ID, METHOD_NODE_SERVICES) => {
                let services = self.mesh_services.list_service_names();
                json!({ "count": services.len(), "services": services })
            }
            (COMPONENT_MESH_INIT_ID, METHOD_MESH_INIT_START) => {
                let name = service_name.ok_or(HookError::Type)?;
                let req = mesh::protocol::Request::Start {
                    name: name.to_owned(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                };
                self.send_mesh_init(&req)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?;
                json!({ "started": name })
            }
            (COMPONENT_MESH_INIT_ID, METHOD_MESH_INIT_STOP) => {
                let name = service_name.ok_or(HookError::Type)?;
                let signal = parse_stop_signal(&params)?;
                let req = mesh::protocol::Request::Stop {
                    name: name.to_owned(),
                    signal,
                };
                self.send_mesh_init(&req)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?;
                json!({ "stopped": name })
            }
            (COMPONENT_MESH_INIT_ID, METHOD_MESH_INIT_RESTART) => {
                let name = service_name.ok_or(HookError::Type)?;
                let signal = parse_stop_signal(&params)?;
                let stop_req = mesh::protocol::Request::Stop {
                    name: name.to_owned(),
                    signal,
                };
                self.send_mesh_init(&stop_req)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?;
                let start_req = mesh::protocol::Request::Start {
                    name: name.to_owned(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                };
                self.send_mesh_init(&start_req)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?;
                json!({ "restarted": name })
            }
            _ => return Err(HookError::NotFound),
        };

        json_to_cel_cbor_sanitized(&result_val)
    }
}

/// Strictly build and validate a [`HookRegistry`] for a [`crate::MeshNode`].
#[cfg_attr(not(feature = "advanced-hooks"), allow(unused_variables))]
pub fn try_build_node_hooks(
    table: Arc<RouteTable>,
    connected_clients: Arc<Mutex<HashMap<u64, ConnectedClientInfo>>>,
    mesh_services: MeshServiceRegistry,
    configs: &[TriggerConfig],
) -> Result<Arc<HookRegistry>> {
    let registry = Arc::new(HookRegistry::new(SSH_MESH_TRIGGERS));
    #[cfg(feature = "advanced-hooks")]
    {
        let cel = micro_cel::hooks::CelHookEngine::new();
        cel.register_caller(Arc::new(SshMeshHookCaller::new(
            table,
            connected_clients,
            mesh_services,
        )));
        registry.set_trigger_compiler(cel);
    }
    #[cfg(not(feature = "advanced-hooks"))]
    micro_cel::hooks::register_policy_cel(&registry);
    registry.load_configs(configs)?;
    Ok(registry)
}

/// Evaluate `http.request` triggers and return an HTTP denial response if blocked.
pub(crate) async fn fire_http_request_hook(
    hooks: &HookRegistry,
    host: Option<&str>,
    path: &str,
    method: &str,
    user: Option<&str>,
    scheme: &str,
    route: Option<&str>,
) -> Option<Response> {
    if !hooks.has_triggers("http.request") {
        return None;
    }
    let mut fields = BTreeMap::new();
    fields.insert("host".into(), json!(host));
    fields.insert("path".into(), json!(path));
    fields.insert("method".into(), json!(method));
    fields.insert("user".into(), json!(user));
    fields.insert("scheme".into(), json!(scheme));
    fields.insert("route".into(), json!(route));
    let outcome = hooks.fire("http.request", &fields).await;
    if !outcome.is_denied() {
        return None;
    }
    let status = outcome
        .deny_code()
        .and_then(|c| u16::try_from(c).ok())
        .and_then(|u| StatusCode::from_u16(u).ok())
        .unwrap_or(StatusCode::FORBIDDEN);
    let reason = outcome
        .deny_reason()
        .unwrap_or("denied by http.request trigger")
        .to_owned();
    Some((status, reason).into_response())
}

/// Evaluate `ssh.auth` triggers; returns `true` if allowed or `false` if denied.
pub(crate) async fn check_ssh_auth_hook(
    hooks: &HookRegistry,
    user: &str,
    method: &str,
    key_fingerprint: Option<&str>,
    cert_principals: Option<&[String]>,
) -> bool {
    if !hooks.has_triggers("ssh.auth") {
        return true;
    }
    let mut fields = BTreeMap::new();
    fields.insert("user".into(), json!(user));
    fields.insert("method".into(), json!(method));
    fields.insert("remote_addr".into(), Value::Null);
    fields.insert("key_fingerprint".into(), json!(key_fingerprint));
    fields.insert("cert_principals".into(), json!(cert_principals));
    fields.insert("accepted".into(), json!(true));
    !hooks.fire("ssh.auth", &fields).await.is_denied()
}

/// Evaluate `ssh.exec` triggers; returns `Some(reason)` if denied.
pub(crate) async fn check_ssh_exec_hook(
    hooks: &HookRegistry,
    user: &str,
    command: Option<&str>,
    is_shell: bool,
    route: Option<&str>,
) -> Option<String> {
    if !hooks.has_triggers("ssh.exec") {
        return None;
    }
    let mut fields = BTreeMap::new();
    fields.insert("user".into(), json!(user));
    fields.insert("command".into(), json!(command));
    fields.insert("is_shell".into(), json!(is_shell));
    fields.insert("route".into(), json!(route));
    fields.insert("env".into(), json!({}));
    let outcome = hooks.fire("ssh.exec", &fields).await;
    if outcome.is_denied() {
        Some(
            outcome
                .deny_reason()
                .unwrap_or("command rejected by ssh.exec trigger")
                .to_owned(),
        )
    } else {
        None
    }
}

/// Evaluate `ssh.channel_open` triggers; returns `true` if allowed or `false` if denied.
pub(crate) async fn check_ssh_channel_open_hook(
    hooks: &HookRegistry,
    user: &str,
    host: &str,
    port: u32,
    originator_ip: &str,
    originator_port: u32,
) -> bool {
    if !hooks.has_triggers("ssh.channel_open") {
        return true;
    }
    let mut fields = BTreeMap::new();
    fields.insert("user".into(), json!(user));
    fields.insert("host".into(), json!(host));
    fields.insert("port".into(), json!(port));
    fields.insert("originator_ip".into(), json!(originator_ip));
    fields.insert("originator_port".into(), json!(originator_port));
    !hooks.fire("ssh.channel_open", &fields).await.is_denied()
}

#[cfg(all(test, feature = "advanced-hooks"))]
mod tests {
    use super::*;
    use mesh::seqpacket::UnixSeqpacketListener;
    use mesh::tagged::NameOrTag;

    fn caller_for_socket(path: &std::path::Path) -> SshMeshHookCaller {
        SshMeshHookCaller::new(
            Arc::new(RouteTable::new()),
            Arc::new(Mutex::new(HashMap::new())),
            MeshServiceRegistry::default(),
        )
        .with_mesh_init_socket(path.to_string_lossy().into_owned())
    }

    #[tokio::test]
    async fn mesh_init_stop_and_signal_validation_encode_generated_stop_request() {
        let dir = tempfile::tempdir().unwrap();
        let seq_path = dir.path().join("mesh.sock.cbor");
        let listener = UnixSeqpacketListener::bind(&seq_path).unwrap();

        let server = tokio::spawn(async move {
            let sock = listener.accept().await.unwrap();
            let (req, fds) = sock.recv_cbor_record().await.unwrap().unwrap();
            assert!(fds.is_empty());
            assert_eq!(
                req.component,
                NameOrTag::Tag(mesh_api::mesh_init_ids::COMPONENT_MESH_INIT)
            );
            assert_eq!(
                req.method,
                NameOrTag::Tag(mesh_api::mesh_init_ids::METHOD_MESH_INIT_STOP)
            );
            assert_eq!(
                req.env.get(&NameOrTag::Tag(
                    mesh_api::mesh_init_ids::FIELD_MESH_INIT_STOP_NAME
                )),
                Some(&json!("lmesh"))
            );
            assert_eq!(
                req.env.get(&NameOrTag::Tag(
                    mesh_api::mesh_init_ids::FIELD_MESH_INIT_STOP_SIGNAL
                )),
                Some(&json!(15))
            );
            sock.send_cbor_record(&mesh::wire::response_ok(req.id.unwrap(), json!({})), &[])
                .await
                .unwrap();
        });

        let caller = caller_for_socket(&seq_path);
        let invalid_params = json_to_cel_cbor_sanitized(&json!({
            "name": "lmesh",
            "signal": "SIGTERM"
        }))
        .unwrap();
        let err = caller
            .call(
                COMPONENT_MESH_INIT_ID,
                METHOD_MESH_INIT_STOP,
                &invalid_params,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, HookError::Type));

        let params = json_to_cel_cbor_sanitized(&json!({
            "name": "lmesh",
            "signal": 15
        }))
        .unwrap();
        let out_cbor = caller
            .call(
                COMPONENT_MESH_INIT_ID,
                METHOD_MESH_INIT_STOP,
                &params,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            cel_cbor_to_json(&out_cbor).unwrap(),
            json!({ "stopped": "lmesh" })
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn mesh_init_restart_stops_then_starts_and_propagates_stop_failure() {
        // 1. Success path: Stop then Start in order.
        let dir = tempfile::tempdir().unwrap();
        let seq_path = dir.path().join("mesh.sock.cbor");
        let listener = UnixSeqpacketListener::bind(&seq_path).unwrap();

        let server = tokio::spawn(async move {
            let stop_sock = listener.accept().await.unwrap();
            let (stop_req, _) = stop_sock.recv_cbor_record().await.unwrap().unwrap();
            assert_eq!(
                stop_req.method,
                NameOrTag::Tag(mesh_api::mesh_init_ids::METHOD_MESH_INIT_STOP)
            );
            assert_eq!(
                stop_req.env.get(&NameOrTag::Tag(
                    mesh_api::mesh_init_ids::FIELD_MESH_INIT_STOP_NAME
                )),
                Some(&json!("lmesh"))
            );
            stop_sock
                .send_cbor_record(
                    &mesh::wire::response_ok(stop_req.id.unwrap(), json!({})),
                    &[],
                )
                .await
                .unwrap();

            let start_sock = listener.accept().await.unwrap();
            let (start_req, _) = start_sock.recv_cbor_record().await.unwrap().unwrap();
            assert_eq!(
                start_req.method,
                NameOrTag::Tag(mesh_api::mesh_init_ids::METHOD_MESH_INIT_START)
            );
            assert_eq!(
                start_req.env.get(&NameOrTag::Tag(
                    mesh_api::mesh_init_ids::FIELD_MESH_INIT_START_NAME
                )),
                Some(&json!("lmesh"))
            );
            start_sock
                .send_cbor_record(
                    &mesh::wire::response_ok(start_req.id.unwrap(), json!({})),
                    &[],
                )
                .await
                .unwrap();
        });

        let caller = caller_for_socket(&seq_path);
        let params = json_to_cel_cbor_sanitized(&json!({ "name": "lmesh" })).unwrap();
        let out_cbor = caller
            .call(
                COMPONENT_MESH_INIT_ID,
                METHOD_MESH_INIT_RESTART,
                &params,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(
            cel_cbor_to_json(&out_cbor).unwrap(),
            json!({ "restarted": "lmesh" })
        );
        server.await.unwrap();

        // 2. Failure path: Stop error aborts restart and never invokes Start.
        let fail_dir = tempfile::tempdir().unwrap();
        let fail_seq = fail_dir.path().join("mesh.sock.cbor");
        let fail_listener = UnixSeqpacketListener::bind(&fail_seq).unwrap();

        let fail_server = tokio::spawn(async move {
            let stop_sock = fail_listener.accept().await.unwrap();
            let (stop_req, _) = stop_sock.recv_cbor_record().await.unwrap().unwrap();
            assert_eq!(
                stop_req.method,
                NameOrTag::Tag(mesh_api::mesh_init_ids::METHOD_MESH_INIT_STOP)
            );
            stop_sock
                .send_cbor_record(
                    &mesh::wire::response_error(stop_req.id.unwrap(), json!("stop failed")),
                    &[],
                )
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(50), fail_listener.accept())
                    .await
                    .is_err(),
                "start request must not run when stop fails"
            );
        });

        let fail_caller = caller_for_socket(&fail_seq);
        let err = fail_caller
            .call(
                COMPONENT_MESH_INIT_ID,
                METHOD_MESH_INIT_RESTART,
                &params,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, HookError::Invoke(-1)));
        fail_server.await.unwrap();
    }
}
