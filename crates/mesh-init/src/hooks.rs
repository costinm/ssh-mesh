//! `mesh-init` trigger catalog and (with `advanced-hooks`) host-method bridge.
//!
//! All [`TriggerSpec`] descriptors live in static `.rodata` memory. Default builds
//! expose only pure synchronous admission hooks (`control.request`, `service.pre_start`,
//! `service.pre_stop`). Enabling `advanced-hooks` adds lifecycle/event triggers and
//! [`MeshInitHookCaller`] (`Weak<Daemon>`).

use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "advanced-hooks")]
use std::sync::Weak;
#[cfg(feature = "advanced-hooks")]
use std::time::Duration;

#[cfg(feature = "advanced-hooks")]
use async_trait::async_trait;
use mesh::config::AppConfig;
#[cfg(feature = "advanced-hooks")]
use mesh::hooks::{HookError, cel_cbor_to_json, json_to_cel_cbor_sanitized};
use mesh::hooks::{TriggerConfig, TriggerSpec};
#[cfg(feature = "advanced-hooks")]
use mesh_cel::{AsyncMeshCaller, MeshCallDescriptor};
use serde_json::Value;
#[cfg(feature = "advanced-hooks")]
use serde_json::json;

#[cfg(feature = "advanced-hooks")]
use crate::daemon::Daemon;

/// Wire component ID for `mesh-init` (`mesh::mesh_init_ids::COMPONENT_MESH_INIT`).
#[cfg(feature = "advanced-hooks")]
pub const COMPONENT_MESH_INIT_ID: i32 = 3;
/// Host-local virtual component ID for `mesh.call(...)` local service RPC dispatch.
#[cfg(feature = "advanced-hooks")]
pub const COMPONENT_MESH_CALL_ID: i32 = -2;

#[cfg(feature = "advanced-hooks")]
const METHOD_STATUS: i32 = 1;
#[cfg(feature = "advanced-hooks")]
const METHOD_LIST: i32 = 2;
#[cfg(feature = "advanced-hooks")]
const METHOD_START: i32 = 3;
#[cfg(feature = "advanced-hooks")]
const METHOD_STOP: i32 = 4;
#[cfg(feature = "advanced-hooks")]
const METHOD_RESTART: i32 = 5;
#[cfg(feature = "advanced-hooks")]
const METHOD_FREEZE: i32 = 6;
#[cfg(feature = "advanced-hooks")]
const METHOD_UNFREEZE: i32 = 7;

#[cfg(feature = "advanced-hooks")]
const METHOD_MESH_CALL: i32 = 1;

const BLOCKED_HOOK_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
];

/// Passive compile-time table of admission hook attachment points exposed by default `mesh-init`.
#[cfg(not(feature = "advanced-hooks"))]
pub const MESH_INIT_TRIGGERS: &[TriggerSpec] = &[
    TriggerSpec {
        name: "control.request",
        id: Some(1),
        description: "Evaluated before dispatching a mesh-init control socket request",
        fields: &[
            ("action", 1),
            ("service", 2),
            ("caller_uid", 3),
            ("caller_pid", 4),
            ("impersonated_user", 5),
            ("args", 6),
        ],
        fail_closed: true,
        allow_active_calls: false,
    },
    TriggerSpec {
        name: "service.pre_start",
        id: Some(2),
        description: "Evaluated right before spawning or unfreezing a managed service",
        fields: &[
            ("service", 1),
            ("command", 2),
            ("uid", 3),
            ("gid", 4),
            ("trigger", 5),
            ("env", 6),
        ],
        fail_closed: true,
        allow_active_calls: false,
    },
    TriggerSpec {
        name: "service.pre_stop",
        id: Some(4),
        description: "Evaluated before transitioning a running service to stopping",
        fields: &[("service", 1), ("pid", 2), ("reason", 3)],
        fail_closed: true,
        allow_active_calls: false,
    },
];

/// Passive compile-time table of all hook attachment points exposed by `mesh-init` with `advanced-hooks`.
#[cfg(feature = "advanced-hooks")]
pub const MESH_INIT_TRIGGERS: &[TriggerSpec] = &[
    TriggerSpec {
        name: "control.request",
        id: Some(1),
        description: "Evaluated before dispatching a mesh-init control socket request",
        fields: &[
            ("action", 1),
            ("service", 2),
            ("caller_uid", 3),
            ("caller_pid", 4),
            ("impersonated_user", 5),
            ("args", 6),
        ],
        fail_closed: true,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "service.pre_start",
        id: Some(2),
        description: "Evaluated right before spawning or unfreezing a managed service",
        fields: &[
            ("service", 1),
            ("command", 2),
            ("uid", 3),
            ("gid", 4),
            ("trigger", 5),
            ("env", 6),
        ],
        fail_closed: true,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "service.post_start",
        id: Some(3),
        description: "Emitted asynchronously after a managed service child spawns",
        fields: &[("service", 1), ("pid", 2), ("trigger", 3)],
        fail_closed: false,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "service.pre_stop",
        id: Some(4),
        description: "Evaluated before transitioning a running service to stopping",
        fields: &[("service", 1), ("pid", 2), ("reason", 3)],
        fail_closed: true,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "service.exit",
        id: Some(5),
        description: "Emitted after a managed service process exits",
        fields: &[
            ("service", 1),
            ("pid", 2),
            ("exit_code", 3),
            ("signal", 4),
            ("uptime_ms", 5),
            ("restart_count", 6),
        ],
        fail_closed: false,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "pressure.changed",
        id: Some(6),
        description: "Emitted when classified resource pressure changes state",
        fields: &[
            ("level", 1),
            ("previous_level", 2),
            ("memory_available_mb", 3),
            ("running_services", 4),
            ("cpu_avg10", 5),
            ("memory_avg10", 6),
        ],
        fail_closed: false,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "config.reload",
        id: Some(7),
        description: "Emitted after configuration directory reconciliation succeeds",
        fields: &[("services_count", 1), ("triggers_count", 2)],
        fail_closed: false,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "device.event",
        id: Some(8),
        description: "Evaluated before broadcasting an injected device event, and emitted asynchronously for kernel/udev events",
        fields: &[
            ("action", 1),
            ("subsystem", 2),
            ("devname", 3),
            ("devpath", 4),
            ("devtype", 5),
            ("devlinks", 6),
            ("major", 7),
            ("minor", 8),
            ("source", 9),
            ("properties", 10),
        ],
        fail_closed: false,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "event",
        id: Some(9),
        description: "Evaluated before acknowledging or committing an injected control RPC event",
        fields: &[("name", 1), ("source", 2), ("caller_uid", 3), ("data", 4)],
        fail_closed: false,
        allow_active_calls: true,
    },
    TriggerSpec {
        name: "net.event",
        id: Some(10),
        description: "Evaluated before committing register_namespace or injected net.event, and emitted asynchronously for NETLINK_ROUTE changes",
        fields: &[
            ("action", 1),
            ("kind", 2),
            ("ifname", 3),
            ("ifindex", 4),
            ("link_kind", 5),
            ("up", 6),
            ("address", 7),
            ("family", 8),
            ("nsid", 9),
            ("service", 10),
            ("pid", 11),
            ("netns", 12),
            ("source", 13),
        ],
        fail_closed: false,
        allow_active_calls: true,
    },
];

/// Active CEL caller bridging `mesh_init.*` method invocations to [`Daemon`] via [`Weak`].
#[cfg(feature = "advanced-hooks")]
pub struct MeshInitHookCaller {
    daemon: Weak<Daemon>,
}

#[cfg(feature = "advanced-hooks")]
impl MeshInitHookCaller {
    /// Construct a caller referencing `daemon` weakly to avoid reference cycles.
    pub fn new(daemon: Weak<Daemon>) -> Self {
        Self { daemon }
    }
}

#[cfg(feature = "advanced-hooks")]
#[async_trait]
impl AsyncMeshCaller for MeshInitHookCaller {
    fn descriptors(&self) -> Vec<MeshCallDescriptor> {
        vec![
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "status".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_STATUS,
                max_timeout_ms: 250,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "list".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_LIST,
                max_timeout_ms: 250,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "start".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_START,
                max_timeout_ms: 2_000,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "stop".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_STOP,
                max_timeout_ms: 2_000,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "restart".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_RESTART,
                max_timeout_ms: 2_000,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "freeze".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_FREEZE,
                max_timeout_ms: 2_000,
            },
            MeshCallDescriptor {
                component: "mesh-init".to_owned(),
                method: "unfreeze".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_INIT_ID,
                method_id: METHOD_UNFREEZE,
                max_timeout_ms: 2_000,
            },
            MeshCallDescriptor {
                component: "mesh".to_owned(),
                method: "call".to_owned(),
                alias: None,
                component_id: COMPONENT_MESH_CALL_ID,
                method_id: METHOD_MESH_CALL,
                max_timeout_ms: 2_000,
            },
        ]
    }

    async fn call(
        &self,
        component_id: i32,
        method_id: i32,
        params_cbor: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, HookError> {
        let Some(daemon) = self.daemon.upgrade() else {
            return Err(HookError::NotFound);
        };
        let params = if params_cbor.is_empty() {
            Value::Null
        } else {
            cel_cbor_to_json(params_cbor)?
        };

        if component_id == COMPONENT_MESH_CALL_ID && method_id == METHOD_MESH_CALL {
            let result_val = invoke_local_mesh_call(&daemon, &params, timeout).await?;
            return json_to_cel_cbor_sanitized(&result_val);
        }

        if component_id != COMPONENT_MESH_INIT_ID {
            return Err(HookError::NotFound);
        }
        let service_name = params
            .get("name")
            .or_else(|| params.get("service"))
            .and_then(Value::as_str);

        let result_val = match method_id {
            METHOD_STATUS => daemon.hook_status_snapshot(service_name),
            METHOD_LIST => json!({
                "services": daemon.hook_list_services(),
            }),
            METHOD_START => {
                let name = service_name.ok_or(HookError::Type)?;
                let args: Vec<String> = params
                    .get("args")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let mut env = HashMap::new();
                if let Some(obj) = params.get("env").and_then(Value::as_object) {
                    for (k, v) in obj {
                        let formatted = match v {
                            Value::String(s) => s.clone(),
                            Value::Bool(b) => b.to_string(),
                            Value::Number(n) => n.to_string(),
                            _ => continue,
                        };
                        env.insert(k.clone(), formatted);
                    }
                }
                daemon
                    .hook_start_service(name, args, env)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?
            }
            METHOD_STOP => {
                let name = service_name.ok_or(HookError::Type)?;
                daemon
                    .hook_stop_service(name)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?
            }
            METHOD_RESTART => {
                let name = service_name.ok_or(HookError::Type)?;
                daemon
                    .hook_restart_service(name)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?
            }
            METHOD_FREEZE => {
                let name = service_name.ok_or(HookError::Type)?;
                let reason = params
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                daemon
                    .hook_freeze_service(name, reason)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?
            }
            METHOD_UNFREEZE => {
                let name = service_name.ok_or(HookError::Type)?;
                daemon
                    .hook_unfreeze_service(name)
                    .await
                    .map_err(|_| HookError::Invoke(-1))?
            }
            _ => return Err(HookError::NotFound),
        };

        json_to_cel_cbor_sanitized(&result_val)
    }
}

#[cfg(feature = "advanced-hooks")]
async fn invoke_local_mesh_call(
    daemon: &Daemon,
    params: &Value,
    timeout: Duration,
) -> Result<Value, HookError> {
    let service = params
        .get("service")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target = params
        .get("target")
        .or_else(|| params.get("socket"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_method = params
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(HookError::Type)?;
    let explicit_component = params
        .get("component")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let format_override = params
        .get("format")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if service == Some("mesh-init") {
        return Err(HookError::Reentrancy);
    }

    if let Some(fmt) = format_override
        && !fmt.eq_ignore_ascii_case("auto")
    {
        let normalized = fmt.to_ascii_lowercase();
        if !matches!(normalized.as_str(), "fval" | "fval4" | "cbor" | "tagged-cbor") {
            return Err(HookError::Unsupported);
        }
    }

    let endpoint = if let Some(dest) = target {
        mesh::rpc::RpcEndpoint::detect_destination(dest, None).map_err(|_| HookError::Malformed)?
    } else if let Some(svc) = service {
        match mesh::rpc::RpcEndpoint::resolve_destination(svc, None) {
            Ok(Some(ep)) => ep,
            _ => {
                let sock_path = mesh::paths::resolve_service_socket(svc);
                mesh::rpc::RpcEndpoint::detect_destination(&sock_path.to_string_lossy(), None)
                    .map_err(|_| HookError::Malformed)?
            }
        }
    } else {
        return Err(HookError::Type);
    };

    let socket_path = match &endpoint.transport {
        mesh::rpc::RpcTransport::UdsSeqpacket(p) | mesh::rpc::RpcTransport::UdsStream(p) => p,
        _ => return Err(HookError::Unsupported),
    };

    if !daemon.config.socket_path.is_empty() {
        let own_stream = std::path::Path::new(&daemon.config.socket_path);
        let own_cbor_str = crate::server::seqpacket_socket_path(&daemon.config.socket_path);
        let own_cbor = std::path::Path::new(&own_cbor_str);
        if socket_path == own_stream
            || socket_path == own_cbor
            || mesh::seqpacket::seqpacket_path(socket_path) == own_cbor
        {
            return Err(HookError::Reentrancy);
        }
    }

    let (component_name, method_name) = if let Some((comp, meth)) = raw_method.split_once('.') {
        (explicit_component.unwrap_or(comp), meth)
    } else {
        (explicit_component.or(service).unwrap_or("mesh"), raw_method)
    };
    if component_name.is_empty() || method_name.is_empty() {
        return Err(HookError::Type);
    }

    let mut env = BTreeMap::new();
    if let Some(obj) = params.get("params").and_then(Value::as_object) {
        for (k, v) in obj {
            env.insert(mesh::tagged::NameOrTag::Name(k.clone()), v.clone());
        }
    }
    let record = mesh::tagged::TaggedRecord {
        component: mesh::tagged::NameOrTag::Name(component_name.to_owned()),
        method: mesh::tagged::NameOrTag::Name(method_name.to_owned()),
        id: Some(json!(1)),
        env,
        ..Default::default()
    };

    let target_hint = target.or(service).unwrap_or("");
    let full_method = format!("{component_name}.{method_name}");
    let catalog = mesh::rpc::resolve_catalog_for_target(target_hint, Some(&full_method))
        .ok()
        .flatten();

    let reply = match &endpoint.transport {
        mesh::rpc::RpcTransport::UdsSeqpacket(p) => {
            let call_fut = async {
                let sock = mesh::seqpacket::UnixSeqpacket::connect(p).await?;
                let wire_record = catalog
                    .as_deref()
                    .map(|cat| cat.prepare_cbor_record(&record))
                    .unwrap_or_else(|| record.clone());
                sock.send_fval_record(&wire_record, &[]).await?;
                let Some((reply, fds)) = sock.recv_fval_record().await? else {
                    anyhow::bail!(
                        "seqpacket endpoint {} closed without a response",
                        p.display()
                    );
                };
                anyhow::ensure!(fds.is_empty(), "unexpected file descriptors in FVal4 reply");
                Ok::<_, anyhow::Error>(Some(reply))
            };
            tokio::time::timeout(timeout, call_fut)
                .await
                .map_err(|error| {
                    tracing::warn!(
                        target = target_hint,
                        method = %full_method,
                        %error,
                        "cel_mesh_call_failed"
                    );
                    HookError::Invoke(-1)
                })?
                .map_err(|error| {
                    tracing::warn!(
                        target = target_hint,
                        method = %full_method,
                        %error,
                        "cel_mesh_call_failed"
                    );
                    HookError::Invoke(-1)
                })?
        }
        mesh::rpc::RpcTransport::UdsStream(p) => {
            let fval = mesh::seqpacket::seqpacket_path(p);
            let call_fut = async {
                match mesh::seqpacket::UnixSeqpacket::connect(&fval).await {
                    Ok(sock) => {
                        let wire_record = catalog
                            .as_deref()
                            .map(|cat| cat.prepare_cbor_record(&record))
                            .unwrap_or_else(|| record.clone());
                        sock.send_fval_record(&wire_record, &[]).await?;
                        let Some((reply, fds)) = sock.recv_fval_record().await? else {
                            anyhow::bail!(
                                "seqpacket endpoint {} closed without a response",
                                fval.display()
                            );
                        };
                        anyhow::ensure!(
                            fds.is_empty(),
                            "unexpected file descriptors in FVal4 reply"
                        );
                        Ok::<_, anyhow::Error>(Some(reply))
                    }
                    Err(_) if endpoint.encoding == mesh::rpc::RpcEncoding::Text => {
                        Err(anyhow::anyhow!("unsupported text RPC encoding"))
                    }
                    Err(seq_err) => match tokio::net::UnixStream::connect(p).await {
                        Ok(stream) => {
                            mesh::rpc::call_stream(
                                stream,
                                &record,
                                catalog.as_deref(),
                                &mesh::rpc::RpcEncoding::TaggedCbor,
                            )
                            .await
                        }
                        Err(_) => Err(seq_err.into()),
                    },
                }
            };
            tokio::time::timeout(timeout, call_fut)
                .await
                .map_err(|error| {
                    tracing::warn!(
                        target = target_hint,
                        method = %full_method,
                        %error,
                        "cel_mesh_call_failed"
                    );
                    HookError::Invoke(-1)
                })?
                .map_err(|error| {
                    if endpoint.encoding == mesh::rpc::RpcEncoding::Text
                        && error.to_string().contains("unsupported text")
                    {
                        HookError::Unsupported
                    } else {
                        tracing::warn!(
                            target = target_hint,
                            method = %full_method,
                            %error,
                            "cel_mesh_call_failed"
                        );
                        HookError::Invoke(-1)
                    }
                })?
        }
        _ => return Err(HookError::Unsupported),
    };
    let val = match reply {
        Some(rec) => mesh::rpc::unwrap_rpc_result(&rec).map_err(|error| {
            tracing::warn!(
                target = target_hint,
                method = %full_method,
                %error,
                "cel_mesh_call_rpc_error"
            );
            HookError::Invoke(-1)
        })?,
        None => Value::Null,
    };
    Ok(Daemon::ok_hook_object(Some(val), json!({})))
}

/// Collect trigger chains across trusted service configurations in deterministic name order.
pub fn collect_triggers(
    configs: &HashMap<String, AppConfig>,
    config_dirs: &[crate::config::ConfigDirEntry],
) -> Vec<TriggerConfig> {
    let mut keys: Vec<&String> = configs.keys().collect();
    keys.sort();
    let mut out = Vec::new();
    for key in keys {
        if let Some(cfg) = configs.get(key)
            && !cfg.triggers.is_empty()
        {
            if crate::config::manifest_triggers_trusted(cfg, config_dirs) {
                out.extend(cfg.triggers.iter().cloned());
            } else {
                tracing::warn!(
                    service = %cfg.name,
                    source = cfg.source_path.as_deref().unwrap_or("<none>"),
                    count = cfg.triggers.len(),
                    "skipping_triggers_from_untrusted_manifest"
                );
            }
        }
    }
    out
}

/// Extract safe `"env.<KEY>"` mutations emitted by `service.pre_start` hooks.
pub fn extract_env_mutations(mutations: &BTreeMap<String, Value>) -> HashMap<String, String> {
    let mut env = HashMap::new();
    for (key, value) in mutations {
        let Some(env_key) = key.strip_prefix("env.") else {
            continue;
        };
        if !is_valid_env_name(env_key) || BLOCKED_HOOK_ENV_VARS.contains(&env_key) {
            continue;
        }
        let formatted = match value {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        env.insert(env_key.to_owned(), formatted);
    }
    env
}

fn is_valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().enumerate().all(|(idx, byte)| {
            byte == b'_' || byte.is_ascii_alphabetic() || (idx > 0 && byte.is_ascii_digit())
        })
}
