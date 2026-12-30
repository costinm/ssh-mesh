//! UDS control server for the mesh-init daemon.
//!
//! Accepts FVal4 (`fval::flat`) requests over Unix `SOCK_SEQPACKET`
//! (`mesh.sock.fval`, with atomic `SCM_RIGHTS`) with peer credential
//! verification. Authorize requests by peer UID and reject compartment peers.
//! JSON/JSON-RPC/MCP translation lives in gateway crates.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

use crate::daemon::Daemon;
use crate::generated_api_ids::*;
use crate::protocol::{Request, Response};

use mesh::tagged::{NameOrTag, TaggedRecord};
use mesh::wire::{response_error, response_ok};

mod delegation;

// ============================================================================
// Control Server
// ============================================================================

/// Default maximum number of concurrent control-socket connections.
const DEFAULT_MAX_CONTROL_CONNECTIONS: usize = 32;

/// The FVal4 `SOCK_SEQPACKET` control socket path for `socket_path`, honoring
/// `MESH_INIT_SEQPACKET_SOCK` when set and non-empty, and avoiding double `.fval` suffixes.
pub fn seqpacket_socket_path(socket_path: &str) -> String {
    if let Ok(path) = std::env::var("MESH_INIT_SEQPACKET_SOCK") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    mesh::seqpacket::seqpacket_path(std::path::Path::new(socket_path))
        .to_string_lossy()
        .into_owned()
}

/// Generated method and field descriptor table for `mesh-init` (component 3),
/// sourced from `crates/mesh-init/src/generated_api_ids.rs` (no embedded JSON).
const MESH_INIT_METHODS: &[(u32, &str, &[(u32, &str)])] = &[
    (
        METHOD_MESH_INIT_STATUS,
        "status",
        &[(FIELD_MESH_INIT_STATUS_NAME, "name")],
    ),
    (
        METHOD_MESH_INIT_START,
        "start",
        &[
            (FIELD_MESH_INIT_START_NAME, "name"),
            (FIELD_MESH_INIT_START_ARGS, "args"),
            (FIELD_MESH_INIT_START_ENV, "env"),
            (FIELD_MESH_INIT_START_CONTEXT, "context"),
        ],
    ),
    (
        METHOD_MESH_INIT_STOP,
        "stop",
        &[
            (FIELD_MESH_INIT_STOP_NAME, "name"),
            (FIELD_MESH_INIT_STOP_SIGNAL, "signal"),
        ],
    ),
    (
        METHOD_MESH_INIT_FREEZE,
        "freeze",
        &[
            (FIELD_MESH_INIT_FREEZE_NAME, "name"),
            (FIELD_MESH_INIT_FREEZE_REASON, "reason"),
        ],
    ),
    (
        METHOD_MESH_INIT_UNFREEZE,
        "unfreeze",
        &[(FIELD_MESH_INIT_UNFREEZE_NAME, "name")],
    ),
    (METHOD_MESH_INIT_RELOAD, "reload", &[]),
    (METHOD_MESH_INIT_PROCESSES, "processes", &[]),
    (
        METHOD_MESH_INIT_PROCESS,
        "process",
        &[(FIELD_MESH_INIT_PROCESS_PID, "pid")],
    ),
    (METHOD_MESH_INIT_CGROUPS, "cgroups", &[]),
    (
        METHOD_MESH_INIT_CGROUP,
        "cgroup",
        &[(FIELD_MESH_INIT_CGROUP_PATH, "path")],
    ),
    (METHOD_MESH_INIT_PRESSURE, "pressure", &[]),
    (
        METHOD_MESH_INIT_CGROUP_HIGH,
        "cgroup_high",
        &[
            (FIELD_MESH_INIT_CGROUP_HIGH_PATH, "path"),
            (FIELD_MESH_INIT_CGROUP_HIGH_PERCENTAGE, "percentage"),
            (FIELD_MESH_INIT_CGROUP_HIGH_INTERVAL, "interval"),
        ],
    ),
    (
        METHOD_MESH_INIT_MOVE_PROCESS,
        "move_process",
        &[
            (FIELD_MESH_INIT_MOVE_PROCESS_PID, "pid"),
            (FIELD_MESH_INIT_MOVE_PROCESS_CGROUP_NAME, "cgroup_name"),
        ],
    ),
    (METHOD_MESH_INIT_RECONCILE, "reconcile", &[]),
    (METHOD_MESH_INIT_SHUTDOWN, "shutdown", &[]),
    (
        METHOD_MESH_INIT_START_TERMINAL,
        "start_terminal",
        &[
            (FIELD_MESH_INIT_START_TERMINAL_NAME, "name"),
            (FIELD_MESH_INIT_START_TERMINAL_HOME, "home"),
            (FIELD_MESH_INIT_START_TERMINAL_UID, "uid"),
            (FIELD_MESH_INIT_START_TERMINAL_GID, "gid"),
            (FIELD_MESH_INIT_START_TERMINAL_PTY, "pty"),
            (FIELD_MESH_INIT_START_TERMINAL_ENV, "env"),
            (FIELD_MESH_INIT_START_TERMINAL_CONTEXT, "context"),
            (FIELD_MESH_INIT_START_TERMINAL_COMMAND, "command"),
            (FIELD_MESH_INIT_START_TERMINAL_FD_COUNT, "fd_count"),
            (FIELD_MESH_INIT_START_TERMINAL_COMPARTMENT, "compartment"),
            (FIELD_MESH_INIT_START_TERMINAL_ARGV, "argv"),
        ],
    ),
    (
        METHOD_MESH_INIT_REGISTER_NAMESPACE,
        "register_namespace",
        &[
            (FIELD_MESH_INIT_REGISTER_NAMESPACE_NAME, "name"),
            (FIELD_MESH_INIT_REGISTER_NAMESPACE_KIND, "kind"),
            (FIELD_MESH_INIT_REGISTER_NAMESPACE_TARGET_PID, "target_pid"),
        ],
    ),
    (
        METHOD_MESH_INIT_PIVOT,
        "pivot",
        &[
            (FIELD_MESH_INIT_PIVOT_COMMAND, "command"),
            (FIELD_MESH_INIT_PIVOT_ARGS, "args"),
            (FIELD_MESH_INIT_PIVOT_ENV, "env"),
            (FIELD_MESH_INIT_PIVOT_STOP_SERVICES, "stop_services"),
            (FIELD_MESH_INIT_PIVOT_ROOT, "root"),
            (FIELD_MESH_INIT_PIVOT_ROOT_MODE, "root_mode"),
            (FIELD_MESH_INIT_PIVOT_OLD_ROOT, "old_root"),
            (FIELD_MESH_INIT_PIVOT_MOVE_MOUNTS, "move_mounts"),
        ],
    ),
    (
        METHOD_MESH_INIT_PREPARE_ACTIVATION,
        "prepare_activation",
        &[
            (FIELD_MESH_INIT_PREPARE_ACTIVATION_NAME, "name"),
            (FIELD_MESH_INIT_PREPARE_ACTIVATION_CONTEXT, "context"),
        ],
    ),
    (
        METHOD_MESH_INIT_TERMINAL_RESIZE,
        "terminal_resize",
        &[
            (FIELD_MESH_INIT_TERMINAL_RESIZE_TERMINAL_ID, "terminal_id"),
            (FIELD_MESH_INIT_TERMINAL_RESIZE_COL_WIDTH, "col_width"),
            (FIELD_MESH_INIT_TERMINAL_RESIZE_ROW_HEIGHT, "row_height"),
            (FIELD_MESH_INIT_TERMINAL_RESIZE_PIX_WIDTH, "pix_width"),
            (FIELD_MESH_INIT_TERMINAL_RESIZE_PIX_HEIGHT, "pix_height"),
        ],
    ),
    (
        METHOD_MESH_INIT_TERMINAL_COMMAND,
        "terminal_command",
        &[
            (FIELD_MESH_INIT_TERMINAL_COMMAND_TERMINAL_ID, "terminal_id"),
            (FIELD_MESH_INIT_TERMINAL_COMMAND_COMMAND, "command"),
            (FIELD_MESH_INIT_TERMINAL_COMMAND_DATA, "data"),
        ],
    ),
    (
        METHOD_MESH_INIT_PROCESS_ONLY,
        "process_only",
        &[(FIELD_MESH_INIT_PROCESS_ONLY_PID, "pid")],
    ),
    (
        METHOD_MESH_INIT_CGROUP_PROCS,
        "cgroup_procs",
        &[(FIELD_MESH_INIT_CGROUP_PROCS_PATH, "path")],
    ),
    (
        METHOD_MESH_INIT_CLEAR_REFS,
        "clear_refs",
        &[
            (FIELD_MESH_INIT_CLEAR_REFS_PID, "pid"),
            (FIELD_MESH_INIT_CLEAR_REFS_VALUE, "value"),
        ],
    ),
    (
        METHOD_MESH_INIT_FREEZE_PROCESS,
        "freeze_process",
        &[
            (FIELD_MESH_INIT_FREEZE_PROCESS_PID, "pid"),
            (FIELD_MESH_INIT_FREEZE_PROCESS_FREEZE, "freeze"),
        ],
    ),
    (
        METHOD_MESH_INIT_FREEZE_CGROUP,
        "freeze_cgroup",
        &[
            (FIELD_MESH_INIT_FREEZE_CGROUP_PATH, "path"),
            (FIELD_MESH_INIT_FREEZE_CGROUP_FREEZE, "freeze"),
        ],
    ),
    (
        METHOD_MESH_INIT_CONFIG_DIR,
        "config_dir",
        &[
            (FIELD_MESH_INIT_CONFIG_DIR_ACTION, "action"),
            (FIELD_MESH_INIT_CONFIG_DIR_DIR, "dir"),
            (FIELD_MESH_INIT_CONFIG_DIR_UID, "uid"),
            (FIELD_MESH_INIT_CONFIG_DIR_GID, "gid"),
            (FIELD_MESH_INIT_CONFIG_DIR_ROOT_DIR, "root_dir"),
            (FIELD_MESH_INIT_CONFIG_DIR_WORKDIR, "workdir"),
        ],
    ),
    (
        METHOD_MESH_INIT_EVENT,
        "event",
        &[
            (FIELD_MESH_INIT_EVENT_NAME, "name"),
            (FIELD_MESH_INIT_EVENT_SOURCE, "source"),
            (FIELD_MESH_INIT_EVENT_DATA, "data"),
            (FIELD_MESH_INIT_EVENT_EVENT, "event"),
        ],
    ),
    (
        METHOD_MESH_INIT_HANDLER,
        "handler",
        &[
            (FIELD_MESH_INIT_HANDLER_ACTION, "action"),
            (FIELD_MESH_INIT_HANDLER_NAME, "name"),
            (FIELD_MESH_INIT_HANDLER_EVENT, "event"),
            (FIELD_MESH_INIT_HANDLER_MATCH, "match"),
            (FIELD_MESH_INIT_HANDLER_DO, "do"),
            (FIELD_MESH_INIT_HANDLER_SERVICE, "service"),
            (FIELD_MESH_INIT_HANDLER_CALL_METHOD, "call_method"),
            (FIELD_MESH_INIT_HANDLER_PARAMS, "params"),
            (FIELD_MESH_INIT_HANDLER_PASS_EVENT, "pass_event"),
            (FIELD_MESH_INIT_HANDLER_COOLDOWN_MS, "cooldown_ms"),
            (FIELD_MESH_INIT_HANDLER_ONCE, "once"),
        ],
    ),
    (
        METHOD_MESH_INIT_SCHEDULE_JOB,
        "schedule_job",
        &[
            (FIELD_MESH_INIT_SCHEDULE_JOB_NAME, "name"),
            (FIELD_MESH_INIT_SCHEDULE_JOB_SERVICE, "service"),
            (FIELD_MESH_INIT_SCHEDULE_JOB_COMPARTMENT, "compartment"),
            (FIELD_MESH_INIT_SCHEDULE_JOB_ARGV, "argv"),
            (FIELD_MESH_INIT_SCHEDULE_JOB_SCHEDULE, "schedule"),
            (FIELD_MESH_INIT_SCHEDULE_JOB_CONSTRAINTS, "constraints"),
            (FIELD_MESH_INIT_SCHEDULE_JOB_BACKOFF, "backoff"),
            (FIELD_MESH_INIT_SCHEDULE_JOB_SAVE_RESULT, "save_result"),
            (FIELD_MESH_INIT_SCHEDULE_JOB_PRIORITY, "priority"),
        ],
    ),
    (
        METHOD_MESH_INIT_CANCEL_JOB,
        "cancel_job",
        &[(FIELD_MESH_INIT_CANCEL_JOB_NAME, "name")],
    ),
    (METHOD_MESH_INIT_LIST_JOBS, "list_jobs", &[]),
    (
        METHOD_MESH_INIT_ENQUEUE_WORK,
        "enqueue_work",
        &[
            (FIELD_MESH_INIT_ENQUEUE_WORK_NAME, "name"),
            (FIELD_MESH_INIT_ENQUEUE_WORK_WORK, "work"),
        ],
    ),
    (
        METHOD_MESH_INIT_JOB_FINISHED,
        "job_finished",
        &[
            (FIELD_MESH_INIT_JOB_FINISHED_NAME, "name"),
            (FIELD_MESH_INIT_JOB_FINISHED_RESCHEDULE, "reschedule"),
            (FIELD_MESH_INIT_JOB_FINISHED_RESULT, "result"),
        ],
    ),
];

/// Dispatch common `mesh.*` / `trace.*` methods directly as FVal4 without
/// loading `tools.json` or constructing a `ServiceRegistry`.
fn dispatch_common_record(
    method: &str,
    record: &TaggedRecord,
    id: serde_json::Value,
) -> Option<TaggedRecord> {
    let reply = match method {
        "mesh.initialize" | "initialize" => response_ok(
            id,
            serde_json::json!({
                "1": "mesh-init",
                "2": env!("CARGO_PKG_VERSION"),
            }),
        ),
        "mesh.lifecycle" | "lifecycle" => {
            match mesh::lifecycle::LifecycleEvent::from_tagged_record(record) {
                Ok(event) => response_ok(
                    id,
                    serde_json::json!({ "1": mesh::lifecycle::publish(event) }),
                ),
                Err(error) => {
                    response_error(id, format!("invalid mesh.lifecycle event: {error}").into())
                }
            }
        }
        "trace.subscribe" | "subscribe" => response_ok(
            id,
            serde_json::json!({
                "1": true,
                "2": "mesh-init",
            }),
        ),
        "trace.set_level" | "set_level" | "set_trace_level" | "set_source_level" => {
            let level = record
                .env
                .get(&NameOrTag::Tag(1))
                .or_else(|| record.env.get(&NameOrTag::Name("level".to_owned())))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("info");
            let request = mesh::local_trace::TraceLevelRequest {
                level: level.to_owned(),
            };
            match mesh::local_trace::set_trace_level(&request) {
                Ok(resp) => {
                    let mut data = serde_json::Map::new();
                    data.insert("1".to_owned(), serde_json::Value::String(resp.level));
                    if let Some(msg) = resp.message {
                        data.insert("2".to_owned(), serde_json::Value::String(msg));
                    }
                    response_ok(id, serde_json::Value::Object(data))
                }
                Err(resp) => response_error(
                    id,
                    resp.message
                        .unwrap_or_else(|| "Failed to set trace level".to_owned())
                        .into(),
                ),
            }
        }
        "trace.get_level" | "get_level" | "get_trace_level" => {
            let resp = mesh::local_trace::get_trace_level();
            let mut data = serde_json::Map::new();
            data.insert("1".to_owned(), serde_json::Value::String(resp.level));
            if let Some(msg) = resp.message {
                data.insert("2".to_owned(), serde_json::Value::String(msg));
            }
            response_ok(id, serde_json::Value::Object(data))
        }
        _ => return None,
    };
    Some(reply)
}

/// Resolve the configured maximum number of concurrent control-socket
/// connections from the `MESH_INIT_MAX_CONTROL_CONNECTIONS` env var.
fn max_control_connections() -> usize {
    std::env::var("MESH_INIT_MAX_CONTROL_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n: &usize| n > 0)
        .unwrap_or(DEFAULT_MAX_CONTROL_CONNECTIONS)
}

/// UDS control server that dispatches FVal4 `SOCK_SEQPACKET` requests to the daemon.
pub struct ControlServer {
    socket_path: String,
    daemon: Arc<Daemon>,
    connection_slots: Arc<Semaphore>,
}

impl ControlServer {
    /// Create a new control server.
    pub fn new(socket_path: String, daemon: Arc<Daemon>) -> Self {
        Self {
            socket_path,
            daemon,
            connection_slots: Arc::new(Semaphore::new(max_control_connections())),
        }
    }

    /// Run the control server accept loop on `mesh.sock.fval` (`SOCK_SEQPACKET`).
    ///
    /// Removes any stale socket file, binds, and accepts connections in a loop.
    /// Each connection is handled in a separate task.
    pub async fn run(&self) -> Result<()> {
        let auth = Arc::new(delegation::load().unwrap_or_else(|error| {
            error!(%error, "control_delegation_disabled");
            mesh::auth::AuthConfig::default()
        }));
        let seqpacket_path = seqpacket_socket_path(&self.socket_path);
        // Refuse to steal sockets owned by a live daemon. A stale socket left
        // behind by a crashed daemon never accepts connections, so only a
        // successful `status` round-trip blocks the re-bind.
        if std::path::Path::new(&seqpacket_path).exists()
            && tokio::time::timeout(
                std::time::Duration::from_secs(2),
                probe_seqpacket_live(&seqpacket_path),
            )
            .await
            .is_ok_and(|res| res.is_ok())
        {
            return Err(anyhow::anyhow!(
                "mesh-init control socket {seqpacket_path} is owned by a live daemon"
            ));
        }

        // Ensure parent directory exists
        if let Some(parent) = std::path::Path::new(&seqpacket_path).parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "create mesh-init control socket directory {}",
                    parent.display()
                )
            })?;
            if unsafe { libc::getuid() } == 0
                && let Ok(path) = std::ffi::CString::new(parent.as_os_str().as_encoded_bytes())
            {
                let _ = unsafe {
                    libc::chown(path.as_ptr(), u32::MAX, mesh::auth::DEFAULT_SSH_MESH_UID)
                };
            }
            if let Ok(metadata) = std::fs::metadata(parent) {
                let mut perms = metadata.permissions();
                std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
                std::fs::set_permissions(parent, perms).with_context(|| {
                    format!(
                        "set permissions on mesh-init control socket directory {}",
                        parent.display()
                    )
                })?;
            }
        }

        let seqpacket_listener = mesh::seqpacket::bind_seqpacket_replacing_stale(
            std::path::Path::new(&seqpacket_path),
        )
        .with_context(|| format!("bind mesh-init seqpacket socket {seqpacket_path}"))?;
        if unsafe { libc::getuid() } == 0
            && let Ok(path) = std::ffi::CString::new(seqpacket_path.as_str())
        {
            let _ =
                unsafe { libc::chown(path.as_ptr(), u32::MAX, mesh::auth::DEFAULT_SSH_MESH_UID) };
        }
        // The socket is locally discoverable/connectable; requests are
        // authorized by the mesh-init protocol after peer credentials are read.
        let mut seqpacket_perms = std::fs::metadata(&seqpacket_path)
            .with_context(|| format!("stat mesh-init seqpacket socket {seqpacket_path}"))?
            .permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut seqpacket_perms, 0o666);
        std::fs::set_permissions(&seqpacket_path, seqpacket_perms).with_context(|| {
            format!("set permissions on mesh-init seqpacket socket {seqpacket_path}")
        })?;

        info!(seqpacket_path, "control_server_listening");

        let current_uid = unsafe { libc::getuid() };
        let mut shutdown_rx = self.daemon.shutdown_tx.subscribe();

        loop {
            if *shutdown_rx.borrow() {
                info!("control_server_stopping");
                break;
            }
            let stream = tokio::select! {
                result = seqpacket_listener.accept() => match result {
                    Ok(stream) => stream,
                    Err(error) => {
                        error!(%error, "seqpacket_control_accept_failed");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    }
                },
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("control_server_stopping");
                        break;
                    }
                    continue;
                }
            };
            let (peer_uid, peer_gid) = match stream.peer_cred() {
                Ok(cred) => cred,
                Err(error) => {
                    warn!(%error, "seqpacket_peer_credentials_failed");
                    continue;
                }
            };
            debug!(
                peer_uid,
                peer_gid, current_uid, "control_connection_admitted"
            );
            let permit = match self.connection_slots.clone().acquire_owned().await {
                Ok(permit) => permit,
                Err(error) => {
                    error!(%error, "connection_semaphore_closed");
                    continue;
                }
            };
            let daemon = self.daemon.clone();
            let auth = auth.clone();
            tokio::spawn(async move {
                if let Err(error) = serve_control(stream, daemon, peer_uid, peer_gid, &auth).await
                {
                    error!(%error, "seqpacket_control_connection_error");
                }
                drop(permit);
            });
        }
        Ok(())
    }
}

#[cfg(test)]
async fn handle_seqpacket_connection(
    stream: mesh::seqpacket::UnixSeqpacket,
    daemon: Arc<Daemon>,
    peer_uid: u32,
    peer_gid: u32,
) -> Result<()> {
    serve_control(stream, daemon, peer_uid, peer_gid, &Default::default()).await
}

async fn serve_control(
    stream: mesh::seqpacket::UnixSeqpacket,
    daemon: Arc<Daemon>,
    peer_uid: u32,
    peer_gid: u32,
    auth: &mesh::auth::AuthConfig,
) -> Result<()> {
    while let Some((record, fds)) = stream.recv_fval_record().await? {
        let (response, close_after) =
            dispatch_control_record(&daemon, record, fds, peer_uid, peer_gid, auth).await?;
        stream.send_fval_record(&response, &[]).await?;
        if close_after {
            break;
        }
    }
    Ok(())
}

async fn dispatch_control_record(
    daemon: &Arc<Daemon>,
    record: TaggedRecord,
    fds: Vec<OwnedFd>,
    peer_uid: u32,
    peer_gid: u32,
    auth: &mesh::auth::AuthConfig,
) -> Result<(TaggedRecord, bool)> {
    let id = record
        .id
        .clone()
        .context("tagged-CBOR request missing id")?;
    let (peer_uid, peer_gid) =
        match delegation::credentials(auth, peer_uid, peer_gid, &record, fds.len()) {
            Ok(credentials) => credentials,
            Err(reason) => {
                warn!(peer_uid, %reason, "control_delegation_denied");
                let error = response_error(id, "permission denied: invalid delegation".into());
                return Ok((error, false));
            }
        };
    if let Some(method) = common_method_from_tagged(&record) {
        if crate::compartment::blocked_peer(peer_uid) {
            anyhow::bail!("compartment peers may only manage their own jobs");
        }
        if !fds.is_empty() {
            return Ok((
                response_error(
                    id,
                    "common method does not accept passed file descriptors".into(),
                ),
                false,
            ));
        }
        if is_mutating_common_method(&method) && !is_admin_peer_authorized(peer_uid) {
            return Ok((
                response_error(
                    id,
                    format!(
                        "permission denied: {method} requires root or admin UID (or daemon UID when unprivileged); peer UID {peer_uid} is not authorized"
                    )
                    .into(),
                ),
                false,
            ));
        }
        if let Some(response) = dispatch_common_record(&method, &record, id.clone()) {
            return Ok((response, false));
        }
    }
    let request = match decode_tagged_request(&record) {
        Ok(request) => request,
        Err(error) => {
            let response = response_ok(
                id,
                serde_json::to_value(Response::err(format!("invalid request: {error}")))?,
            );
            return Ok((response, false));
        }
    };
    check_job_peer(&request, peer_uid)?;
    let (response, close_after) = match request {
        ControlRequest::Core(Request::Shutdown) => {
            if !fds.is_empty() {
                (
                    Response::err("shutdown does not accept passed file descriptors"),
                    false,
                )
            } else {
                schedule_and_spawn_shutdown(daemon, peer_uid, 100).await
            }
        }
        ControlRequest::Pivot(req) => {
            if !fds.is_empty() {
                (
                    Response::err("pivot does not accept passed file descriptors"),
                    false,
                )
            } else {
                schedule_and_spawn_pivot(daemon, req, peer_uid, 50)
            }
        }
        ControlRequest::Core(
            request @ (Request::StartTerminal { .. } | Request::RegisterNamespace { .. }),
        ) => (
            daemon
                .handle_request_with_fds(request, fds, peer_uid, peer_gid)
                .await,
            false,
        ),
        ControlRequest::Core(request) => {
            if !fds.is_empty() {
                (
                    Response::err("request does not accept passed file descriptors"),
                    false,
                )
            } else {
                (daemon.handle_request(request, peer_uid, peer_gid).await, false)
            }
        }
    };
    Ok((response_ok(id, serde_json::to_value(response)?), close_after))
}

#[derive(Debug)]
enum ControlRequest {
    Core(Request),
    Pivot(crate::exec::ExecRequest),
}

fn check_job_peer(request: &ControlRequest, uid: u32) -> Result<()> {
    if crate::compartment::blocked_peer(uid) && !is_job_request(request) {
        anyhow::bail!("compartment peers may only manage their own jobs");
    }
    Ok(())
}

fn is_job_request(request: &ControlRequest) -> bool {
    matches!(
        request,
        ControlRequest::Core(
            Request::ScheduleJob { .. }
                | Request::CancelJob { .. }
                | Request::ListJobs
                | Request::EnqueueWork { .. }
                | Request::JobFinished { .. }
        )
    )
}

fn is_common_method_name(method: &str) -> bool {
    matches!(
        method,
        "mesh.initialize"
            | "initialize"
            | "mesh.lifecycle"
            | "lifecycle"
            | "trace.subscribe"
            | "subscribe"
            | "trace.set_level"
            | "set_level"
            | "set_trace_level"
            | "set_source_level"
            | "trace.get_level"
            | "get_level"
            | "get_trace_level"
    )
}

fn is_mutating_common_method(method: &str) -> bool {
    matches!(
        method,
        "mesh.lifecycle"
            | "lifecycle"
            | "trace.set_level"
            | "set_level"
            | "set_trace_level"
            | "set_source_level"
    )
}

fn is_admin_peer_authorized_for(peer_uid: u32, current_uid: u32) -> bool {
    if current_uid == 0 {
        mesh::auth::is_admin_or_root(peer_uid)
    } else {
        peer_uid == 0 || peer_uid == current_uid
    }
}

fn is_admin_peer_authorized(peer_uid: u32) -> bool {
    is_admin_peer_authorized_for(peer_uid, unsafe { libc::getuid() })
}

fn common_method_from_tagged(record: &TaggedRecord) -> Option<String> {
    match (&record.component, &record.method) {
        (NameOrTag::Tag(component), NameOrTag::Tag(method)) => {
            mesh::registry::common_method_name(u64::from(*component), u64::from(*method))
                .map(str::to_owned)
        }
        (NameOrTag::Name(component), NameOrTag::Name(method)) => {
            let full = if component.is_empty() {
                method.clone()
            } else {
                format!("{component}.{method}")
            };
            is_common_method_name(&full).then_some(full)
        }
        _ => None,
    }
}

fn schedule_and_spawn_pivot(
    daemon: &Arc<Daemon>,
    req: crate::exec::ExecRequest,
    peer_uid: u32,
    delay_ms: u64,
) -> (Response, bool) {
    match daemon.schedule_exec(req, peer_uid) {
        Ok((response, stop_services)) => {
            let daemon = daemon.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                daemon.prepare_for_exec(stop_services).await;
            });
            (response, true)
        }
        Err(response) => (response, false),
    }
}

async fn schedule_and_spawn_shutdown(
    daemon: &Arc<Daemon>,
    peer_uid: u32,
    delay_ms: u64,
) -> (Response, bool) {
    if let Some(denied) = daemon
        .check_control_request_hook(&Request::Shutdown, peer_uid)
        .await
    {
        return (denied, false);
    }
    let daemon = daemon.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        daemon.shutdown().await;
    });
    (Response::ok(), true)
}

/// Encode a `mesh-init` method call into a compact tagged record using the
/// generated wire ID table.
fn encode_tagged_request(method: &str, params: serde_json::Value) -> Result<TaggedRecord> {
    let method = method.strip_prefix("mesh-init.").unwrap_or(method);
    let (method_id, _, fields) = MESH_INIT_METHODS
        .iter()
        .find(|(_, name, _)| *name == method)
        .with_context(|| format!("unknown mesh-init method {method:?}"))?;
    let mut env = BTreeMap::new();
    match params {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                let (tag, _) = fields
                    .iter()
                    .find(|(_, name)| *name == key.as_str())
                    .with_context(|| format!("unknown field {key:?} for mesh-init.{method}"))?;
                env.insert(NameOrTag::Tag(*tag), value);
            }
        }
        serde_json::Value::Null => {}
        _ => bail!("mesh-init.{method} params must be an object"),
    }
    Ok(TaggedRecord {
        component: NameOrTag::Tag(COMPONENT_MESH_INIT),
        method: NameOrTag::Tag(*method_id),
        id: Some(serde_json::json!(1)),
        env,
        ..Default::default()
    })
}

/// Reconstruct the stable public method and field names using the generated
/// wire ID table before invoking the existing serde-based service handler.
fn decode_tagged_request(record: &TaggedRecord) -> Result<ControlRequest> {
    match &record.component {
        NameOrTag::Tag(COMPONENT_MESH_INIT) => {}
        NameOrTag::Name(name) if name == "mesh-init" => {}
        _ => bail!("tagged-CBOR method is outside the public catalog"),
    }
    let (_, method_name, fields) = match &record.method {
        NameOrTag::Tag(tag) => MESH_INIT_METHODS.iter().find(|(id, _, _)| id == tag),
        NameOrTag::Name(name) => MESH_INIT_METHODS.iter().find(|(_, n, _)| *n == name.as_str()),
    }
    .ok_or_else(|| anyhow::anyhow!("tagged-CBOR method is outside the public catalog"))?;
    let mut map = serde_json::Map::new();
    for (key, value) in &record.env {
        let field_name = match key {
            NameOrTag::Tag(tag) => fields
                .iter()
                .find(|(id, _)| id == tag)
                .map(|(_, n)| *n)
                .with_context(|| format!("unknown field tag {tag} for mesh-init.{method_name}"))?,
            NameOrTag::Name(name) => fields
                .iter()
                .find(|(_, n)| *n == name.as_str())
                .map(|(_, n)| *n)
                .with_context(|| {
                    format!("unknown field {name:?} for mesh-init.{method_name}")
                })?,
        };
        map.insert(field_name.to_owned(), value.clone());
    }
    normalize_nested_job_fields(method_name, &mut map)?;
    map.insert(
        "method".to_owned(),
        serde_json::Value::String((*method_name).to_owned()),
    );
    let value = serde_json::Value::Object(map);
    if *method_name == "pivot" {
        return crate::exec::ExecRequest::from_json_value(&value).map(ControlRequest::Pivot);
    }
    serde_json::from_value(value)
        .map(ControlRequest::Core)
        .context("deserialize tagged mesh-init request")
}

fn translate_numeric_object_keys(
    value: &mut serde_json::Value,
    fields: &[(u32, &str)],
    label: &str,
) -> Result<()> {
    let Some(obj) = value.as_object_mut() else {
        return Ok(());
    };
    let mut translated = serde_json::Map::with_capacity(obj.len());
    for (k, v) in std::mem::take(obj) {
        let key = if let Ok(tag) = k.parse::<u32>() {
            fields
                .iter()
                .find(|(id, _)| *id == tag)
                .map(|(_, name)| (*name).to_owned())
                .with_context(|| format!("unknown field tag {tag} for {label}"))?
        } else {
            k
        };
        translated.insert(key, v);
    }
    *obj = translated;
    Ok(())
}

fn normalize_nested_job_fields(
    method_name: &str,
    map: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<()> {
    const SCHEDULE_FIELDS: &[(u32, &str)] = &[
        (1, "periodic_secs"),
        (2, "flex_secs"),
        (3, "minimum_latency_secs"),
        (4, "override_deadline_secs"),
    ];
    const CONSTRAINT_FIELDS: &[(u32, &str)] = &[
        (1, "network_type"),
        (2, "requires_charging"),
        (3, "requires_device_idle"),
        (4, "requires_battery_not_low"),
        (5, "requires_storage_not_low"),
        (6, "triggers"),
        (7, "trigger_max_delay_secs"),
        (8, "custom"),
    ];
    const BACKOFF_FIELDS: &[(u32, &str)] = &[
        (1, "initial_secs"),
        (2, "policy"),
        (3, "max_retries"),
        (4, "max_secs"),
    ];
    const WORK_ITEM_FIELDS: &[(u32, &str)] = &[
        (1, "id"),
        (2, "data"),
        (3, "enqueued_at"),
        (4, "delivery_count"),
    ];
    const WORK_RESULT_FIELDS: &[(u32, &str)] = &[(1, "data"), (2, "blob")];

    match method_name {
        "schedule_job" => {
            if let Some(v) = map.get_mut("schedule") {
                translate_numeric_object_keys(v, SCHEDULE_FIELDS, "ScheduleConfig")?;
            }
            if let Some(v) = map.get_mut("constraints") {
                translate_numeric_object_keys(v, CONSTRAINT_FIELDS, "ConstraintConfig")?;
            }
            if let Some(v) = map.get_mut("backoff") {
                translate_numeric_object_keys(v, BACKOFF_FIELDS, "BackoffConfig")?;
            }
        }
        "enqueue_work" => {
            if let Some(v) = map.get_mut("work") {
                translate_numeric_object_keys(v, WORK_ITEM_FIELDS, "WorkItem")?;
            }
        }
        "job_finished" => {
            if let Some(v) = map.get_mut("result") {
                translate_numeric_object_keys(v, WORK_RESULT_FIELDS, "WorkResult")?;
            }
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// Client
// ============================================================================

async fn probe_seqpacket_live(seqpacket_path: &str) -> Result<()> {
    let stream = mesh::seqpacket::UnixSeqpacket::connect(seqpacket_path).await?;
    let record = TaggedRecord {
        component: NameOrTag::Tag(COMPONENT_MESH_INIT),
        method: NameOrTag::Tag(METHOD_MESH_INIT_STATUS),
        id: Some(serde_json::json!(1)),
        ..Default::default()
    };
    stream.send_fval_record(&record, &[]).await?;
    let (reply, _) = stream
        .recv_fval_record()
        .await?
        .context("mesh-init closed seqpacket status probe")?;
    anyhow::ensure!(
        reply.error.is_none(),
        "mesh-init seqpacket status probe returned error"
    );
    Ok(())
}

/// Send a single Tagged-CBOR/FVal4 request to a running daemon and return the response.
pub async fn send_request(socket_path: &str, request: &Request) -> Result<Response> {
    let mut params = serde_json::to_value(request)?;
    let method = params
        .as_object_mut()
        .and_then(|map| map.remove("method"))
        .and_then(|value| value.as_str().map(str::to_owned))
        .context("mesh-init request omitted method")?;
    send_control(socket_path, &method, params).await
}

/// Pivot is dispatched separately from the core Request enum.
pub async fn send_pivot(socket_path: &str, command: &str) -> Result<Response> {
    let params = serde_json::json!({"command": command, "stop_services": true});
    send_control(socket_path, "mesh-init.pivot", params).await
}

async fn send_control(
    socket_path: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<Response> {
    let record = encode_tagged_request(method, params)?;
    let seq_path = seqpacket_socket_path(socket_path);
    let stream = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
        .await
        .with_context(|| format!("connect to mesh-init daemon at {seq_path}"))?;
    stream.send_fval_record(&record, &[]).await?;
    let (reply, _) = stream
        .recv_fval_record()
        .await?
        .context("empty FVal4 response from mesh-init seqpacket socket")?;
    if let Some(error) = reply.error {
        let message = error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .or_else(|| error.as_str())
            .unwrap_or("unknown error")
            .to_string();
        return Ok(Response::err(message));
    }
    let result = reply
        .result
        .context("mesh-init FVal4 response missing result")?;
    serde_json::from_value(result).context("decode mesh-init Response")
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn proto_field_json_type(decl: &str, opt: Option<&str>) -> &'static str {
        let tokens: Vec<&str> = decl.split_whitespace().collect();
        if tokens.first().copied() == Some("repeated") {
            return "array";
        }
        if tokens.first().is_some_and(|t| t.starts_with("map<")) {
            return "object";
        }
        let ty = if tokens.len() >= 2 {
            tokens[tokens.len() - 2]
        } else {
            ""
        };
        if let Some(opt) = opt {
            if opt.contains("fval.type") && opt.contains("\"object\"") {
                return "object";
            }
            if opt.contains("fval.type") && opt.contains("\"array\"") {
                return "array";
            }
        }
        if ty.starts_with(|c: char| c.is_ascii_uppercase()) {
            return "object";
        }
        match ty {
            "bool" => "boolean",
            "uint32" | "uint64" | "int32" | "int64" | "sint32" | "sint64" | "fixed32"
            | "fixed64" | "sfixed32" | "sfixed64" => "integer",
            "double" | "float" => "number",
            _ => "string",
        }
    }

    fn load_test_catalog() -> mesh::tagged::TaggedCatalog {
        let proto_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto/mesh-init.proto");
        let raw = std::fs::read_to_string(&proto_path).expect("read proto/mesh-init.proto");
        let stripped: String = raw
            .lines()
            .map(|line| line.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");

        let mut messages: BTreeMap<String, Vec<(u32, String, &'static str)>> = BTreeMap::new();
        let mut cursor = stripped.as_str();
        while let Some(pos) = cursor.find("message ") {
            let after = &cursor[pos + "message ".len()..];
            let Some(brace) = after.find('{') else {
                break;
            };
            let msg_name = after[..brace].trim().to_owned();
            let rest = &after[brace + 1..];
            let Some(end) = rest.find('}') else {
                panic!("unterminated message {msg_name}");
            };
            let body = &rest[..end];
            let mut fields = Vec::new();
            for stmt in body.split(';') {
                let stmt = stmt.trim();
                if stmt.is_empty() {
                    continue;
                }
                let (lhs, opt) = match stmt.split_once('[') {
                    Some((l, r)) => (l, Some(r)),
                    None => (stmt, None),
                };
                let (decl, tag_str) = lhs.split_once('=').expect("field = tag");
                let tag: u32 = tag_str.trim().parse().expect("numeric tag");
                let name = decl.split_whitespace().last().expect("field name").to_owned();
                fields.push((tag, name, proto_field_json_type(decl, opt)));
            }
            messages.insert(msg_name, fields);
            cursor = &rest[end + 1..];
        }

        let svc_start = stripped.find("service MeshInit").expect("service MeshInit");
        let svc_rest = &stripped[svc_start..];
        let svc_body = &svc_rest[svc_rest.find('{').expect("opening brace") + 1..];
        let comp_name = extract_proto_option_str(svc_body, "fval.component").unwrap();
        let comp_id = extract_proto_option_u32(svc_body, "fval.component_id").unwrap();

        let mut tools = Vec::new();
        let mut rpc_cursor = svc_body;
        while let Some(pos) = rpc_cursor.find("rpc ") {
            let after = &rpc_cursor[pos + "rpc ".len()..];
            let open_paren = after.find('(').unwrap();
            let close_paren = open_paren + 1 + after[open_paren + 1..].find(')').unwrap();
            let req_msg = after[open_paren + 1..close_paren].trim();
            let block_open = close_paren + 1 + after[close_paren + 1..].find('{').unwrap();
            let block_close = block_open + 1 + after[block_open + 1..].find('}').unwrap();
            let block = &after[block_open + 1..block_close];
            let method_name = extract_proto_option_str(block, "fval.method").unwrap();
            let method_id = extract_proto_option_u32(block, "fval.method_id").unwrap();

            let mut props = serde_json::Map::new();
            if req_msg != "Empty" {
                for (tag, name, ty) in messages.get(req_msg).expect("request message") {
                    props.insert(
                        name.clone(),
                        json!({ "type": ty, "x-protobuf-index": tag }),
                    );
                }
            }
            tools.push(json!({
                "name": format!("{comp_name}.{method_name}"),
                "x-component-index": comp_id,
                "x-method-index": method_id,
                "inputSchema": {
                    "type": "object",
                    "properties": props,
                }
            }));
            rpc_cursor = &after[block_close + 1..];
        }
        mesh::tagged::TaggedCatalog::from_tools_json(&serde_json::Value::Array(tools)).unwrap()
    }

    #[test]
    fn generated_wire_table_matches_proto() {
        let proto_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto/mesh-init.proto");
        let raw = std::fs::read_to_string(&proto_path).expect("read proto/mesh-init.proto");
        let stripped: String = raw
            .lines()
            .map(|line| line.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");

        let mut messages: BTreeMap<String, Vec<(u32, String)>> = BTreeMap::new();
        let mut cursor = stripped.as_str();
        while let Some(pos) = cursor.find("message ") {
            let after = &cursor[pos + "message ".len()..];
            let Some(brace) = after.find('{') else {
                break;
            };
            let msg_name = after[..brace].trim().to_owned();
            let rest = &after[brace + 1..];
            let Some(end) = rest.find('}') else {
                panic!("unterminated message {msg_name}");
            };
            let body = &rest[..end];
            let mut fields = Vec::new();
            for stmt in body.split(';') {
                let stmt = stmt.trim();
                if stmt.is_empty() {
                    continue;
                }
                let lhs = stmt.split('[').next().unwrap_or(stmt);
                let Some((decl, tag_str)) = lhs.split_once('=') else {
                    panic!("invalid field declaration in {msg_name}: {stmt:?}");
                };
                let tag: u32 = tag_str
                    .trim()
                    .parse()
                    .unwrap_or_else(|_| panic!("invalid tag in {msg_name}: {stmt:?}"));
                let name = decl
                    .split_whitespace()
                    .last()
                    .unwrap_or_else(|| panic!("missing field name in {msg_name}: {stmt:?}"))
                    .to_owned();
                fields.push((tag, name));
            }
            messages.insert(msg_name, fields);
            cursor = &rest[end + 1..];
        }

        let svc_start = stripped
            .find("service MeshInit")
            .expect("service MeshInit present");
        let svc_rest = &stripped[svc_start..];
        let svc_body_start = svc_rest.find('{').expect("service MeshInit opening brace");
        let svc_body = &svc_rest[svc_body_start + 1..];

        let comp_name = extract_proto_option_str(svc_body, "fval.component")
            .expect("fval.component option");
        assert_eq!(comp_name, "mesh-init");
        let comp_id = extract_proto_option_u32(svc_body, "fval.component_id")
            .expect("fval.component_id option");
        assert_eq!(comp_id, COMPONENT_MESH_INIT);

        let mut rpc_count = 0usize;
        let mut rpc_cursor = svc_body;
        while let Some(pos) = rpc_cursor.find("rpc ") {
            let after = &rpc_cursor[pos + "rpc ".len()..];
            let open_paren = after.find('(').expect("rpc request paren");
            let close_paren = after[open_paren + 1..]
                .find(')')
                .map(|idx| open_paren + 1 + idx)
                .expect("rpc request closing paren");
            let req_msg = after[open_paren + 1..close_paren].trim();
            let block_open = after[close_paren + 1..]
                .find('{')
                .map(|idx| close_paren + 1 + idx)
                .expect("rpc options opening brace");
            let block_close = after[block_open + 1..]
                .find('}')
                .map(|idx| block_open + 1 + idx)
                .expect("rpc options closing brace");
            let block = &after[block_open + 1..block_close];

            let method_name =
                extract_proto_option_str(block, "fval.method").expect("fval.method option");
            let method_id =
                extract_proto_option_u32(block, "fval.method_id").expect("fval.method_id option");

            let (_, _, table_fields) = MESH_INIT_METHODS
                .iter()
                .find(|(id, name, _)| *id == method_id && *name == method_name)
                .unwrap_or_else(|| {
                    panic!("missing ({method_id}, {method_name}) from proto in MESH_INIT_METHODS")
                });
            let proto_fields = if req_msg == "Empty" {
                &[][..]
            } else {
                messages
                    .get(req_msg)
                    .unwrap_or_else(|| panic!("missing proto message {req_msg}"))
                    .as_slice()
            };
            assert_eq!(
                proto_fields.len(),
                table_fields.len(),
                "field count drift for mesh-init.{method_name}"
            );
            for (tag, name) in proto_fields {
                assert!(
                    table_fields.iter().any(|(id, n)| id == tag && *n == name),
                    "missing field ({tag}, {name}) from proto for mesh-init.{method_name}"
                );
            }
            rpc_count += 1;
            rpc_cursor = &after[block_close + 1..];
        }
        assert_eq!(
            rpc_count,
            MESH_INIT_METHODS.len(),
            "method count drift between proto/mesh-init.proto and MESH_INIT_METHODS"
        );
    }

    #[test]
    fn decode_tagged_job_requests_supports_named_and_numeric_nested_fields() {
        let named = TaggedRecord {
            component: NameOrTag::Tag(COMPONENT_MESH_INIT),
            method: NameOrTag::Tag(METHOD_MESH_INIT_SCHEDULE_JOB),
            id: Some(json!(1)),
            env: [
                (NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_NAME), json!("sync")),
                (NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_SERVICE), json!("probe")),
                (
                    NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_SCHEDULE),
                    json!({"periodic_secs": 60, "flex_secs": 10}),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        match decode_tagged_request(&named).unwrap() {
            ControlRequest::Core(Request::ScheduleJob(spec)) => {
                assert_eq!(spec.name, "sync");
                assert_eq!(spec.service.as_deref(), Some("probe"));
                assert_eq!(spec.schedule.unwrap().periodic_secs, Some(60));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let numeric_nested = TaggedRecord {
            component: NameOrTag::Tag(COMPONENT_MESH_INIT),
            method: NameOrTag::Tag(METHOD_MESH_INIT_SCHEDULE_JOB),
            id: Some(json!(2)),
            env: [
                (NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_NAME), json!("sync2")),
                (NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_ARGV), json!(["/bin/true"])),
                (
                    NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_SCHEDULE),
                    json!({"3": 5}),
                ),
                (
                    NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_CONSTRAINTS),
                    json!({"6": ["ev"], "8": {"ok": true}}),
                ),
                (
                    NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_BACKOFF),
                    json!({"1": 2, "2": "linear", "3": 3}),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        match decode_tagged_request(&numeric_nested).unwrap() {
            ControlRequest::Core(Request::ScheduleJob(spec)) => {
                assert_eq!(spec.schedule.unwrap().minimum_latency_secs, Some(5));
                assert_eq!(spec.constraints.unwrap().triggers, vec!["ev"]);
                assert_eq!(spec.backoff.initial_secs, 2);
                assert_eq!(spec.backoff.policy, mesh::config::BackoffPolicy::Linear);
                assert_eq!(spec.backoff.max_retries, Some(3));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let enqueue = TaggedRecord {
            component: NameOrTag::Tag(COMPONENT_MESH_INIT),
            method: NameOrTag::Tag(METHOD_MESH_INIT_ENQUEUE_WORK),
            id: Some(json!(3)),
            env: [
                (NameOrTag::Tag(FIELD_MESH_INIT_ENQUEUE_WORK_NAME), json!("sync")),
                (
                    NameOrTag::Tag(FIELD_MESH_INIT_ENQUEUE_WORK_WORK),
                    json!({"1": "w1", "2": {"k": "v"}}),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        match decode_tagged_request(&enqueue).unwrap() {
            ControlRequest::Core(Request::EnqueueWork { name, work }) => {
                assert_eq!(name, "sync");
                assert_eq!(work.id, "w1");
                assert_eq!(work.data.get("k").map(String::as_str), Some("v"));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        let finished = TaggedRecord {
            component: NameOrTag::Tag(COMPONENT_MESH_INIT),
            method: NameOrTag::Tag(METHOD_MESH_INIT_JOB_FINISHED),
            id: Some(json!(4)),
            env: [
                (NameOrTag::Tag(FIELD_MESH_INIT_JOB_FINISHED_NAME), json!("sync")),
                (NameOrTag::Tag(FIELD_MESH_INIT_JOB_FINISHED_RESCHEDULE), json!(false)),
                (
                    NameOrTag::Tag(FIELD_MESH_INIT_JOB_FINISHED_RESULT),
                    json!({"1": {"ok": "1"}, "2": "hex:cafebabe"}),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        match decode_tagged_request(&finished).unwrap() {
            ControlRequest::Core(Request::JobFinished {
                name,
                reschedule,
                result,
            }) => {
                assert_eq!(name, "sync");
                assert!(!reschedule);
                assert_eq!(result.unwrap().blob, vec![0xca, 0xfe, 0xba, 0xbe]);
            }
            other => panic!("unexpected request: {other:?}"),
        }

        // Legacy wrapper / override keys must be rejected.
        for bad in ["config", "uid", "persisted"] {
            let record = TaggedRecord {
                component: NameOrTag::Name("mesh-init".into()),
                method: NameOrTag::Name("schedule_job".into()),
                id: Some(json!(5)),
                env: [(NameOrTag::Name(bad.into()), json!({}))].into_iter().collect(),
                ..Default::default()
            };
            assert!(decode_tagged_request(&record).is_err(), "expected {bad} rejected");
        }
    }

    fn extract_proto_option_str<'a>(block: &'a str, key: &str) -> Option<&'a str> {
        let needle = format!("option ({key}) = \"");
        let start = block.find(&needle)? + needle.len();
        let end = block[start..].find('"')?;
        Some(&block[start..start + end])
    }

    fn extract_proto_option_u32(block: &str, key: &str) -> Option<u32> {
        let needle = format!("option ({key}) = ");
        let start = block.find(&needle)? + needle.len();
        let end = block[start..].find(';')?;
        block[start..start + end].trim().parse().ok()
    }

    #[tokio::test]
    async fn test_protocol_roundtrip() {
        // Test serialization/deserialization round-trip
        let request = Request::Start {
            name: "test".to_string(),
            args: vec![],
            env: std::collections::HashMap::new(),
            context: None,
        };
        let json = serde_json::to_string(&request).unwrap();
        let parsed: Request = serde_json::from_str(&json).unwrap();
        match parsed {
            Request::Start { name, .. } => assert_eq!(name, "test"),
            _ => panic!("expected Start"),
        }

        let response = Response::ok_with_data(serde_json::json!({"pid": 42}));
        let json = serde_json::to_string(&response).unwrap();
        let parsed: Response = serde_json::from_str(&json).unwrap();
        assert!(parsed.success);
    }

    #[test]
    fn compartment_numeric_request_needs_no_template_or_ssh_identity() {
        let request = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(16),
            id: Some(json!(1)),
            env: [
                (NameOrTag::Tag(9), json!(1)),
                (NameOrTag::Tag(10), json!("work")),
                (NameOrTag::Tag(11), json!(["/opt/editor", "a b"])),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(
            matches!(request, ControlRequest::Core(Request::StartTerminal {
            compartment: Some(profile), argv: Some(args), uid: None, home: None, ..
        }) if profile == "work" && args == ["/opt/editor", "a b"])
        );
    }

    #[test]
    fn generated_catalog_decodes_numeric_cbor_request_into_existing_serde_type() {
        let request = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(3),
            id: Some(json!(9)),
            env: [
                (NameOrTag::Tag(1), json!("radio")),
                (NameOrTag::Tag(2), json!(15)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            request,
            ControlRequest::Core(Request::Stop {
                name,
                signal: Some(15)
            }) if name == "radio"
        ));
    }

    #[test]
    fn tagged_cbor_accepts_public_names_for_generated_numeric_catalog() {
        let request = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Name("mesh-init".to_owned()),
            method: NameOrTag::Name("stop".to_owned()),
            id: Some(json!(9)),
            env: [(NameOrTag::Name("name".to_owned()), json!("radio"))]
                .into_iter()
                .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            request,
            ControlRequest::Core(Request::Stop { name, signal: None }) if name == "radio"
        ));
    }

    #[test]
    fn tagged_cbor_rejects_methods_outside_generated_public_catalog() {
        let error = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Name("mesh-init".to_owned()),
            method: NameOrTag::Name("not_a_method".to_owned()),
            id: Some(json!(9)),
            ..Default::default()
        })
        .unwrap_err();
        assert!(error.to_string().contains("outside the public catalog"));
    }

    #[test]
    fn tagged_cbor_decodes_event_by_numeric_tag_and_public_name() {
        let by_tag = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(28),
            id: Some(json!(28)),
            env: [
                (NameOrTag::Tag(1), json!("high_load")),
                (NameOrTag::Tag(2), json!("sensor")),
                (NameOrTag::Tag(3), json!({ "load1": 9 })),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            by_tag,
            ControlRequest::Core(Request::Event {
                name: Some(name),
                source: Some(source),
                data: Some(data),
                event: None,
            }) if name == "high_load" && source == "sensor" && data["load1"] == 9
        ));

        let by_name = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Name("mesh-init".to_owned()),
            method: NameOrTag::Name("event".to_owned()),
            id: Some(json!(29)),
            env: [
                (NameOrTag::Name("name".to_owned()), json!("device.event")),
                (
                    NameOrTag::Name("data".to_owned()),
                    json!({ "action": "add", "subsystem": "tty", "devname": "ttyUSB0" }),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            by_name,
            ControlRequest::Core(Request::Event {
                name: Some(name),
                data: Some(data),
                ..
            }) if name == "device.event" && data["devname"] == "ttyUSB0"
        ));
    }

    #[test]
    fn compartment_job_allowlist_accepts_only_job_methods() {
        for (tag, env) in [
            (
                30,
                vec![
                    (NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_NAME), json!("probe")),
                    (
                        NameOrTag::Tag(FIELD_MESH_INIT_SCHEDULE_JOB_ARGV),
                        json!(["/bin/true"]),
                    ),
                ],
            ),
            (
                31,
                vec![(NameOrTag::Tag(FIELD_MESH_INIT_CANCEL_JOB_NAME), json!("probe"))],
            ),
            (32, vec![]),
            (
                33,
                vec![
                    (NameOrTag::Tag(FIELD_MESH_INIT_ENQUEUE_WORK_NAME), json!("probe")),
                    (
                        NameOrTag::Tag(FIELD_MESH_INIT_ENQUEUE_WORK_WORK),
                        json!({"id": "w1"}),
                    ),
                ],
            ),
            (
                34,
                vec![
                    (NameOrTag::Tag(FIELD_MESH_INIT_JOB_FINISHED_NAME), json!("probe")),
                    (
                        NameOrTag::Tag(FIELD_MESH_INIT_JOB_FINISHED_RESCHEDULE),
                        json!(false),
                    ),
                ],
            ),
        ] {
            let request = decode_tagged_request(&TaggedRecord {
                component: NameOrTag::Tag(3),
                method: NameOrTag::Tag(tag),
                env: env.into_iter().collect(),
                ..Default::default()
            })
            .unwrap();
            assert!(is_job_request(&request));
        }
        for request in [
            ControlRequest::Core(Request::Shutdown),
            ControlRequest::Core(Request::Status { name: None }),
        ] {
            assert!(!is_job_request(&request));
        }
    }

    #[tokio::test]
    async fn seqpacket_control_dispatches_tagged_cbor_status() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, daemon, uid, gid).await
        });

        let client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(1),
                    id: Some(json!(17)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (response, fds) = client.recv_cbor_record().await.unwrap().unwrap();
        assert!(fds.is_empty());
        assert_eq!(response.id, Some(json!(17)));
        assert_eq!(response.result.unwrap()["success"], true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn send_request_uses_fval4_seqpacket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, daemon, uid, gid).await
        });

        let resp = send_request(
            &sock_path.display().to_string(),
            &Request::Status { name: None },
        )
        .await
        .unwrap();
        assert!(resp.success);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn seqpacket_connection_rejects_jsonrpc_and_text_packets() {
        for payload in [
            &br#"{"jsonrpc":"2.0","id":1,"method":"status","params":{}}"#[..],
            &b"status name=x\n"[..],
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sock_path = dir.path().join("mesh.sock");
            let seq_path = dir.path().join("mesh.sock.fval");
            let daemon = Daemon::new(crate::daemon::DaemonConfig {
                config_dirs: Vec::new(),
                socket_path: sock_path.display().to_string(),
            });
            let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
            let uid = unsafe { libc::getuid() };
            let gid = unsafe { libc::getgid() };
            let server_task = tokio::spawn(async move {
                let server = listener.accept().await.unwrap();
                handle_seqpacket_connection(server, daemon, uid, gid).await
            });

            let client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
                .await
                .unwrap();
            client.send_packet(payload, &[]).await.unwrap();
            drop(client);
            assert!(
                server_task.await.unwrap().is_err(),
                "non-FVal4 input must be rejected: {:?}",
                String::from_utf8_lossy(payload)
            );
        }
    }

    #[test]
    fn tagged_cbor_decodes_pivot_by_numeric_tags_and_names() {
        let by_tag = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(18),
            id: Some(json!(21)),
            env: [
                (NameOrTag::Tag(1), json!("/sbin/init")),
                (NameOrTag::Tag(2), json!(["--log-level=info"])),
                (NameOrTag::Tag(3), json!({"FOO": "bar"})),
                (NameOrTag::Tag(4), json!(false)),
                (NameOrTag::Tag(5), json!("/sysroot")),
                (NameOrTag::Tag(6), json!("pivot_root")),
                (NameOrTag::Tag(7), json!("/oldroot")),
                (NameOrTag::Tag(8), json!(true)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        match by_tag {
            ControlRequest::Pivot(req) => {
                assert_eq!(req.command.as_deref(), Some("/sbin/init"));
                assert_eq!(req.args, Some(vec!["--log-level=info".to_string()]));
                assert_eq!(req.env.get("FOO").map(String::as_str), Some("bar"));
                assert_eq!(req.stop_services, Some(false));
                assert_eq!(req.root.as_deref(), Some("/sysroot"));
                assert_eq!(req.root_mode.as_deref(), Some("pivot_root"));
                assert_eq!(req.old_root.as_deref(), Some("/oldroot"));
                assert_eq!(req.move_mounts, Some(true));
            }
            other => panic!("expected ControlRequest::Pivot, got {other:?}"),
        }

        let by_name = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Name("mesh-init".to_owned()),
            method: NameOrTag::Name("pivot".to_owned()),
            id: Some(json!(22)),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            by_name,
            ControlRequest::Pivot(req) if req.command.is_none()
        ));

        let test_catalog = load_test_catalog();
        let argv_record = test_catalog
            .parse_argv(
                "mesh-init.pivot",
                &[
                    "command=/sbin/init".to_owned(),
                    r#"args=["--system","--debug"]"#.to_owned(),
                    r#"env={"FOO":"bar"}"#.to_owned(),
                    "stop_services=false".to_owned(),
                ],
            )
            .unwrap();
        match decode_tagged_request(&argv_record).unwrap() {
            ControlRequest::Pivot(req) => {
                assert_eq!(req.command.as_deref(), Some("/sbin/init"));
                assert_eq!(
                    req.args,
                    Some(vec!["--system".to_string(), "--debug".to_string()])
                );
                assert_eq!(req.env.get("FOO").map(String::as_str), Some("bar"));
                assert_eq!(req.stop_services, Some(false));
            }
            other => panic!("expected ControlRequest::Pivot, got {other:?}"),
        }

        let comma_record = test_catalog
            .parse_argv("mesh-init.pivot", &["args=one,two".to_owned()])
            .unwrap();
        match decode_tagged_request(&comma_record).unwrap() {
            ControlRequest::Pivot(req) => {
                assert_eq!(req.args, Some(vec!["one".to_string(), "two".to_string()]));
            }
            other => panic!("expected ControlRequest::Pivot, got {other:?}"),
        }
    }

    #[test]
    fn encode_tagged_request_handles_status_and_pivot() {
        let status = encode_tagged_request("status", json!({})).unwrap();
        assert!(matches!(
            decode_tagged_request(&status).unwrap(),
            ControlRequest::Core(Request::Status { name: None })
        ));
        let pivot = encode_tagged_request(
            "mesh-init.pivot",
            json!({
                "command": "/sbin/init",
                "args": ["--unit=multi-user.target"],
                "env": {"A": "1"},
                "stop_services": false
            }),
        )
        .unwrap();
        match decode_tagged_request(&pivot).unwrap() {
            ControlRequest::Pivot(req) => {
                assert_eq!(req.command.as_deref(), Some("/sbin/init"));
                assert_eq!(req.args, Some(vec!["--unit=multi-user.target".to_string()]));
                assert_eq!(req.env.get("A").map(String::as_str), Some("1"));
                assert_eq!(req.stop_services, Some(false));
            }
            other => panic!("expected Pivot, got {other:?}"),
        }
        assert!(encode_tagged_request("pivot", json!({"unknown": true})).is_err());
    }

    #[test]
    fn tagged_cbor_decodes_start_context_activation_and_terminal_controls() {
        let start = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(2),
            id: Some(json!(31)),
            env: [
                (NameOrTag::Tag(1), json!("svc")),
                (NameOrTag::Tag(2), json!(["--flag"])),
                (NameOrTag::Tag(3), json!({"K": "V"})),
                (
                    NameOrTag::Tag(4),
                    json!({"kind": "route-stream", "user": "alice"}),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        match start {
            ControlRequest::Core(Request::Start {
                name,
                args,
                env,
                context,
            }) => {
                assert_eq!(name, "svc");
                assert_eq!(args, vec!["--flag".to_string()]);
                assert_eq!(env.get("K").map(String::as_str), Some("V"));
                let ctx = context.expect("context should decode");
                assert_eq!(ctx.kind, "route-stream");
                assert_eq!(ctx.user, "alice");
            }
            other => panic!("expected Start, got {other:?}"),
        }

        let prepare = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(19),
            id: Some(json!(32)),
            env: [
                (NameOrTag::Tag(1), json!("svc")),
                (
                    NameOrTag::Tag(2),
                    json!({"kind": "ssh", "user": "bob", "command": "ls"}),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        match prepare {
            ControlRequest::Core(Request::PrepareActivation { name, context }) => {
                assert_eq!(name, "svc");
                assert_eq!(context.kind, "ssh");
                assert_eq!(context.user, "bob");
                assert_eq!(context.command.as_deref(), Some("ls"));
            }
            other => panic!("expected PrepareActivation, got {other:?}"),
        }

        let resize = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(20),
            id: Some(json!(33)),
            env: [
                (NameOrTag::Tag(1), json!("term-1")),
                (NameOrTag::Tag(2), json!(120)),
                (NameOrTag::Tag(3), json!(40)),
                (NameOrTag::Tag(4), json!(960)),
                (NameOrTag::Tag(5), json!(640)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        match resize {
            ControlRequest::Core(Request::TerminalResize {
                terminal_id,
                col_width,
                row_height,
                pix_width,
                pix_height,
            }) => {
                assert_eq!(terminal_id, "term-1");
                assert_eq!(col_width, 120);
                assert_eq!(row_height, 40);
                assert_eq!(pix_width, 960);
                assert_eq!(pix_height, 640);
            }
            other => panic!("expected TerminalResize, got {other:?}"),
        }

        let cmd = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(21),
            id: Some(json!(34)),
            env: [
                (NameOrTag::Tag(1), json!("term-1")),
                (NameOrTag::Tag(2), json!("signal")),
                (NameOrTag::Tag(3), json!({"signal": 15})),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        match cmd {
            ControlRequest::Core(Request::TerminalCommand {
                terminal_id,
                command,
                data,
            }) => {
                assert_eq!(terminal_id, "term-1");
                assert_eq!(command, "signal");
                assert_eq!(data["signal"], json!(15));
            }
            other => panic!("expected TerminalCommand, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn seqpacket_control_dispatches_prepare_activation() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let server_daemon = daemon.clone();
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, server_daemon, uid, gid).await
        });

        let client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(19),
                    id: Some(json!(41)),
                    env: [
                        (NameOrTag::Tag(1), json!("svc")),
                        (
                            NameOrTag::Tag(2),
                            json!({"kind": "route-stream", "user": "alice"}),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (response, fds) = client.recv_cbor_record().await.unwrap().unwrap();
        assert!(fds.is_empty());
        assert_eq!(response.id, Some(json!(41)));
        assert_eq!(response.result.unwrap()["success"], true);

        let queued = daemon
            .take_activation_context("svc")
            .expect("prepare_activation should queue context");
        assert_eq!(queued.kind, "route-stream");
        assert_eq!(queued.user, "alice");

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn tagged_cbor_decodes_observer_and_cgroup_controls() {
        let process_only = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(22),
            id: Some(json!(51)),
            env: [(NameOrTag::Tag(1), json!(4242))].into_iter().collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            process_only,
            ControlRequest::Core(Request::ProcessOnly { pid: 4242 })
        ));

        let cgroup_procs = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(23),
            id: Some(json!(52)),
            env: [(NameOrTag::Tag(1), json!("mesh/demo"))]
                .into_iter()
                .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            cgroup_procs,
            ControlRequest::Core(Request::CgroupProcs { path }) if path == "mesh/demo"
        ));

        let clear_refs = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(24),
            id: Some(json!(53)),
            env: [
                (NameOrTag::Tag(1), json!(4242)),
                (NameOrTag::Tag(2), json!("1")),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            clear_refs,
            ControlRequest::Core(Request::ClearRefs { pid: 4242, value }) if value == "1"
        ));

        let freeze_process = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(25),
            id: Some(json!(54)),
            env: [
                (NameOrTag::Tag(1), json!(4242)),
                (NameOrTag::Tag(2), json!(true)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            freeze_process,
            ControlRequest::Core(Request::FreezeProcess {
                pid: 4242,
                freeze: true
            })
        ));

        let freeze_cgroup = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(26),
            id: Some(json!(55)),
            env: [
                (NameOrTag::Tag(1), json!("mesh/demo")),
                (NameOrTag::Tag(2), json!(false)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            freeze_cgroup,
            ControlRequest::Core(Request::FreezeCgroup {
                path,
                freeze: false
            }) if path == "mesh/demo"
        ));
    }

    #[test]
    fn common_mutating_admin_auth_follows_root_and_daemon_uid_policy() {
        assert!(is_admin_peer_authorized_for(0, 0));
        assert!(is_admin_peer_authorized_for(mesh::auth::ADMIN_UID, 0));
        assert!(!is_admin_peer_authorized_for(1000, 0));
        assert!(!is_admin_peer_authorized_for(150, 0));
        assert!(!is_admin_peer_authorized_for(65534, 0));
        assert!(is_admin_peer_authorized_for(0, 1000));
        assert!(is_admin_peer_authorized_for(1000, 1000));
        assert!(!is_admin_peer_authorized_for(65534, 1000));
    }

    #[test]
    fn seqpacket_control_dispatches_common_mesh_and_trace_rpcs() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        let server_daemon = daemon.clone();
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, server_daemon.clone(), uid, gid)
                .await
                .unwrap();
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, server_daemon, 65534, 65534)
                .await
                .unwrap();
        });

        let client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(2000),
                    method: NameOrTag::Tag(1),
                    id: Some(json!(61)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (init_resp, _) = client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(init_resp.id, Some(json!(61)));
        assert_eq!(init_resp.result.unwrap()["1"], "mesh-init");

        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(2000),
                    method: NameOrTag::Tag(2),
                    id: Some(json!(62)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (tools_resp, _) = client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(tools_resp.id, Some(json!(62)));
        let tools_res = tools_resp.result.expect("wrapped mesh-init error response");
        assert_eq!(
            tools_res["success"], false,
            "retired mesh.tools (2000, 2) must be rejected: {tools_res:?}"
        );
        assert!(
            tools_res["error"]
                .as_str()
                .is_some_and(|e| e.contains("outside the public catalog")),
            "unexpected rejection reason: {tools_res:?}"
        );

        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(2001),
                    method: NameOrTag::Tag(3),
                    id: Some(json!(63)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (get_level_resp, _) = client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(get_level_resp.id, Some(json!(63)));
        assert!(get_level_resp.result.unwrap()["1"].is_string());

        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(2001),
                    method: NameOrTag::Tag(2),
                    id: Some(json!(64)),
                    env: [(NameOrTag::Tag(1), json!("debug"))].into_iter().collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (set_level_resp, _) = client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(set_level_resp.id, Some(json!(64)));
        if let Some(err) = set_level_resp.error {
            let msg = err.as_str().unwrap_or("");
            assert!(
                !msg.contains("permission denied"),
                "unexpected auth error: {msg}"
            );
            assert!(!msg.contains("outside"), "unexpected method error: {msg}");
        }
        drop(client);

        let unauth_client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        unauth_client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(2001),
                    method: NameOrTag::Tag(2),
                    id: Some(json!(65)),
                    env: [(NameOrTag::Tag(1), json!("debug"))].into_iter().collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (unauth_resp, _) = unauth_client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(unauth_resp.id, Some(json!(65)));
        let err = unauth_resp.error.unwrap();
        assert!(
            err.as_str().unwrap_or("").contains("permission denied"),
            "expected permission denied error, got {err}"
        );
        drop(unauth_client);

        server_task.await.unwrap();
        });
    }

    #[test]
    fn seqpacket_socket_path_ignores_empty_override() {
        let _guard = crate::env_lock().lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("MESH_INIT_SEQPACKET_SOCK");
        unsafe { std::env::set_var("MESH_INIT_SEQPACKET_SOCK", "   ") };
        let resolved = seqpacket_socket_path("/run/mesh/mesh-init/mesh.sock");
        match prev {
            Some(val) => unsafe { std::env::set_var("MESH_INIT_SEQPACKET_SOCK", val) },
            None => unsafe { std::env::remove_var("MESH_INIT_SEQPACKET_SOCK") },
        }
        assert_eq!(resolved, "/run/mesh/mesh-init/mesh.sock.fval");
    }

    #[test]
    fn tagged_cbor_decodes_config_dir_request() {
        let req = decode_tagged_request(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(27),
            id: Some(json!(81)),
            env: [
                (NameOrTag::Tag(1), json!("add")),
                (NameOrTag::Tag(2), json!("/var/lib/pods/web/etc")),
                (NameOrTag::Tag(3), json!(2001)),
                (NameOrTag::Tag(4), json!(2002)),
                (NameOrTag::Tag(5), json!("/var/lib/pods/web/rootfs")),
                (NameOrTag::Tag(6), json!("/app")),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        })
        .unwrap();
        match req {
            ControlRequest::Core(Request::ConfigDir {
                action,
                dir,
                uid,
                gid,
                root_dir,
                workdir,
            }) => {
                assert_eq!(action.as_deref(), Some("add"));
                assert_eq!(dir.as_deref(), Some("/var/lib/pods/web/etc"));
                assert_eq!(uid, Some(2001));
                assert_eq!(gid, Some(2002));
                assert_eq!(root_dir.as_deref(), Some("/var/lib/pods/web/rootfs"));
                assert_eq!(workdir.as_deref(), Some("/app"));
            }
            other => panic!("expected ConfigDir, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn seqpacket_control_dispatches_config_dir_add_list_remove() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let extra_dir = dir.path().join("extra");
        std::fs::create_dir_all(&extra_dir).unwrap();
        std::fs::write(
            extra_dir.join("unit-a.toml"),
            "[Service]\nExecStart = '/bin/true'\n",
        )
        .unwrap();

        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        let server_daemon = daemon.clone();
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, server_daemon, uid, gid).await
        });

        let client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(27),
                    id: Some(json!(82)),
                    env: [
                        (NameOrTag::Tag(1), json!("add")),
                        (NameOrTag::Tag(2), json!(extra_dir.display().to_string())),
                    ]
                    .into_iter()
                    .collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (add_resp, _) = client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(add_resp.id, Some(json!(82)));
        let add_result = add_resp.result.unwrap();
        assert_eq!(add_result["success"], true, "{add_result:?}");
        assert_eq!(add_result["data"]["services"], json!(["unit-a"]));

        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(27),
                    id: Some(json!(83)),
                    env: [(NameOrTag::Tag(1), json!("list"))].into_iter().collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (list_resp, _) = client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(list_resp.id, Some(json!(83)));
        let list_result = list_resp.result.unwrap();
        assert_eq!(list_result["success"], true, "{list_result:?}");
        assert_eq!(
            list_result["data"]["dirs"][0]["dir"],
            extra_dir.display().to_string()
        );

        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(27),
                    id: Some(json!(84)),
                    env: [
                        (NameOrTag::Tag(1), json!("remove")),
                        (NameOrTag::Tag(2), json!(extra_dir.display().to_string())),
                    ]
                    .into_iter()
                    .collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (remove_resp, _) = client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(remove_resp.id, Some(json!(84)));
        let remove_result = remove_resp.result.unwrap();
        assert_eq!(remove_result["success"], true, "{remove_result:?}");
        assert_eq!(remove_result["data"]["removed"], json!(["unit-a"]));
        assert_eq!(remove_result["data"]["dirs"], json!([]));

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_requires_admin_even_without_policy_hooks() {
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: vec![],
            socket_path: "unused".into(),
        });
        for peer in [150, 1000, 2000, 10000, 65534] {
            if peer == unsafe { libc::getuid() } {
                continue;
            }
            let (reply, scheduled) = schedule_and_spawn_shutdown(&daemon, peer, 100).await;
            assert!(!scheduled && !reply.success);
            assert!(reply.error.unwrap().contains("permission denied"));
        }
    }

    #[tokio::test]
    async fn socket_shutdown_enforces_control_request_hook_before_acknowledging() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        std::fs::write(
            dir.path().join("policy.toml"),
            r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "deny_shutdown"
trigger = "control.request"
rules = [
  { when = 'action == "shutdown"', verdict = "deny", code = 403, reason = "shutdown blocked by policy" }
]
"#,
        )
        .unwrap();

        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: vec![dir.path().to_string_lossy().into_owned()],
            socket_path: sock_path.display().to_string(),
        });
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        assert!(
            daemon
                .handle_request(Request::Reload, uid, gid)
                .await
                .success
        );
        assert!(daemon.hooks.has_triggers("control.request"));

        // 1. SEQPACKET Tagged-CBOR path denies Shutdown without scheduling shutdown.
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let seq_daemon = daemon.clone();
        let seq_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, seq_daemon, uid, gid).await
        });

        let seq_client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        seq_client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(15),
                    id: Some(json!(91)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (seq_reply, _) = seq_client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(seq_reply.id, Some(json!(91)));
        let seq_res = seq_reply.result.unwrap();
        assert_eq!(seq_res["success"], false, "{seq_res:?}");
        assert!(
            seq_res["error"]
                .as_str()
                .is_some_and(|e| e.contains("shutdown blocked by policy")),
            "{seq_res:?}"
        );
        drop(seq_client);
        seq_task.await.unwrap().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(!*daemon.shutdown_tx.borrow());
    }

    #[tokio::test]
    async fn socket_pivot_in_vm_mode_rejects_before_scheduling_or_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        daemon.set_vm_mode(true);
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        // SEQPACKET FVal4 pivot request is rejected in VM mode.
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let seq_daemon = daemon.clone();
        let seq_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, seq_daemon, uid, gid).await
        });

        let seq_client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        seq_client
            .send_fval_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(18),
                    id: Some(json!(94)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (seq_reply, _) = seq_client.recv_fval_record().await.unwrap().unwrap();
        assert_eq!(seq_reply.id, Some(json!(94)));
        let seq_res = seq_reply.result.unwrap();
        assert_eq!(seq_res["success"], false, "{seq_res:?}");
        assert!(
            seq_res["error"]
                .as_str()
                .is_some_and(|e| e.contains("VM mode")),
            "{seq_res:?}"
        );
        drop(seq_client);
        seq_task.await.unwrap().unwrap();
        assert!(!daemon.has_exec_target());
        assert!(!*daemon.shutdown_tx.borrow());
    }

    #[tokio::test]
    async fn seqpacket_control_dispatches_tagged_cbor_handler_register_and_list() {
        use mesh::config::AppConfig;

        // Wire IDs generated in `generated_api_ids.rs` for `mesh-init.handler` (method 29).
        const METHOD_HANDLER: u32 = 29;
        const FIELD_ACTION: u32 = 1;
        const FIELD_NAME: u32 = 2;
        const FIELD_EVENT: u32 = 3;
        const FIELD_MATCH: u32 = 4;
        const FIELD_DO: u32 = 5;
        const FIELD_SERVICE: u32 = 6;
        const FIELD_CALL_METHOD: u32 = 7;
        const FIELD_COOLDOWN_MS: u32 = 10;
        const FIELD_ONCE: u32 = 11;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        daemon.configs.lock().insert(
            "lmesh".to_owned(),
            AppConfig {
                name: "lmesh".to_owned(),
                command: "lmesh".to_owned(),
                uid: Some(uid),
                gid: Some(gid),
                ..AppConfig::default()
            },
        );

        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            handle_seqpacket_connection(stream, daemon, uid, gid).await
        });

        let client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(METHOD_HANDLER),
                    id: Some(json!(201)),
                    env: [
                        (NameOrTag::Tag(FIELD_ACTION), json!("register")),
                        (NameOrTag::Tag(FIELD_NAME), json!("wlan-up")),
                        (NameOrTag::Tag(FIELD_EVENT), json!("net.event")),
                        (
                            NameOrTag::Tag(FIELD_MATCH),
                            json!({ "action": "new_link", "ifname": "wlan*" }),
                        ),
                        (NameOrTag::Tag(FIELD_DO), json!("call")),
                        (NameOrTag::Tag(FIELD_SERVICE), json!("lmesh")),
                        (NameOrTag::Tag(FIELD_CALL_METHOD), json!("net.reconcile")),
                        (NameOrTag::Tag(FIELD_COOLDOWN_MS), json!(500)),
                        (NameOrTag::Tag(FIELD_ONCE), json!(false)),
                    ]
                    .into_iter()
                    .collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (reg_reply, fds) = client.recv_cbor_record().await.unwrap().unwrap();
        assert!(fds.is_empty());
        assert_eq!(reg_reply.id, Some(json!(201)));
        let reg_res = reg_reply.result.unwrap();
        assert_eq!(reg_res["success"], true, "{reg_res:?}");

        client
            .send_cbor_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(3),
                    method: NameOrTag::Tag(METHOD_HANDLER),
                    id: Some(json!(202)),
                    env: [(NameOrTag::Tag(FIELD_ACTION), json!("list"))]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (list_reply, _) = client.recv_cbor_record().await.unwrap().unwrap();
        assert_eq!(list_reply.id, Some(json!(202)));
        let list_res = list_reply.result.unwrap();
        assert_eq!(list_res["success"], true, "{list_res:?}");
        let handlers = list_res["data"]["handlers"].as_array().unwrap();
        assert_eq!(handlers.len(), 1, "{handlers:?}");
        assert_eq!(handlers[0]["name"], "wlan-up");
        assert_eq!(handlers[0]["event"], "net.event");
        assert_eq!(handlers[0]["call_method"], "net.reconcile");
        assert_eq!(handlers[0]["cooldown_ms"], 500);

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn shutdown_closes_seqpacket_when_allowed_and_keeps_open_when_denied() {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        // 1. Hook-denied shutdown keeps seqpacket open for follow-up Status.
        let denied_dir = tempfile::tempdir().unwrap();
        let denied_sock = denied_dir.path().join("mesh.sock");
        let denied_seq = denied_dir.path().join("mesh.sock.fval");
        std::fs::write(
            denied_dir.path().join("policy.toml"),
            r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "deny_shutdown"
trigger = "control.request"
rules = [
  { when = 'action == "shutdown"', verdict = "deny", code = 403, reason = "shutdown blocked" }
]
"#,
        )
        .unwrap();
        let denied_daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: vec![denied_dir.path().to_string_lossy().into_owned()],
            socket_path: denied_sock.display().to_string(),
        });
        assert!(
            denied_daemon
                .handle_request(Request::Reload, uid, gid)
                .await
                .success
        );

        let denied_listener = mesh::seqpacket::UnixSeqpacketListener::bind(&denied_seq).unwrap();
        let seq_daemon = denied_daemon.clone();
        let seq_task = tokio::spawn(async move {
            let conn = denied_listener.accept().await.unwrap();
            handle_seqpacket_connection(conn, seq_daemon, uid, gid).await
        });
        let seq_client = mesh::seqpacket::UnixSeqpacket::connect(&denied_seq)
            .await
            .unwrap();
        seq_client
            .send_fval_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(COMPONENT_MESH_INIT),
                    method: NameOrTag::Tag(METHOD_MESH_INIT_SHUTDOWN),
                    id: Some(json!(303)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (denied_seq_reply, _) = seq_client.recv_fval_record().await.unwrap().unwrap();
        assert_eq!(denied_seq_reply.result.unwrap()["success"], false);
        seq_client
            .send_fval_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(COMPONENT_MESH_INIT),
                    method: NameOrTag::Tag(METHOD_MESH_INIT_STATUS),
                    id: Some(json!(304)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (follow_up_seq, _) = seq_client.recv_fval_record().await.unwrap().unwrap();
        assert_eq!(follow_up_seq.id, Some(json!(304)));
        assert_eq!(follow_up_seq.result.unwrap()["success"], true);
        drop(seq_client);
        seq_task.await.unwrap().unwrap();

        // 2. Allowed shutdown returns success and closes seqpacket.
        let allow_dir = tempfile::tempdir().unwrap();
        let allow_sock = allow_dir.path().join("mesh.sock");
        let allow_seq = allow_dir.path().join("mesh.sock.fval");
        let allow_daemon_seq = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: allow_sock.display().to_string(),
        });
        let allow_listener = mesh::seqpacket::UnixSeqpacketListener::bind(&allow_seq).unwrap();
        let allow_seq_task = tokio::spawn(async move {
            let conn = allow_listener.accept().await.unwrap();
            handle_seqpacket_connection(conn, allow_daemon_seq, uid, gid).await
        });
        let allow_seq_client = mesh::seqpacket::UnixSeqpacket::connect(&allow_seq)
            .await
            .unwrap();
        allow_seq_client
            .send_fval_record(
                &TaggedRecord {
                    component: NameOrTag::Tag(COMPONENT_MESH_INIT),
                    method: NameOrTag::Tag(METHOD_MESH_INIT_SHUTDOWN),
                    id: Some(json!(306)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (ok_seq_reply, _) = allow_seq_client.recv_fval_record().await.unwrap().unwrap();
        assert_eq!(ok_seq_reply.result.unwrap()["success"], true);
        assert!(
            allow_seq_client.recv_fval_record().await.unwrap().is_none(),
            "seqpacket connection should close after allowed shutdown"
        );
        allow_seq_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pivot_closes_seqpacket_connection_after_scheduling() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let seq_path = dir.path().join("mesh.sock.fval");
        let target = dir.path().join("next-init");
        std::fs::write(&target, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();

        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let server_task = tokio::spawn(async move {
            let server = listener.accept().await.unwrap();
            handle_seqpacket_connection(server, daemon, uid, gid).await
        });

        let client = mesh::seqpacket::UnixSeqpacket::connect(&seq_path)
            .await
            .unwrap();
        let mut req = encode_tagged_request(
            "pivot",
            json!({
                "command": target.display().to_string(),
                "stop_services": false
            }),
        )
        .unwrap();
        req.id = Some(json!(310));
        client.send_fval_record(&req, &[]).await.unwrap();
        let (reply, _) = client.recv_fval_record().await.unwrap().unwrap();
        assert_eq!(reply.id, Some(json!(310)));
        let res = reply.result.unwrap();
        assert_eq!(res["success"], true, "{res:?}");
        assert!(
            client.recv_fval_record().await.unwrap().is_none(),
            "seqpacket connection should close after scheduled pivot"
        );
        server_task.await.unwrap().unwrap();
    }
}
