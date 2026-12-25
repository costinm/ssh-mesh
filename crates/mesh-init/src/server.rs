//! UDS control server for the mesh-init daemon.
//!
//! Accepts JSON-lines requests over a Unix domain socket with peer credential
//! verification. Authorize requests by peer UID and reject compartment peers.

use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, LazyLock};

use anyhow::{Context, Result};
use nix::cmsg_space;
use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
use std::io::IoSliceMut;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

use crate::daemon::Daemon;
use crate::protocol::{Request, Response};

use mesh::tagged::{NameOrTag, TaggedCatalog, TaggedRecord};
use mesh::wire::{response_error, response_ok};

// ============================================================================
// Control Server
// ============================================================================

/// Default maximum number of concurrent control-socket connections.
const DEFAULT_MAX_CONTROL_CONNECTIONS: usize = 32;

/// The packet-preserving tagged-CBOR endpoint corresponding to a legacy
/// stream control socket.  It is intentionally separate: Unix permits only
/// one socket type at a pathname, and the stream endpoint is a stable ABI.
pub fn seqpacket_socket_path(socket_path: &str) -> String {
    std::env::var("MESH_INIT_SEQPACKET_SOCK").unwrap_or_else(|_| format!("{socket_path}.fval"))
}

/// Parsed generated `tools.json` embedded with `mesh-init` so both the
/// tagged-CBOR catalog and `mesh.tools` common RPC share one immutable copy.
static CONTROL_TOOLS_JSON: LazyLock<serde_json::Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../resources/tools.json"))
        .expect("mesh-init generated tools.json must be valid JSON")
});

/// Public, generated schema used to translate tagged-CBOR identities back into
/// the existing serde `Request` enum. The schema is embedded with the daemon
/// so a client and server cannot silently disagree because a runtime file
/// changed.
static CONTROL_CATALOG: LazyLock<TaggedCatalog> = LazyLock::new(|| {
    TaggedCatalog::from_tools_json(&CONTROL_TOOLS_JSON)
        .expect("mesh-init generated tools.json must be a valid tagged catalog")
});

/// Common `mesh.*` and `trace.*` RPC registry backed by the embedded catalog.
static CONTROL_REGISTRY: LazyLock<mesh::registry::ServiceRegistry> = LazyLock::new(|| {
    mesh::registry::ServiceRegistry::new("mesh-init").with_tools_json(CONTROL_TOOLS_JSON.clone())
});

/// Resolve the configured maximum number of concurrent control-socket
/// connections from the `MESH_INIT_MAX_CONTROL_CONNECTIONS` env var.
fn max_control_connections() -> usize {
    std::env::var("MESH_INIT_MAX_CONTROL_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n: &usize| n > 0)
        .unwrap_or(DEFAULT_MAX_CONTROL_CONNECTIONS)
}

/// UDS control server that dispatches JSON-lines protocol requests to the daemon.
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

    /// Run the control server accept loop.
    ///
    /// Removes any stale socket file, binds, and accepts connections in a loop.
    /// Each connection is handled in a separate task.
    pub async fn run(&self) -> Result<()> {
        let seqpacket_path = seqpacket_socket_path(&self.socket_path);
        // Refuse to steal sockets owned by a live daemon. A stale socket left
        // behind by a crashed daemon never accepts connections, so only a
        // successful `status` round-trip blocks the re-bind.
        if (std::path::Path::new(&seqpacket_path).exists()
            && tokio::time::timeout(
                std::time::Duration::from_secs(2),
                probe_seqpacket_live(&seqpacket_path),
            )
            .await
            .is_ok_and(|res| res.is_ok()))
            || (std::path::Path::new(&self.socket_path).exists()
                && tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    send_request(&self.socket_path, &Request::Status { name: None }),
                )
                .await
                .is_ok_and(|res| res.is_ok()))
        {
            return Err(anyhow::anyhow!(
                "mesh-init control socket {} is owned by a live daemon",
                self.socket_path
            ));
        }

        // Clean up stale socket
        if let Err(error) = std::fs::remove_file(&self.socket_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error).with_context(|| {
                format!("remove stale mesh-init control socket {}", self.socket_path)
            });
        }

        // Ensure parent directory exists
        if let Some(parent) = std::path::Path::new(&self.socket_path).parent() {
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

        let listener = UnixListener::bind(&self.socket_path)
            .with_context(|| format!("bind mesh-init control socket {}", self.socket_path))?;
        if unsafe { libc::getuid() } == 0
            && let Ok(path) = std::ffi::CString::new(self.socket_path.as_str())
        {
            let _ =
                unsafe { libc::chown(path.as_ptr(), u32::MAX, mesh::auth::DEFAULT_SSH_MESH_UID) };
        }

        // The socket is locally discoverable/connectable; requests are
        // authorized by the mesh-init protocol after peer credentials are read.
        let mut perms = std::fs::metadata(&self.socket_path)
            .with_context(|| format!("stat mesh-init control socket {}", self.socket_path))?
            .permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o666);
        std::fs::set_permissions(&self.socket_path, perms).with_context(|| {
            format!(
                "set permissions on mesh-init control socket {}",
                self.socket_path
            )
        })?;

        if let Err(error) = std::fs::remove_file(&seqpacket_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error).with_context(|| {
                format!("remove stale mesh-init seqpacket socket {seqpacket_path}")
            });
        }
        let seqpacket_listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seqpacket_path)?;
        if unsafe { libc::getuid() } == 0
            && let Ok(path) = std::ffi::CString::new(seqpacket_path.as_str())
        {
            let _ =
                unsafe { libc::chown(path.as_ptr(), u32::MAX, mesh::auth::DEFAULT_SSH_MESH_UID) };
        }
        let mut seqpacket_perms = std::fs::metadata(&seqpacket_path)?.permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut seqpacket_perms, 0o666);
        std::fs::set_permissions(&seqpacket_path, seqpacket_perms)?;
        let seqpacket_daemon = self.daemon.clone();
        let seqpacket_slots = self.connection_slots.clone();
        let seqpacket_task = tokio::spawn(async move {
            let mut shutdown_rx = seqpacket_daemon.shutdown_tx.subscribe();
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let stream = tokio::select! {
                    result = seqpacket_listener.accept() => match result {
                        Ok(stream) => stream,
                        Err(error) => { error!(%error, "seqpacket_control_accept_failed"); continue; }
                    },
                    _ = shutdown_rx.changed() => { if *shutdown_rx.borrow() { break; } continue; }
                };
                let (peer_uid, peer_gid) = match stream.peer_cred() {
                    Ok(cred) => cred,
                    Err(error) => {
                        warn!(%error, "seqpacket_peer_credentials_failed");
                        continue;
                    }
                };
                let permit = match seqpacket_slots.clone().acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => break,
                };
                let daemon = seqpacket_daemon.clone();
                tokio::spawn(async move {
                    if let Err(error) =
                        handle_seqpacket_connection(stream, daemon, peer_uid, peer_gid).await
                    {
                        error!(%error, "seqpacket_control_connection_error");
                    }
                    drop(permit);
                });
            }
        });

        info!(path = %self.socket_path, seqpacket_path, "control_server_listening");

        let current_uid = unsafe { libc::getuid() };

        let mut shutdown_rx = self.daemon.shutdown_tx.subscribe();

        loop {
            if *shutdown_rx.borrow() {
                info!("control_server_stopping");
                break;
            }
            let stream = tokio::select! {
                res = listener.accept() => {
                    match res {
                        Ok((stream, _)) => stream,
                        Err(e) => {
                            error!(error = %e, "control_accept_failed");
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("control_server_stopping");
                        break;
                    }
                    continue;
                }
            };

            // Verify peer credentials
            let peer_cred = match stream.peer_cred() {
                Ok(cred) => cred,
                Err(e) => {
                    warn!(error = %e, "get_peer_credentials_failed");
                    continue;
                }
            };

            let peer_uid = peer_cred.uid();
            let peer_gid = peer_cred.gid();

            // Admit the connection so request-level policy can distinguish the
            // safe `reload` operation from privileged lifecycle/observer calls.
            // Rejecting here made it impossible for an ordinary user to ask
            // mesh-init to refresh service configuration.
            debug!(
                peer_uid,
                peer_gid, current_uid, "control_connection_admitted"
            );

            debug!(peer_uid, "control_connection_accepted");

            let daemon = self.daemon.clone();
            let slots = self.connection_slots.clone();
            // Acquire a connection-slot permit; if the daemon is at capacity,
            // wait for a slot to free up rather than spawning unbounded tasks.
            let permit = match slots.clone().acquire_owned().await {
                Ok(p) => p,
                Err(e) => {
                    error!(error = %e, "connection_semaphore_closed");
                    continue;
                }
            };
            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream, daemon, peer_uid, peer_gid).await {
                    error!(error = %e, "control_connection_error");
                }
                drop(permit);
            });
        }
        let _ = tokio::time::timeout(std::time::Duration::from_millis(200), seqpacket_task).await;
        Ok(())
    }
}

async fn handle_seqpacket_connection(
    stream: mesh::seqpacket::UnixSeqpacket,
    daemon: Arc<Daemon>,
    peer_uid: u32,
    peer_gid: u32,
) -> Result<()> {
    while let Some((record, fds)) = stream.recv_cbor_record().await? {
        let id = record
            .id
            .clone()
            .context("tagged-CBOR request missing id")?;
        if let Some(method) = common_method_from_tagged(&record) {
            if crate::compartment::blocked_peer(peer_uid) {
                anyhow::bail!("compartment peers may only manage their own jobs");
            }
            if !fds.is_empty() {
                stream
                    .send_cbor_record(
                        &response_error(
                            id,
                            "common method does not accept passed file descriptors".into(),
                        ),
                        &[],
                    )
                    .await?;
                continue;
            }
            if is_mutating_common_method(&method) && !is_admin_peer_authorized(peer_uid) {
                stream
                    .send_cbor_record(
                        &response_error(
                            id,
                            format!(
                                "permission denied: {method} requires root or admin UID (or daemon UID when unprivileged); peer UID {peer_uid} is not authorized"
                            )
                            .into(),
                        ),
                        &[],
                    )
                    .await?;
                continue;
            }
            if let Some(response) = CONTROL_REGISTRY.dispatch_tagged(&record).await? {
                stream.send_cbor_record(&response, &[]).await?;
                continue;
            }
        }
        let request = match decode_tagged_request(&record) {
            Ok(request) => request,
            Err(error) => {
                let response = response_ok(
                    id,
                    serde_json::to_value(Response::err(format!("invalid request: {error}")))?,
                );
                stream.send_cbor_record(&response, &[]).await?;
                continue;
            }
        };
        check_job_peer(&request, peer_uid)?;
        let response = match request {
            ControlRequest::Core(Request::Shutdown) => {
                if !fds.is_empty() {
                    Response::err("shutdown does not accept passed file descriptors")
                } else {
                    schedule_and_spawn_shutdown(&daemon, peer_uid, 100).await.0
                }
            }
            ControlRequest::Pivot(req) => {
                if !fds.is_empty() {
                    Response::err("pivot does not accept passed file descriptors")
                } else {
                    let (response, scheduled) =
                        schedule_and_spawn_pivot(&daemon, req, peer_uid, 50);
                    if scheduled {
                        let response = response_ok(id, serde_json::to_value(response)?);
                        stream.send_cbor_record(&response, &[]).await?;
                        break;
                    }
                    response
                }
            }
            ControlRequest::Core(
                request @ (Request::StartTerminal { .. } | Request::RegisterNamespace { .. }),
            ) => {
                daemon
                    .handle_request_with_fds(request, fds, peer_uid, peer_gid)
                    .await
            }
            ControlRequest::Core(request) => {
                if !fds.is_empty() {
                    Response::err("request does not accept passed file descriptors")
                } else {
                    daemon.handle_request(request, peer_uid, peer_gid).await
                }
            }
            ControlRequest::Common { method, params } => {
                if !fds.is_empty() {
                    Response::err("common method does not accept passed file descriptors")
                } else if is_mutating_common_method(&method) && !is_admin_peer_authorized(peer_uid)
                {
                    Response::err(format!(
                        "permission denied: {method} requires root or admin UID (or daemon UID when unprivileged); peer UID {peer_uid} is not authorized"
                    ))
                } else {
                    match CONTROL_REGISTRY.dispatch(&method, &params).await {
                        mesh::registry::CommonDispatch::Response(response) => response,
                        mesh::registry::CommonDispatch::NotHandled => {
                            Response::err(format!("unsupported common method: {method}"))
                        }
                    }
                }
            }
        };
        let response = response_ok(id, serde_json::to_value(response)?);
        stream.send_cbor_record(&response, &[]).await?;
    }
    Ok(())
}

/// Handle a single JSON-RPC 2.0 stream control connection.
///
/// Programmatic callers should prefer `mesh.sock.fval` (`SOCK_SEQPACKET`,
/// Tagged-CBOR with atomic `SCM_RIGHTS` descriptor passing); this stream
/// endpoint retains JSON-RPC 2.0 JSONL compatibility.
async fn handle_connection(
    stream: tokio::net::UnixStream,
    daemon: Arc<Daemon>,
    peer_uid: u32,
    peer_gid: u32,
) -> Result<()> {
    let mut stream = stream;
    let mut line = String::new();

    loop {
        line.clear();
        let bytes_read = read_json_line(&mut stream, &mut line).await?;
        if bytes_read == 0 {
            break; // Client disconnected
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (format, parsed_result) = parse_jsonrpc_control_line(trimmed);
        if let Ok(request) = &parsed_result {
            check_job_peer(request, peer_uid)?;
        }

        let response = match parsed_result {
            Ok(ControlRequest::Core(request)) => {
                debug!(request = ?request, "request_received");
                match request {
                    request @ (Request::StartTerminal { .. }
                    | Request::RegisterNamespace { .. }) => {
                        let mut std_stream = stream.into_std()?;
                        std_stream.set_nonblocking(false)?;
                        let fds = recv_fds(&std_stream)?;
                        let response = daemon
                            .handle_request_with_fds(request, fds, peer_uid, peer_gid)
                            .await;
                        let response_str = mesh::jsonl::format_response(response, &format)?;
                        std_stream.write_all(response_str.as_bytes())?;
                        std_stream.write_all(b"\n")?;
                        std_stream.flush()?;
                        std_stream.set_nonblocking(true)?;
                        stream = tokio::net::UnixStream::from_std(std_stream)?;
                        continue;
                    }
                    Request::Shutdown => {
                        let (response, scheduled) =
                            schedule_and_spawn_shutdown(&daemon, peer_uid, 100).await;
                        if scheduled {
                            let response_str = mesh::jsonl::format_response(response, &format)?;
                            stream.write_all(response_str.as_bytes()).await?;
                            stream.write_all(b"\n").await?;
                            stream.flush().await?;
                            break;
                        }
                        response
                    }
                    request => daemon.handle_request(request, peer_uid, peer_gid).await,
                }
            }
            Ok(ControlRequest::Pivot(req)) => {
                let (response, scheduled) = schedule_and_spawn_pivot(&daemon, req, peer_uid, 50);
                if scheduled {
                    let response_str = mesh::jsonl::format_response(response, &format)?;
                    stream.write_all(response_str.as_bytes()).await?;
                    stream.write_all(b"\n").await?;
                    stream.flush().await?;
                    break;
                }
                response
            }
            Ok(ControlRequest::Common { method, params }) => {
                if is_mutating_common_method(&method) && !is_admin_peer_authorized(peer_uid) {
                    Response::err(format!(
                        "permission denied: {method} requires root or admin UID (or daemon UID when unprivileged); peer UID {peer_uid} is not authorized"
                    ))
                } else {
                    match CONTROL_REGISTRY.dispatch(&method, &params).await {
                        mesh::registry::CommonDispatch::Response(response) => response,
                        mesh::registry::CommonDispatch::NotHandled => {
                            Response::err(format!("unsupported common method: {method}"))
                        }
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "invalid_request");
                Response::err(format!("invalid request: {}", e))
            }
        };

        let response_str = mesh::jsonl::format_response(response, &format)?;
        stream.write_all(response_str.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;
    }

    debug!("control_connection_closed");
    Ok(())
}

#[derive(Debug)]
enum ControlRequest {
    Core(Request),
    Pivot(crate::exec::ExecRequest),
    Common {
        method: String,
        params: serde_json::Map<String, serde_json::Value>,
    },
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
            | "mesh.tools"
            | "tools"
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

fn parse_jsonrpc_control_line(
    trimmed: &str,
) -> (
    mesh::jsonl::ProtocolFormat,
    std::result::Result<ControlRequest, String>,
) {
    if !trimmed.starts_with('{') {
        return (
            mesh::jsonl::ProtocolFormat::JsonRpc { id: None },
            Err("JSON requests must use JSON-RPC 2.0".to_string()),
        );
    }
    let (format, raw) = mesh::jsonl::parse_raw_request(trimmed);
    let raw = match raw {
        Ok(raw) => raw,
        Err(err) => return (format, Err(err)),
    };
    let method = raw
        .method
        .strip_prefix("mesh-init.")
        .unwrap_or(&raw.method)
        .to_owned();
    if is_common_method_name(&method) {
        return (
            format,
            Ok(ControlRequest::Common {
                method,
                params: raw.params,
            }),
        );
    }
    if method == "pivot" {
        let parsed =
            crate::exec::ExecRequest::from_json_value(&serde_json::Value::Object(raw.params))
                .map(ControlRequest::Pivot)
                .map_err(|err| err.to_string());
        return (format, parsed);
    }
    let mut map = raw.params;
    map.insert("method".to_owned(), serde_json::Value::String(method));
    let parsed = serde_json::from_value::<Request>(serde_json::Value::Object(map))
        .map(ControlRequest::Core)
        .map_err(|err| format!("Failed to deserialize request: {err}"));
    (format, parsed)
}

/// Reconstruct the stable public method and field names before invoking the
/// existing serde-based service handler. The shared catalog accepts both
/// compact numeric IDs and public names, then keeps tags out of service code.
fn decode_tagged_request(record: &TaggedRecord) -> Result<ControlRequest> {
    let mut value = CONTROL_CATALOG.documented_request(record)?;
    let method = value
        .get("method")
        .and_then(serde_json::Value::as_str)
        .context("tagged-CBOR record has no documented mesh-init method")?
        .to_owned();
    let method = method
        .strip_prefix("mesh-init.")
        .context("tagged-CBOR method is outside the mesh-init public catalog")?;
    if method == "pivot" {
        return crate::exec::ExecRequest::from_json_value(&value).map(ControlRequest::Pivot);
    }
    value["method"] = serde_json::Value::String(method.to_owned());
    serde_json::from_value(value)
        .map(ControlRequest::Core)
        .context("deserialize tagged mesh-init request")
}

async fn read_json_line(stream: &mut tokio::net::UnixStream, line: &mut String) -> Result<usize> {
    // Read raw bytes into a Vec, then convert to a String. Reading one byte
    // at a time and casting u8→char corrupts multibyte UTF-8 sequences (each
    // byte becomes a separate Unicode scalar, doubling/tripling their size).
    // Also cap the line at 1 MiB to prevent unbounded reads from OOM-ing.
    const MAX_LINE_LEN: usize = 1024 * 1024;
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Ok(buf.len());
        }
        let b = byte[0];
        buf.push(b);
        if b == b'\n' {
            break;
        }
        if buf.len() > MAX_LINE_LEN {
            anyhow::bail!("control line exceeds {} bytes", MAX_LINE_LEN);
        }
    }
    let len = buf.len();
    // Strip a trailing newline for the String conversion.
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    *line = String::from_utf8(buf)
        .map_err(|e| anyhow::anyhow!("control line is not valid UTF-8: {}", e))?;
    Ok(len)
}

/// Receive any number of file descriptors from a single `recvmsg`.
///
/// Returns all FDs from all `SCM_RIGHTS` cmsgs. Each FD has `FD_CLOEXEC` set
/// to prevent it from leaking into child processes the daemon may spawn
/// later. FDs received via `SCM_RIGHTS` do not inherit the sender's
/// `FD_CLOEXEC` flag, so we set it explicitly.
fn recv_fds(stream: &std::os::unix::net::UnixStream) -> Result<Vec<OwnedFd>> {
    let mut buf = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut buf)];
    // Accept up to 4 FDs in a single message; the kernel itself limits the
    // number of FDs that can be passed in a single `SCM_RIGHTS` cmsg.
    let mut cmsgspace = cmsg_space!([std::os::fd::RawFd; 4]);
    let msg = recvmsg::<()>(
        stream.as_raw_fd(),
        &mut iov,
        Some(&mut cmsgspace),
        MsgFlags::empty(),
    )?;

    let mut fds = Vec::new();
    for cmsg in msg.cmsgs()? {
        if let ControlMessageOwned::ScmRights(raw_fds) = cmsg {
            for raw in raw_fds {
                // SAFETY: recvmsg transferred ownership of this descriptor.
                let owned = unsafe { OwnedFd::from_raw_fd(raw) };
                set_fd_cloexec(owned.as_raw_fd());
                fds.push(owned);
            }
        }
    }

    if fds.is_empty() {
        anyhow::bail!("missing passed file descriptor");
    }
    Ok(fds)
}

/// Set `FD_CLOEXEC` on a file descriptor. Best-effort.
fn set_fd_cloexec(fd: i32) {
    // SAFETY: fd is a valid open file descriptor; F_GETFD/F_SETFD are safe.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return;
    }
    if flags & libc::FD_CLOEXEC == 0 {
        // SAFETY: as above.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    }
}

// ============================================================================
// Client
// ============================================================================

async fn probe_seqpacket_live(seqpacket_path: &str) -> Result<()> {
    let stream = mesh::seqpacket::UnixSeqpacket::connect(seqpacket_path).await?;
    let record = TaggedRecord {
        component: mesh::tagged::NameOrTag::Tag(3),
        method: mesh::tagged::NameOrTag::Tag(1),
        id: Some(serde_json::json!(1)),
        ..Default::default()
    };
    stream.send_cbor_record(&record, &[]).await?;
    let (reply, _) = stream
        .recv_cbor_record()
        .await?
        .context("mesh-init closed seqpacket status probe")?;
    anyhow::ensure!(
        reply.error.is_none(),
        "mesh-init seqpacket status probe returned error"
    );
    Ok(())
}

/// Send a single JSON-RPC 2.0 request to a running daemon and return the response.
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
    let envelope = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });

    let stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .with_context(|| format!("connect to mesh-init daemon at {}", socket_path))?;
    let (reader, mut writer) = stream.into_split();

    let request_json = serde_json::to_string(&envelope)?;
    writer.write_all(request_json.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;

    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    if line.trim().is_empty() {
        anyhow::bail!("empty JSON-RPC response from {}", socket_path);
    }

    let val: serde_json::Value = serde_json::from_str(line.trim())?;
    if val.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
        anyhow::bail!("mesh-init response is not JSON-RPC 2.0");
    }
    if let Some(error) = val.get("error") {
        let message = error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown error")
            .to_string();
        return Ok(Response::err(message));
    }
    let result = val
        .get("result")
        .cloned()
        .context("mesh-init JSON-RPC response missing result")?;
    Ok(Response::ok_with_data(result))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;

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
        for (tag, field) in [
            (30, Some(json!({"name":"probe","argv":["/bin/true"]}))),
            (31, Some(json!("probe"))),
            (32, None),
        ] {
            let request = decode_tagged_request(&TaggedRecord {
                component: NameOrTag::Tag(3),
                method: NameOrTag::Tag(tag),
                env: field.into_iter().map(|v| (NameOrTag::Tag(1), v)).collect(),
                ..Default::default()
            })
            .unwrap();
            assert!(is_job_request(&request));
        }
        for request in [
            ControlRequest::Core(Request::Shutdown),
            ControlRequest::Core(Request::Status { name: None }),
            ControlRequest::Common {
                method: "mesh.lifecycle".into(),
                params: Default::default(),
            },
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
    async fn send_request_uses_jsonrpc_against_handle_connection() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mesh.sock");
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: sock_path.display().to_string(),
        });
        let listener = UnixListener::bind(&sock_path).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, daemon, uid, gid).await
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
    async fn stream_connection_rejects_cbor_and_text_lines() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: dir.path().join("mesh.sock").display().to_string(),
        });
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let server_task = tokio::spawn(handle_connection(server, daemon, uid, gid));

        let (reader, mut writer) = client.into_split();
        let mut reader = BufReader::new(reader);

        writer.write_all(b"status name=x\n").await.unwrap();
        writer.flush().await.unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert!(v.get("error").is_some(), "{v:?}");

        let cbor_bytes = mesh::cbor::encode_record(&TaggedRecord {
            component: NameOrTag::Tag(3),
            method: NameOrTag::Tag(1),
            id: Some(json!(1)),
            ..Default::default()
        })
        .unwrap();
        writer.write_all(&cbor_bytes).await.unwrap();
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap();
        drop(writer);
        if n == 0 {
            assert!(server_task.await.unwrap().is_err());
        } else {
            let v2: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            assert!(v2.get("error").is_some(), "{v2:?}");
            server_task.await.unwrap().unwrap();
        }
    }

    #[test]
    fn test_rejects_incoming_flat_json_and_text() {
        let (_, flat_err) =
            parse_jsonrpc_control_line(r#"{"method":"status","name":"x","id":"req-id"}"#);
        assert_eq!(flat_err.unwrap_err(), "JSON requests must use JSON-RPC 2.0");

        let (_, text_err) = parse_jsonrpc_control_line("status name=x");
        assert_eq!(text_err.unwrap_err(), "JSON requests must use JSON-RPC 2.0");
    }

    #[test]
    fn test_parse_incoming_jsonrpc() {
        let trimmed = r#"{"jsonrpc":"2.0","method":"status","params":{"name":"x"},"id":100}"#;
        let (format, parsed) = parse_jsonrpc_control_line(trimmed);
        assert!(matches!(
            format,
            mesh::jsonl::ProtocolFormat::JsonRpc { id: Some(serde_json::Value::Number(ref n)) } if n.as_i64() == Some(100)
        ));
        match parsed.unwrap() {
            ControlRequest::Core(Request::Status { name }) => {
                assert_eq!(name, Some("x".to_string()))
            }
            other => panic!("Expected Core(Status), got {other:?}"),
        }
    }

    #[test]
    fn test_format_response_jsonrpc() {
        let response = Response::ok_with_data(serde_json::json!({"pid": 42}));
        let format = mesh::jsonl::ProtocolFormat::JsonRpc {
            id: Some(serde_json::json!(100)),
        };
        let formatted = mesh::jsonl::format_response(response, &format).unwrap();
        let val: serde_json::Value = serde_json::from_str(&formatted).unwrap();
        assert_eq!(val["jsonrpc"], "2.0");
        assert_eq!(val["result"]["pid"], 42);
        assert_eq!(val["id"], 100);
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

        let argv_record = CONTROL_CATALOG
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

        let comma_record = CONTROL_CATALOG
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
    fn parse_jsonrpc_control_line_handles_pivot_and_rejects_text() {
        assert!(matches!(
            parse_jsonrpc_control_line(r#"{"jsonrpc":"2.0","id":1,"method":"status"}"#).1,
            Ok(ControlRequest::Core(Request::Status { name: None }))
        ));
        assert!(parse_jsonrpc_control_line("status name=x").1.is_err());
        assert!(parse_jsonrpc_control_line("pivot args=a,b").1.is_err());

        let (fmt, res) = parse_jsonrpc_control_line(
            r#"{"jsonrpc":"2.0","id":5,"method":"mesh-init.pivot","params":{"command":"/sbin/init","args":["--unit=multi-user.target"],"env":{"A":"1"},"stop_services":false}}"#,
        );
        assert!(matches!(
            fmt,
            mesh::jsonl::ProtocolFormat::JsonRpc { id: Some(ref id) } if id == &json!(5)
        ));
        let req = match res.unwrap() {
            ControlRequest::Pivot(req) => req,
            other => panic!("expected Pivot, got {other:?}"),
        };
        assert_eq!(req.command.as_deref(), Some("/sbin/init"));
        assert_eq!(req.args, Some(vec!["--unit=multi-user.target".to_string()]));
        assert_eq!(req.env.get("A").map(String::as_str), Some("1"));
        assert_eq!(req.stop_services, Some(false));

        let (fmt2, res2) =
            parse_jsonrpc_control_line(r#"{"jsonrpc":"2.0","id":6,"method":"pivot","params":{}}"#);
        assert!(matches!(
            fmt2,
            mesh::jsonl::ProtocolFormat::JsonRpc { id: Some(ref id) } if id == &json!(6)
        ));
        match res2.unwrap() {
            ControlRequest::Pivot(req) => assert!(req.command.is_none()),
            other => panic!("expected Pivot, got {other:?}"),
        }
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

    #[tokio::test]
    async fn seqpacket_control_dispatches_common_mesh_and_trace_rpcs() {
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
        let tools = tools_resp.result.unwrap()["1"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(serde_json::Value::as_str))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(tools.iter().any(|name| name == "mesh-init.status"));
        assert!(tools.iter().any(|name| name == "mesh-init.freeze_cgroup"));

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
    }

    #[tokio::test]
    async fn jsonrpc_control_dispatches_common_mesh_and_trace_rpcs() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new(crate::daemon::DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: dir.path().join("mesh.sock").display().to_string(),
        });
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let server_task = tokio::spawn(handle_connection(server, daemon.clone(), uid, gid));

        let (reader, mut writer) = client.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        for (id, method) in [
            (71, "mesh.initialize"),
            (72, "mesh.tools"),
            (73, "trace.get_level"),
        ] {
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": {}
            });
            writer
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            writer.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(resp["jsonrpc"], "2.0");
            assert_eq!(resp["id"], id);
            assert!(resp.get("result").is_some(), "{resp:?}");
            if method == "mesh.tools" {
                let names = resp["result"]["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|t| t.get("name").and_then(serde_json::Value::as_str))
                    .collect::<Vec<_>>();
                assert!(names.contains(&"mesh-init.status"));
                assert!(names.contains(&"mesh-init.freeze_cgroup"));
            } else if method == "mesh.initialize" {
                assert_eq!(resp["result"]["name"], "mesh-init");
            } else if method == "trace.get_level" {
                assert!(resp["result"]["level"].is_string());
            }
        }
        drop(writer);
        server_task.await.unwrap().unwrap();

        let (unauth_client, unauth_server) = tokio::net::UnixStream::pair().unwrap();
        let unauth_task = tokio::spawn(handle_connection(unauth_server, daemon, 65534, 65534));
        let (unauth_reader, mut unauth_writer) = unauth_client.into_split();
        let mut unauth_reader = BufReader::new(unauth_reader);
        unauth_writer
            .write_all(
                br#"{"jsonrpc":"2.0","id":74,"method":"trace.set_level","params":{"level":"debug"}}"#,
            )
            .await
            .unwrap();
        unauth_writer.write_all(b"\n").await.unwrap();
        unauth_writer.flush().await.unwrap();
        line.clear();
        unauth_reader.read_line(&mut line).await.unwrap();
        let err_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(err_resp["id"], 74);
        assert!(
            err_resp["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("permission denied"),
            "{err_resp:?}"
        );
        drop(unauth_writer);
        unauth_task.await.unwrap().unwrap();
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
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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

        // 2. JSON-RPC stream path also denies Shutdown before acknowledging.
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let json_daemon = daemon.clone();
        let json_task = tokio::spawn(handle_connection(server, json_daemon, uid, gid));
        let (reader, mut writer) = client.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        writer
            .write_all(br#"{"jsonrpc":"2.0","id":92,"method":"mesh-init.shutdown","params":{}}"#)
            .await
            .unwrap();
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();
        reader.read_line(&mut line).await.unwrap();
        let json_reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(json_reply["id"], 92);
        assert!(
            json_reply["error"]["message"]
                .as_str()
                .is_some_and(|e| e.contains("shutdown blocked by policy")),
            "{json_reply:?}"
        );

        // Connection remained open and daemon did not start shutting down.
        line.clear();
        writer
            .write_all(br#"{"jsonrpc":"2.0","id":93,"method":"status","params":{}}"#)
            .await
            .unwrap();
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();
        reader.read_line(&mut line).await.unwrap();
        let status_reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(status_reply["id"], 93);
        assert!(status_reply.get("result").is_some(), "{status_reply:?}");

        drop(writer);
        drop(reader);
        json_task.await.unwrap().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert!(!*daemon.shutdown_tx.borrow());
    }

    #[tokio::test]
    async fn socket_pivot_in_vm_mode_rejects_before_scheduling_or_shutdown() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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

        // 1. SEQPACKET Tagged-CBOR pivot request is rejected in VM mode.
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
                    method: NameOrTag::Tag(18),
                    id: Some(json!(94)),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        let (seq_reply, _) = seq_client.recv_cbor_record().await.unwrap().unwrap();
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

        // 2. JSON-RPC pivot request is also rejected without shutting down.
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let json_daemon = daemon.clone();
        let json_task = tokio::spawn(handle_connection(server, json_daemon, uid, gid));
        let (reader, mut writer) = client.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        writer
            .write_all(br#"{"jsonrpc":"2.0","id":95,"method":"mesh-init.pivot","params":{}}"#)
            .await
            .unwrap();
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();
        reader.read_line(&mut line).await.unwrap();
        let json_reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(json_reply["id"], 95);
        assert!(
            json_reply["error"]["message"]
                .as_str()
                .is_some_and(|e| e.contains("VM mode")),
            "{json_reply:?}"
        );
        drop(writer);
        drop(reader);
        json_task.await.unwrap().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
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
}
