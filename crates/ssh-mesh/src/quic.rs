//! QUIC-over-UDP listener (`quic-mux`/`quic-link` and `0x444d_0002` CBOR datagrams),
//! outbound QUIC routing, and UDP socket activation for `ssh-mesh`.

use std::collections::HashSet;
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde_json::Value;
use tracing::{debug, error, info, warn};

use crate::{
    MeshNode,
    mesh_rest::{MeshService, dispatch},
    router::{Address, Caller, Destination, Endpoint, Ingress, StreamRequest},
};
use mesh::{
    client::{MeshClient, MeshStream, MeshTarget, call_record},
    route::Route,
    rpc::{RpcEncoding, call_seqpacket_record, call_stream},
    server::{activated_listener_fds, activated_listener_names},
    tagged::{NameOrTag, RecordKind, TaggedCatalog, TaggedRecord},
    wire::TaggedRecordHandler,
};
use quic_link::AssocCryptoConfig;
use quic_link::mux::{QuicUdpClient, QuicUdpListener};

/// Version word for `0x444d_0002` tagged-CBOR long-header datagrams.
///
/// Kept intentionally (encryption planned separately) because on ESP32 these direct datagrams
/// have lower overhead and are simpler than QUIC datagrams inside a framed QUIC payload.
pub const VERSION_CBOR_DGRAM: u32 = 0x444d_0002;

static TAKEN_UDP_FDS: OnceLock<Mutex<HashSet<i32>>> = OnceLock::new();

fn taken_udp_fds() -> &'static Mutex<HashSet<i32>> {
    TAKEN_UDP_FDS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn mark_udp_fd_taken(fd: i32) {
    if let Ok(mut taken) = taken_udp_fds().lock() {
        taken.insert(fd);
    }
}

fn set_cloexec(fd: i32) {
    // SAFETY: fd is a valid open descriptor; F_GETFD/F_SETFD cannot cause UB on valid fds.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
        // SAFETY: as above.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    }
}

fn is_udp_socket_fd(fd: i32) -> std::io::Result<bool> {
    let mut socket_type: libc::c_int = 0;
    let mut socket_type_len = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    // SAFETY: socket_type points to writable storage of socket_type_len bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut libc::c_int).cast(),
            &mut socket_type_len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if socket_type != libc::SOCK_DGRAM {
        return Ok(false);
    }
    // SAFETY: sockaddr_storage is POD zero-initialized before getsockname populates it.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut addr_len = std::mem::size_of_val(&addr) as libc::socklen_t;
    // SAFETY: addr points to writable storage of addr_len bytes.
    let rc = unsafe {
        libc::getsockname(
            fd,
            (&mut addr as *mut libc::sockaddr_storage).cast(),
            &mut addr_len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let family = addr.ss_family as libc::c_int;
    Ok(family == libc::AF_INET || family == libc::AF_INET6)
}

fn adopt_activated_udp_fd(fd: i32, name: Option<&str>) -> Result<std::net::UdpSocket> {
    mark_udp_fd_taken(fd);
    match name {
        Some(name) => info!("Using activated UDP socket FD {} ({})", fd, name),
        None => info!("Using activated UDP socket FD {}", fd),
    }
    // SAFETY: caller verified via is_udp_socket_fd that fd is an open AF_INET/AF_INET6 SOCK_DGRAM socket.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    socket.set_nonblocking(true)?;
    set_cloexec(socket.as_raw_fd());
    Ok(socket)
}

/// Take the first activated UDP datagram socket from `LISTEN_FDS`, if present.
pub fn take_activated_udp_socket() -> Result<Option<std::net::UdpSocket>> {
    let fds = activated_listener_fds().map_err(|e| anyhow::anyhow!("{e}"))?;
    for fd in fds {
        if taken_udp_fds()
            .lock()
            .map(|taken| taken.contains(&fd))
            .unwrap_or(false)
        {
            continue;
        }
        match is_udp_socket_fd(fd) {
            Ok(true) => return Ok(Some(adopt_activated_udp_fd(fd, None)?)),
            Ok(false) => debug!(fd, "skipping non-UDP activated fd"),
            Err(e) => debug!(fd, error = %e, "skipping unusable activated fd"),
        }
    }
    Ok(None)
}

/// Take an activated UDP datagram socket matching `name` in `LISTEN_FDNAMES`.
pub fn take_activated_udp_socket_by_name(name: &str) -> Result<Option<std::net::UdpSocket>> {
    let names = activated_listener_names();
    if names.is_empty() {
        return Ok(None);
    }
    let fds = activated_listener_fds().map_err(|e| anyhow::anyhow!("{e}"))?;
    for (idx, fd_name) in names.iter().enumerate() {
        if fd_name != name {
            continue;
        }
        let Some(&fd) = fds.get(idx) else {
            continue;
        };
        if taken_udp_fds()
            .lock()
            .map(|taken| taken.contains(&fd))
            .unwrap_or(false)
        {
            continue;
        }
        match is_udp_socket_fd(fd) {
            Ok(true) => return Ok(Some(adopt_activated_udp_fd(fd, Some(name))?)),
            Ok(false) => debug!(fd, name, "skipping non-UDP named activated fd"),
            Err(e) => debug!(fd, name, error = %e, "skipping unusable named activated fd"),
        }
    }
    Ok(None)
}

/// Extract a QUIC-over-UDP destination (`quic://...` or `udp://...`) from a `to` value.
pub fn quic_destination(to: &Value) -> Option<String> {
    let raw = to.as_str()?.trim();
    let rest = raw
        .strip_prefix("quic://")
        .or_else(|| raw.strip_prefix("udp://"))?;
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    Some(rest.to_owned())
}

/// Route `quic://` and `udp://` destinations to [`QuicUdpRouteClient`].
pub struct QuicUdpRoute;

impl Route for QuicUdpRoute {
    fn accepts(&self, to: &Value) -> bool {
        quic_destination(to).is_some()
    }

    fn client(&self) -> Arc<dyn MeshClient> {
        Arc::new(QuicUdpRouteClient)
    }
}

/// [`MeshClient`] opening `quic-mux` over `quic-link` UDP streams to a target
/// addressed as `quic://...` or `udp://...` (or bare `host:port`).
pub struct QuicUdpRouteClient;

#[async_trait]
impl MeshClient for QuicUdpRouteClient {
    async fn open_stream(&self, target: &MeshTarget) -> Result<Box<dyn MeshStream>> {
        let raw = target.path.clone().unwrap_or_else(|| target.node.clone());
        let addr = quic_destination(&Value::String(raw.clone())).unwrap_or(raw);
        let (client, _acceptor) = QuicUdpClient::connect(&addr)
            .await
            .with_context(|| format!("connect QUIC UDP peer {addr:?}"))?;
        let stream = client
            .open_owned_stream()
            .await
            .with_context(|| format!("open QUIC mux stream to {addr:?}"))?;
        Ok(Box::new(stream))
    }
}

/// Execute one RPC exchange over a `quic-mux` stream on top of `quic-link` UDP.
pub async fn call_quic_stream(
    addr: &str,
    record: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    encoding: &RpcEncoding,
) -> Result<Option<TaggedRecord>> {
    let (client, _acceptor) = QuicUdpClient::connect(addr)
        .await
        .with_context(|| format!("connect QUIC UDP peer {addr:?}"))?;
    let stream = client
        .open_owned_stream()
        .await
        .with_context(|| format!("open QUIC mux stream to {addr:?}"))?;
    call_stream(stream, record, catalog, encoding).await
}

/// Execute one `0x444d_0002` tagged-CBOR datagram RPC over UDP.
pub async fn call_cbor_datagram(
    addr: &str,
    record: &TaggedRecord,
    timeout: Duration,
) -> Result<Option<TaggedRecord>> {
    let wire = mesh::cbor::encode_record(record)?;
    if matches!(record.kind()?, RecordKind::Message) {
        quic_link::send_version_datagram(addr, VERSION_CBOR_DGRAM, &wire)
            .await
            .with_context(|| format!("send CBOR datagram to {addr:?}"))?;
        return Ok(None);
    }
    let want_id = record.id.clone();
    let mut decoded_reply: Option<TaggedRecord> = None;
    let _ = quic_link::exchange_version_datagram(
        addr,
        VERSION_CBOR_DGRAM,
        &wire,
        timeout,
        |payload| {
            let Ok(candidate) = mesh::cbor::decode_record(payload) else {
                return false;
            };
            if want_id.is_none() || candidate.id == want_id {
                decoded_reply = Some(candidate);
                true
            } else {
                false
            }
        },
    )
    .await
    .with_context(|| format!("exchange CBOR datagram with {addr:?}"))?;
    Ok(decoded_reply)
}

/// [`TaggedRecordHandler`] backed by a [`MeshNode`]'s service registry and router.
pub struct QuicNodeHandler {
    node: MeshNode,
    caller: Option<mesh::auth::PeerIdentity>,
}

impl QuicNodeHandler {
    pub fn new(node: MeshNode) -> Self {
        Self { node, caller: None }
    }

    pub fn with_caller(mut self, caller: Option<mesh::auth::PeerIdentity>) -> Self {
        self.caller = caller;
        self
    }

    fn resolve_service(&self, component: &NameOrTag) -> Option<(String, MeshService)> {
        match component {
            NameOrTag::Name(name) if !name.is_empty() => self
                .node
                .mesh_services
                .service(name)
                .ok()
                .map(|svc| (name.clone(), svc)),
            NameOrTag::Tag(tag) => self.node.mesh_services.find_service_by_component_tag(*tag),
            _ => None,
        }
    }

    async fn dispatch_local(&self, mut record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        if let Some(caller) = &self.caller {
            record.from = Some(caller.clone());
        }
        if is_probe_start_record(&record) {
            return Ok(handle_probe_start(&self.node, &record).await);
        }
        if let Some(reply) = handle_files_record(&self.node, &record).await? {
            return Ok(Some(reply));
        }
        if let Some(reply) = handle_discovery_record(&self.node, &record).await? {
            return Ok(Some(reply));
        }
        if let Some(reply) = handle_peers_record(&self.node, &record).await? {
            return Ok(Some(reply));
        }
        if let Some((_name, service)) = self.resolve_service(&record.component) {
            return dispatch(&service, record).await;
        }
        let (candidates, catalog) = resolve_local_candidates(&record)?;
        let mut found = None;
        for candidate in &candidates {
            if let Ok(service) = self.node.mesh_services.service(candidate) {
                return dispatch(&service, record).await;
            }
            match self
                .node
                .router
                .locator
                .locate(&Address::new(None, candidate))
                .await
            {
                Ok(Some(endpoint)) => {
                    found = Some((candidate.clone(), endpoint));
                    break;
                }
                Ok(None) => {}
                Err(err) if candidates.len() == 1 => return Err(err),
                Err(err) => debug!(component = %candidate, error = %err, "locate failed"),
            }
        }
        if found.is_none()
            && let Some(activator) = &self.node.router.activator
        {
            let caller = Caller {
                identity: self
                    .caller
                    .as_ref()
                    .and_then(|peer| peer.email.clone().or_else(|| peer.id.clone())),
                ingress: Ingress::Uds,
                local: true,
            };
            for candidate in &candidates {
                let addr = Address::new(None, candidate);
                match activator.activate(&addr, &caller).await {
                    Ok(()) => {
                        if let Some(endpoint) = self.node.router.locator.locate(&addr).await? {
                            found = Some((candidate.clone(), endpoint));
                            break;
                        }
                    }
                    Err(err) => {
                        debug!(component = %candidate, error = %err, "local component activation failed");
                    }
                }
            }
        }
        let (component, endpoint) = found.with_context(|| {
            format!("unknown mesh component {:?}", candidates.join(" / "))
        })?;
        let wire_record = || {
            catalog
                .as_deref()
                .map(|c| c.prepare_cbor_record(&record))
                .unwrap_or_else(|| record.clone())
        };
        match endpoint {
            Endpoint::InProcess(handler) => handler.handle_record(record).await,
            Endpoint::Seqpacket(path) => call_seqpacket_record(&path, &wire_record()).await,
            Endpoint::UdsStream(path) => {
                let mut fval_os = path.clone().into_os_string();
                fval_os.push(".fval");
                let fval_path = std::path::PathBuf::from(fval_os);
                if fval_path.exists() {
                    match mesh::seqpacket::UnixSeqpacket::connect(&fval_path).await {
                        Ok(socket) => {
                            return exchange_seqpacket_connected(socket, &wire_record()).await;
                        }
                        Err(err) => {
                            debug!(
                                path = %fval_path.display(),
                                error = %err,
                                "seqpacket endpoint unavailable; falling back to stream socket"
                            );
                        }
                    }
                }
                let detected = mesh::rpc::RpcEndpoint::detect_unix(&path);
                let timeout = Duration::from_millis(record.timeout.unwrap_or(9_000));
                mesh::rpc::RpcRegistry::default()
                    .call(&detected, &record, catalog.as_deref(), timeout)
                    .await
            }
            Endpoint::Forward(client) => {
                let mut forwarded = record;
                forwarded.to = Some(Value::String(component));
                call_record(client.as_ref(), forwarded).await.map(Some)
            }
        }
    }
}

fn resolve_local_candidates(
    record: &TaggedRecord,
) -> Result<(Vec<String>, Option<Arc<TaggedCatalog>>)> {
    let resolver = mesh::catalog::service_catalog_resolver();
    match &record.component {
        NameOrTag::Tag(tag) => {
            let resolved = resolver
                .resolve_by_component_id(*tag)
                .transpose()
                .map_err(|err| anyhow!("failed to load schema for component @{tag}: {err:#}"))?
                .ok_or_else(|| {
                    anyhow!("no registered service or installed schema for component @{tag}")
                })?;
            let declared_component = resolved
                .schema
                .as_ref()
                .and_then(|schema| {
                    schema
                        .components
                        .iter()
                        .find(|c| c.index == Some(*tag))
                        .map(|c| c.name.clone())
                })
                .or_else(|| {
                    resolved.api.as_ref().and_then(|api| {
                        api.get("components")
                            .and_then(Value::as_array)
                            .and_then(|comps| {
                                comps.iter().find_map(|c| {
                                    (c.get("index").and_then(Value::as_u64)
                                        == Some(u64::from(*tag)))
                                    .then(|| c.get("name").and_then(Value::as_str))
                                    .flatten()
                                    .map(str::to_owned)
                                })
                            })
                    })
                })
                .or_else(|| {
                    resolved.catalog.method_names().find_map(|method_name| {
                        let method = resolved.catalog.method(method_name)?;
                        (method.component == NameOrTag::Tag(*tag))
                            .then(|| method_name.split_once('.').map(|(c, _)| c.to_owned()))
                            .flatten()
                    })
                })
                .unwrap_or_else(|| resolved.component.clone());
            let mut candidates = Vec::new();
            if !declared_component.is_empty() {
                candidates.push(declared_component);
            }
            if !resolved.component.is_empty()
                && !candidates.iter().any(|c| c == &resolved.component)
            {
                candidates.push(resolved.component.clone());
            }
            anyhow::ensure!(
                !candidates.is_empty(),
                "schema for component @{tag} declared no component name"
            );
            Ok((candidates, Some(resolved.catalog.clone())))
        }
        NameOrTag::Name(name) if !name.is_empty() => {
            let resolved = resolver
                .resolve(name)
                .transpose()
                .ok()
                .flatten()
                .or_else(|| match &record.method {
                    NameOrTag::Name(method) if !method.is_empty() => resolver
                        .resolve_method(&format!("{name}.{method}"))
                        .transpose()
                        .ok()
                        .flatten(),
                    _ => None,
                });
            let mut candidates = vec![name.clone()];
            if let Some(resolved) = &resolved
                && !resolved.component.is_empty()
                && !candidates.iter().any(|c| c == &resolved.component)
            {
                candidates.push(resolved.component.clone());
            }
            Ok((candidates, resolved.map(|r| r.catalog.clone())))
        }
        other => bail!("no registered service for component {other:?}"),
    }
}

async fn exchange_seqpacket_connected(
    socket: mesh::seqpacket::UnixSeqpacket,
    record: &TaggedRecord,
) -> Result<Option<TaggedRecord>> {
    let one_way = matches!(record.kind()?, RecordKind::Message);
    socket.send_cbor_record(record, &[]).await?;
    if one_way {
        return Ok(None);
    }
    let Some((reply, fds)) = socket.recv_cbor_record().await? else {
        bail!("seqpacket endpoint closed without a response");
    };
    anyhow::ensure!(fds.is_empty(), "unexpected file descriptors in RPC reply");
    Ok(Some(reply))
}

fn default_qmux_tcp_target(target: &str) -> String {
    if target.parse::<std::net::SocketAddr>().is_ok() {
        return target.to_owned();
    }
    if target.parse::<std::net::Ipv6Addr>().is_ok() {
        return format!("[{target}]:{}", mesh::rpc::DEFAULT_QMUX_TCP_PORT);
    }
    if target.starts_with('[') {
        if target.contains("]:") {
            return target.to_owned();
        }
        return format!("{target}:{}", mesh::rpc::DEFAULT_QMUX_TCP_PORT);
    }
    if target.contains(':') {
        return target.to_owned();
    }
    format!("{target}:{}", mesh::rpc::DEFAULT_QMUX_TCP_PORT)
}

fn parse_server_list(record: &TaggedRecord) -> Option<Vec<String>> {
    let val = record
        .env
        .get(&NameOrTag::Name("servers".to_owned()))
        .or_else(|| record.env.get(&NameOrTag::Name("server".to_owned())))?;
    if let Some(s) = val.as_str() {
        let items: Vec<String> = s
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect();
        return (!items.is_empty()).then_some(items);
    }
    if let Some(arr) = val.as_array() {
        let items: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .collect();
        return (!items.is_empty()).then_some(items);
    }
    None
}

fn is_files_component(component: &NameOrTag) -> bool {
    match component {
        NameOrTag::Name(c) => c == "files",
        NameOrTag::Tag(t) => u64::from(*t) == crate::files::FILES_COMPONENT,
    }
}

fn files_method_name(method: &NameOrTag) -> Option<&str> {
    match method {
        NameOrTag::Name(name) => {
            let trimmed = name.strip_prefix("file.").unwrap_or(name.as_str());
            match trimmed {
                "stat" | "read" | "write" | "remove" | "list" | "sync" | "get" | "put" => {
                    Some(trimmed)
                }
                _ => None,
            }
        }
        NameOrTag::Tag(t) => match u64::from(*t) {
            crate::files::METHOD_STAT => Some("stat"),
            crate::files::METHOD_READ => Some("read"),
            crate::files::METHOD_WRITE => Some("write"),
            crate::files::METHOD_REMOVE => Some("remove"),
            crate::files::METHOD_LIST => Some("list"),
            crate::files::METHOD_SYNC => Some("sync"),
            crate::files::METHOD_GET => Some("get"),
            crate::files::METHOD_PUT => Some("put"),
            _ => None,
        },
    }
}

fn files_name_arg(record: &TaggedRecord) -> Result<String> {
    if let Some(val) = probe_field(record, 1, "name") {
        if let Some(s) = val.as_str() {
            if let Some(hex) = s.strip_prefix("hex:") {
                if let Some(bytes) = crate::files::decode_bytes_value(&serde_json::json!(format!("hex:{hex}")))
                    && let Ok(text) = String::from_utf8(bytes)
                {
                    return Ok(text.trim_end_matches('\0').to_owned());
                }
            }
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_owned());
            }
        }
    }
    if let Some(s) = record
        .params
        .first()
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(s.to_owned());
    }
    anyhow::bail!("files request requires `name`")
}

fn files_error_reply(req_id: Value, err: crate::files::FileError) -> TaggedRecord {
    mesh::wire::response_error(
        req_id,
        serde_json::json!({ "code": err.code, "error": err.message }),
    )
}

async fn handle_files_record(
    node: &MeshNode,
    record: &TaggedRecord,
) -> Result<Option<TaggedRecord>> {
    if !is_files_component(&record.component) {
        return Ok(None);
    }
    let Some(method) = files_method_name(&record.method) else {
        return Ok(None);
    };
    let req_id = record.id.clone().unwrap_or_else(|| serde_json::json!(1));
    let namespace = probe_u64(record, 16, "namespace")?
        .map(u8::try_from)
        .transpose()
        .context("invalid namespace")?
        .unwrap_or(crate::files::NS_DISK);

    let data = match method {
        "stat" => {
            let name = files_name_arg(record)?;
            match node.files.stat(namespace, &name) {
                Ok(meta) => meta.to_json(),
                Err(err) => return Ok(Some(files_error_reply(req_id, err))),
            }
        }
        "get" => {
            let name = files_name_arg(record)?;
            let expect = probe_u64(record, 5, "expect")?
                .map(u32::try_from)
                .transpose()
                .context("invalid expect")?;
            let offset = probe_u64(record, 6, "offset")?.unwrap_or(0);
            let len = probe_u64(record, 7, "len")?
                .map(|v| (v as usize).min(crate::files::DEFAULT_HOST_INLINE_MAX))
                .unwrap_or(crate::files::DEFAULT_HOST_INLINE_MAX);
            match node.files.get(namespace, &name, expect, offset, Some(len)) {
                Ok(read) => serde_json::json!({
                    "name": read.meta.name,
                    "version": read.meta.version,
                    "total_size": read.meta.size,
                    "kind": read.meta.kind,
                    "cache": read.meta.cache,
                    "offset": read.offset,
                    "mtime_ms": read.meta.mtime_ms,
                    "sha256": read.meta.sha256,
                    "origin": read.meta.origin,
                    "data": format!("hex:{}", crate::files::hex_encode(&read.data)),
                }),
                Err(err) => return Ok(Some(files_error_reply(req_id, err))),
            }
        }
        "put" => {
            let name = files_name_arg(record)?;
            let payload = probe_field(record, 13, "data")
                .and_then(crate::files::decode_bytes_value)
                .context("files.put requires `data`")?;
            let kind = probe_u64(record, 3, "kind")?
                .map(u32::try_from)
                .transpose()
                .context("invalid kind")?;
            let cache = probe_bool(record, 4, "cache")?;
            let expect = probe_u64(record, 5, "expect")?
                .map(u32::try_from)
                .transpose()
                .context("invalid expect")?;
            let version = probe_u64(record, 9, "version")?
                .map(u32::try_from)
                .transpose()
                .context("invalid version")?;
            let origin = probe_str(record, 19, "origin").map(str::to_owned);
            let mtime_ms = probe_u64(record, 20, "mtime_ms")?;
            match node.files.put(
                namespace,
                &name,
                &payload,
                crate::files::PutOptions {
                    kind,
                    cache,
                    expect,
                    version,
                    origin,
                    mtime_ms,
                },
            ) {
                Ok(meta) => {
                    if namespace == crate::files::NS_DISK && meta.name.starts_with("discovery/") {
                        let _ = node.discovery.reload_from_disk();
                    }
                    meta.to_json()
                }
                Err(err) => return Ok(Some(files_error_reply(req_id, err))),
            }
        }
        "remove" => {
            let name = files_name_arg(record)?;
            let expect = probe_u64(record, 5, "expect")?
                .map(u32::try_from)
                .transpose()
                .context("invalid expect")?;
            match node.files.remove(namespace, &name, expect) {
                Ok(()) => {
                    if namespace == crate::files::NS_DISK && name.starts_with("discovery/") {
                        let _ = node.discovery.reload_from_disk();
                    }
                    serde_json::json!({})
                }
                Err(err) => return Ok(Some(files_error_reply(req_id, err))),
            }
        }
        "list" => {
            let after = probe_str(record, 1, "after");
            let max = probe_u64(record, 2, "max")?
                .map(|v| v as usize)
                .unwrap_or(crate::files::DEFAULT_LIST_MAX);
            let prefix = probe_str(record, 17, "prefix");
            let since_ms = probe_u64(record, 18, "since_ms")?;
            let exclude_origin = probe_str(record, 19, "exclude_origin");
            match node
                .files
                .list(namespace, prefix, after, max, since_ms, exclude_origin)
            {
                Ok(page) => serde_json::json!({
                    "entries": page.entries.iter().map(crate::files::FileMeta::to_json).collect::<Vec<_>>(),
                    "more": page.more,
                    "cursor_ms": page.cursor_ms,
                }),
                Err(err) => return Ok(Some(files_error_reply(req_id, err))),
            }
        }
        "sync" => {
            let servers = parse_server_list(record);
            let direction_raw = probe_str(record, 15, "direction");
            if servers.is_none() && direction_raw.is_none() {
                match node.files.refresh_disk() {
                    Ok(changed) => {
                        let _ = node.discovery.reload_from_disk();
                        serde_json::json!({ "refreshed": changed })
                    }
                    Err(err) => return Ok(Some(files_error_reply(req_id, err))),
                }
            } else {
                let servers = servers.unwrap_or_else(|| {
                    crate::discovery::resolve_discovery_servers(node.discovery.config())
                });
                let direction = match direction_raw {
                    Some(raw) => crate::files::SyncDirection::parse(raw)?,
                    None => crate::files::SyncDirection::Pull,
                };
                let prefix = probe_str(record, 17, "prefix").map(str::to_owned);
                let since_ms = probe_u64(record, 18, "since_ms")?;
                let report = crate::files::run_files_sync(
                    node,
                    crate::files::FilesSyncRequest {
                        servers,
                        namespace,
                        prefix,
                        direction,
                        since_ms,
                    },
                )
                .await;
                serde_json::to_value(report)?
            }
        }
        "read" | "write" => {
            return Ok(Some(mesh::wire::response_error(
                req_id,
                serde_json::json!({ "error": format!("files.{method} requires a bidirectional stream") }),
            )));
        }
        _ => return Ok(None),
    };
    Ok(Some(mesh::wire::response_ok(req_id, data)))
}

async fn try_serve_files_stream<S>(
    node: &MeshNode,
    record: &TaggedRecord,
    stream: &mut S,
) -> Result<bool>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if !is_files_component(&record.component) || record.to.is_some() {
        return Ok(false);
    }
    let Some(method) = files_method_name(&record.method) else {
        return Ok(false);
    };
    if method != "read" && method != "write" {
        return Ok(false);
    }
    let req_id = record.id.clone().unwrap_or_else(|| serde_json::json!(1));
    let namespace = probe_u64(record, 16, "namespace")?
        .map(u8::try_from)
        .transpose()
        .context("invalid namespace")?
        .unwrap_or(crate::files::NS_DISK);

    match method {
        "read" => {
            let name = files_name_arg(record)?;
            let expect = probe_u64(record, 5, "expect")?
                .map(u32::try_from)
                .transpose()
                .context("invalid expect")?;
            let offset = probe_u64(record, 6, "offset")?.unwrap_or(0);
            let len = probe_u64(record, 7, "len")?.map(|v| v as usize);
            match node.files.get(namespace, &name, expect, offset, len) {
                Ok(read) => {
                    let hdr = mesh::wire::response_ok(
                        req_id,
                        serde_json::json!({
                            "name": read.meta.name,
                            "version": read.meta.version,
                            "total_size": read.meta.size,
                            "kind": read.meta.kind,
                            "cache": read.meta.cache,
                            "body_size": read.data.len(),
                            "offset": read.offset,
                            "mtime_ms": read.meta.mtime_ms,
                            "sha256": read.meta.sha256,
                            "origin": read.meta.origin,
                        }),
                    );
                    mesh::wire::write_cbor_record(stream, &hdr).await?;
                    tokio::io::AsyncWriteExt::write_all(stream, &read.data).await?;
                    tokio::io::AsyncWriteExt::shutdown(stream).await?;
                }
                Err(err) => {
                    mesh::wire::write_cbor_record(stream, &files_error_reply(req_id, err)).await?;
                    tokio::io::AsyncWriteExt::shutdown(stream).await?;
                }
            }
            Ok(true)
        }
        "write" => {
            let name = files_name_arg(record)?;
            let declared_size = probe_u64(record, 2, "size")?;
            let kind = probe_u64(record, 3, "kind")?
                .map(u32::try_from)
                .transpose()
                .context("invalid kind")?;
            let cache = probe_bool(record, 4, "cache")?;
            let expect = probe_u64(record, 5, "expect")?
                .map(u32::try_from)
                .transpose()
                .context("invalid expect")?;
            let version = probe_u64(record, 9, "version")?
                .map(u32::try_from)
                .transpose()
                .context("invalid version")?;
            let origin = probe_str(record, 19, "origin").map(str::to_owned);
            let mtime_ms = probe_u64(record, 20, "mtime_ms")?;

            let mut body = Vec::new();
            if let Some(size) = declared_size {
                body.resize(size as usize, 0);
                tokio::io::AsyncReadExt::read_exact(stream, &mut body).await?;
            } else {
                tokio::io::AsyncReadExt::read_to_end(stream, &mut body).await?;
            }

            let reply = match node.files.put(
                namespace,
                &name,
                &body,
                crate::files::PutOptions {
                    kind,
                    cache,
                    expect,
                    version,
                    origin,
                    mtime_ms,
                },
            ) {
                Ok(meta) => {
                    if namespace == crate::files::NS_DISK && meta.name.starts_with("discovery/") {
                        let _ = node.discovery.reload_from_disk();
                    }
                    mesh::wire::response_ok(req_id, meta.to_json())
                }
                Err(err) => files_error_reply(req_id, err),
            };
            mesh::wire::write_cbor_record(stream, &reply).await?;
            tokio::io::AsyncWriteExt::shutdown(stream).await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

async fn handle_discovery_record(
    node: &MeshNode,
    record: &TaggedRecord,
) -> Result<Option<TaggedRecord>> {
    let is_disc = match &record.component {
        NameOrTag::Name(c) => c == "discovery",
        NameOrTag::Tag(t) => u64::from(*t) == crate::discovery::DISCOVERY_COMPONENT,
    };
    if !is_disc {
        return Ok(None);
    }
    let req_id = record.id.clone().unwrap_or_else(|| serde_json::json!(1));
    let method = match &record.method {
        NameOrTag::Name(name) => name.as_str(),
        NameOrTag::Tag(t) if u64::from(*t) == crate::discovery::DISCOVERY_NODES_METHOD => "nodes",
        NameOrTag::Tag(t) if u64::from(*t) == crate::discovery::DISCOVERY_ACTIVE_METHOD => "active",
        NameOrTag::Tag(_) => return Ok(None),
    };
    let duration_ms = probe_u64(record, 1, "duration_ms")?
        .map(u32::try_from)
        .transpose()
        .context("invalid duration_ms")?;
    let retained = probe_bool(record, 2, "retained")?.unwrap_or(true);
    let active = probe_bool(record, 3, "active")?;
    let since_ms = probe_u64(record, 4, "since_ms")?;
    let servers = parse_server_list(record);

    let data = match method {
        "status" => node.discovery.status_json(),
        "scan" | "active" => {
            let medium = probe_str(record, 5, "medium").map(str::to_owned);
            let to = probe_str(record, 6, "to").map(str::to_owned);
            let target = probe_str(record, 7, "target")
                .or_else(|| probe_str(record, 8, "dest"))
                .or_else(|| {
                    record
                        .params
                        .first()
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(str::to_owned);
            let dur = duration_ms.unwrap_or(1_000);
            let sources = crate::discovery::run_on_demand_discovery(
                node,
                crate::discovery::OnDemandDiscoveryRequest {
                    duration_ms: dur,
                    retained,
                    active: active.unwrap_or(true),
                    medium,
                    to: to.clone(),
                    target: target.clone(),
                    servers,
                },
            )
            .await;
            let peers_vec = node.discovery.list();
            let matched = target
                .as_deref()
                .or_else(|| to.as_deref().filter(|t| !t.contains("://")))
                .and_then(|q| node.discovery.get(q))
                .map(|p| p.record_json());
            let peers: Vec<Value> = peers_vec
                .iter()
                .map(crate::discovery::ObservedPeer::public_json)
                .collect();
            let mut out = serde_json::json!({
                "observed": peers.len(),
                "sources": sources,
                "peers": peers,
            });
            if let Some(found) = matched {
                out["matched"] = found;
            }
            out
        }
        "nodes" => {
            let should_scan = active.unwrap_or(false) || duration_ms.is_some_and(|d| d > 0);
            let sources = if should_scan {
                Some(
                    crate::discovery::run_on_demand_discovery(
                        node,
                        crate::discovery::OnDemandDiscoveryRequest {
                            duration_ms: duration_ms.unwrap_or(1_000),
                            retained,
                            active: active.unwrap_or(true),
                            servers,
                            ..Default::default()
                        },
                    )
                    .await,
                )
            } else {
                None
            };
            let peers: Vec<Value> = node
                .discovery
                .list_since(since_ms, false)
                .iter()
                .map(crate::discovery::ObservedPeer::public_json)
                .collect();
            serde_json::json!({
                "observed": peers.len(),
                "sources": sources,
                "peers": peers,
            })
        }
        other => {
            return Ok(Some(mesh::wire::response_error(
                req_id,
                serde_json::json!({ "error": format!("unknown discovery method {other:?}") }),
            )));
        }
    };
    Ok(Some(mesh::wire::response_ok(req_id, data)))
}

async fn handle_peers_record(
    node: &MeshNode,
    record: &TaggedRecord,
) -> Result<Option<TaggedRecord>> {
    let NameOrTag::Name(component) = &record.component else {
        return Ok(None);
    };
    if component != "peers" {
        return Ok(None);
    }
    let req_id = record.id.clone().unwrap_or_else(|| serde_json::json!(1));
    let method = match &record.method {
        NameOrTag::Name(name) => name.as_str(),
        NameOrTag::Tag(_) => return Ok(None),
    };
    let data = match method {
        "identity" => node.peers.identity().public_json(),
        "list" => {
            let peers: Vec<Value> = node.peers.list().iter().map(|p| p.public_json()).collect();
            serde_json::json!({ "peers": peers })
        }
        "resolve" => {
            let dest = record
                .env
                .get(&NameOrTag::Name("dest".to_owned()))
                .or_else(|| record.env.get(&NameOrTag::Name("name".to_owned())))
                .or_else(|| record.env.get(&NameOrTag::Name("target".to_owned())))
                .and_then(Value::as_str)
                .or_else(|| record.params.first().and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .context("peers.resolve requires `dest` (or positional target)")?;
            let discover = probe_bool(record, 4, "discover")?
                .unwrap_or(node.discovery.config().auto_discover_on_miss);
            let mut resolved = node
                .peers
                .resolve(dest)
                .or_else(|| node.peers.resolve_by_endpoint(dest));
            if resolved.is_none() && discover {
                let dur = probe_u64(record, 1, "duration_ms")?
                    .map(u32::try_from)
                    .transpose()
                    .context("invalid duration_ms")?
                    .unwrap_or(1_000);
                let _ = crate::discovery::run_on_demand_discovery(
                    node,
                    crate::discovery::OnDemandDiscoveryRequest {
                        duration_ms: dur,
                        retained: true,
                        active: true,
                        target: Some(dest.to_owned()),
                        ..Default::default()
                    },
                )
                .await;
                resolved = node
                    .peers
                    .resolve(dest)
                    .or_else(|| node.peers.resolve_by_endpoint(dest));
            }
            match resolved {
                Some(peer) => peer.public_json(),
                None => {
                    return Ok(Some(mesh::wire::response_error(
                        req_id,
                        serde_json::json!({ "error": format!("peer {dest:?} not found") }),
                    )));
                }
            }
        }
        other => {
            return Ok(Some(mesh::wire::response_error(
                req_id,
                serde_json::json!({ "error": format!("unknown peers method {other:?}") }),
            )));
        }
    };
    Ok(Some(mesh::wire::response_ok(req_id, data)))
}

struct ResolvedForwardTarget {
    target: String,
    crypto: Option<AssocCryptoConfig>,
    encoding: Option<String>,
}

fn has_explicit_transport_scheme(to: &str) -> bool {
    to.starts_with('/')
        || to.starts_with("quic://")
        || to.starts_with("udp://")
        || to.starts_with("via://")
        || to.starts_with("qmux://")
        || to.starts_with("mux+unix://")
        || to.starts_with("uds://")
        || to.starts_with("tcp://")
        || to.starts_with("http://")
        || to.starts_with("https://")
        || to.starts_with("dgram://")
        || to.starts_with("quic-dgram://")
}

fn resolve_forward_target(node: &MeshNode, to: &str) -> Result<ResolvedForwardTarget> {
    if has_explicit_transport_scheme(to) {
        let crypto = if to.starts_with("quic://") || to.starts_with("udp://") || to.starts_with("via://") {
            node.peers.client_crypto_for_endpoint(to)?
        } else {
            None
        };
        return Ok(ResolvedForwardTarget {
            target: to.to_owned(),
            crypto,
            encoding: None,
        });
    }
    if let Some(peer) = node.peers.resolve(to) {
        let crypto = node.peers.client_crypto_for_peer(&peer)?;
        if let Some(endpoint) = peer.endpoint {
            return Ok(ResolvedForwardTarget {
                target: endpoint,
                crypto,
                encoding: peer.encoding,
            });
        }
    }
    Ok(ResolvedForwardTarget {
        target: to.to_owned(),
        crypto: None,
        encoding: None,
    })
}

async fn connect_quic_udp(
    addr: &str,
    crypto: Option<AssocCryptoConfig>,
) -> Result<(QuicUdpClient, quic_link::mux::TokioMuxAcceptor)> {
    match crypto {
        Some(cfg) => QuicUdpClient::connect_encrypted(addr, cfg)
            .await
            .with_context(|| format!("connect authenticated QUIC UDP {addr}")),
        None => QuicUdpClient::connect(addr)
            .await
            .with_context(|| format!("connect QUIC UDP {addr}")),
    }
}

async fn connect_quic_circuit(
    spec: &str,
    crypto: Option<AssocCryptoConfig>,
) -> Result<(quic_link::QuicCircuitClient, quic_link::mux::TokioMuxAcceptor)> {
    match crypto {
        Some(cfg) => quic_link::QuicCircuitClient::connect_encrypted(spec, cfg)
            .await
            .with_context(|| format!("connect authenticated QUIC circuit {spec}")),
        None => quic_link::QuicCircuitClient::connect(spec)
            .await
            .with_context(|| format!("connect QUIC circuit {spec}")),
    }
}

fn is_probe_start_record(record: &TaggedRecord) -> bool {
    let comp_ok = match &record.component {
        NameOrTag::Name(name) => name == "probe",
        NameOrTag::Tag(tag) => u64::from(*tag) == quic_tools::PROBE_COMPONENT,
    };
    let method_ok = match &record.method {
        NameOrTag::Name(name) => name == "start",
        NameOrTag::Tag(tag) => u64::from(*tag) == quic_tools::PROBE_START,
    };
    comp_ok && method_ok
}

fn probe_field<'a>(record: &'a TaggedRecord, tag: u32, name: &str) -> Option<&'a serde_json::Value> {
    record
        .env
        .get(&NameOrTag::Tag(tag))
        .or_else(|| record.env.get(&NameOrTag::Name(name.to_owned())))
}

fn probe_u64(record: &TaggedRecord, tag: u32, name: &str) -> Result<Option<u64>> {
    let Some(value) = probe_field(record, tag, name) else {
        return Ok(None);
    };
    if let Some(n) = value.as_u64() {
        return Ok(Some(n));
    }
    if let Some(s) = value.as_str() {
        let parsed = s
            .trim()
            .parse::<u64>()
            .with_context(|| format!("invalid integer for {name}: {s:?}"))?;
        return Ok(Some(parsed));
    }
    anyhow::bail!("invalid numeric field {name}")
}

fn probe_bool(record: &TaggedRecord, tag: u32, name: &str) -> Result<Option<bool>> {
    let Some(value) = probe_field(record, tag, name) else {
        return Ok(None);
    };
    if let Some(b) = value.as_bool() {
        return Ok(Some(b));
    }
    if let Some(s) = value.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(Some(true)),
            "false" | "0" | "no" => Ok(Some(false)),
            other => anyhow::bail!("invalid boolean for {name}: {other:?}"),
        };
    }
    anyhow::bail!("invalid boolean field {name}")
}

fn probe_str<'a>(record: &'a TaggedRecord, tag: u32, name: &str) -> Option<&'a str> {
    probe_field(record, tag, name)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_circuit_cid_hex(token: &str) -> bool {
    let hex = token.strip_prefix("hex:").unwrap_or(token);
    let bytes = hex.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return false;
    }
    let Ok(first_byte) = u8::from_str_radix(&hex[..2], 16) else {
        return false;
    };
    quic_link::circuit_cid_len(first_byte) == Some(bytes.len() / 2)
}

async fn run_probe_start_record(
    node: &MeshNode,
    record: &TaggedRecord,
) -> Result<serde_json::Value> {
    let bytes = probe_u64(record, 1, "bytes")?.context("probe.start requires positive `bytes`")?;
    anyhow::ensure!(
        (1..=quic_tools::MAX_BYTES).contains(&bytes),
        "probe.start `bytes` ({bytes}) out of range 1..={}",
        quic_tools::MAX_BYTES
    );
    let packet_size = probe_u64(record, 2, "packet_size")?
        .map(u16::try_from)
        .transpose()
        .context("probe.start `packet_size` exceeds u16")?
        .unwrap_or(quic_tools::DEFAULT_PROBE_MAX_STREAM_PAYLOAD as u16);
    anyhow::ensure!(
        packet_size >= 4,
        "probe.start `packet_size` must be >= 4 (got {packet_size})"
    );

    let ack_frequency = probe_u64(record, 6, "ack_frequency")?
        .map(u8::try_from)
        .transpose()
        .context("invalid ack_frequency")?;
    let ack_delay_ms = probe_u64(record, 7, "ack_delay_ms")?
        .map(u8::try_from)
        .transpose()
        .context("invalid ack_delay_ms")?;
    let low_priority_bytes = probe_u64(record, 8, "low_priority_bytes")?
        .map(u32::try_from)
        .transpose()
        .context("invalid low_priority_bytes")?;
    let high_priority_bytes = probe_u64(record, 9, "high_priority_bytes")?
        .map(u32::try_from)
        .transpose()
        .context("invalid high_priority_bytes")?;
    let parallel_streams = probe_u64(record, 10, "parallel_streams")?
        .map(u8::try_from)
        .transpose()
        .context("invalid parallel_streams")?;
    let initial_consume_delay_ms = probe_u64(record, 11, "initial_consume_delay_ms")?
        .map(u32::try_from)
        .transpose()
        .context("invalid initial_consume_delay_ms")?;
    let consume_delay_ms = probe_u64(record, 12, "consume_delay_ms")?
        .map(u32::try_from)
        .transpose()
        .context("invalid consume_delay_ms")?;

    let direction = match probe_str(record, 14, "direction") {
        None | Some("download") => quic_tools::ProbeDirection::Download,
        Some("upload") => quic_tools::ProbeDirection::Upload,
        Some("both") => quic_tools::ProbeDirection::Both,
        Some(other) => anyhow::bail!("unsupported probe direction {other:?}"),
    };
    let verify = probe_bool(record, 16, "verify")?.unwrap_or(false);
    let link_str = probe_str(record, 17, "link").map(str::to_owned);
    let via_str = probe_str(record, 18, "via").map(str::to_owned);
    let peer_param = probe_str(record, 13, "peer").or_else(|| {
        record
            .params
            .first()
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    });

    let effective_target = match (via_str.as_deref(), peer_param) {
        (Some(via), Some(peer)) if is_circuit_cid_hex(via) => {
            let dcid = via.strip_prefix("hex:").unwrap_or(via);
            let hop = peer.strip_prefix("via://").unwrap_or(peer);
            format!("via://{hop}:{dcid}")
        }
        (Some(via), Some(peer)) if is_circuit_cid_hex(peer) => {
            let dcid = peer.strip_prefix("hex:").unwrap_or(peer);
            let hop = via.strip_prefix("via://").unwrap_or(via);
            format!("via://{hop}:{dcid}")
        }
        (Some(via), _) => format!("via://{}", via.strip_prefix("via://").unwrap_or(via)),
        (None, Some(peer)) => peer.to_owned(),
        (None, None) => anyhow::bail!("probe.start requires `peer` or `via`"),
    };

    let mut req = quic_tools::ProbeServiceRequest::new(bytes, packet_size);
    req.verify = verify;
    req.direction = direction;
    req.ack_frequency = ack_frequency;
    req.ack_delay_ms = ack_delay_ms;
    req.low_priority_bytes = low_priority_bytes;
    req.high_priority_bytes = high_priority_bytes;
    req.parallel_streams = parallel_streams;
    req.initial_consume_delay_ms = initial_consume_delay_ms;
    req.consume_delay_ms = consume_delay_ms;

    let probe_id = record.id.as_ref().and_then(|v| v.as_u64()).unwrap_or(1);
    let mut hdr_buf = [0_u8; quic_tools::PROBE_REQUEST_MAX];
    let hdr_len = quic_tools::encode_probe_handler_request(req, probe_id, &mut hdr_buf)
        .context("encode probe.handler request header failed")?;
    let hdr = &hdr_buf[..hdr_len];

    let timeout = Duration::from_millis(quic_tools::probe_timeout_ms(record.timeout, bytes));
    let resolved = resolve_forward_target(node, &effective_target)?;
    let target_for_probe = resolved.target;
    let probe_crypto = resolved.crypto;
    let result = tokio::time::timeout(timeout, async move {
        if target_for_probe.starts_with("via://") {
            let (client, _acceptor) = connect_quic_circuit(&target_for_probe, probe_crypto).await?;
            return Ok::<_, anyhow::Error>(
                quic_tools::probe_mux(client.mux(), hdr, req).await?,
            );
        }
        if let Some(addr) = target_for_probe
            .strip_prefix("quic://")
            .or_else(|| target_for_probe.strip_prefix("udp://"))
        {
            let (client, _acceptor) = connect_quic_udp(addr, probe_crypto).await?;
            return Ok(quic_tools::probe_mux(client.mux(), hdr, req).await?);
        }
        if let Some(target) = target_for_probe
            .strip_prefix("qmux://")
            .or_else(|| target_for_probe.strip_prefix("mux+unix://"))
        {
            let (client, _acceptor) = if target_for_probe.starts_with("mux+unix://")
                || target.starts_with('/')
                || target.starts_with("./")
            {
                mesh::QuicMuxClient::connect_uds(target).await?
            } else {
                let addr = default_qmux_tcp_target(target);
                mesh::QuicMuxClient::connect_tcp(&addr).await?
            };
            return Ok(quic_tools::probe_mux(client.mux(), hdr, req).await?);
        }
        if req.direction == quic_tools::ProbeDirection::Both {
            let mut upload =
                open_forward_stream(node, &target_for_probe, record, Ingress::Uds, true).await?;
            let mut download =
                open_forward_stream(node, &target_for_probe, record, Ingress::Uds, true).await?;
            return Ok(quic_tools::stream_client::probe_duplex(&mut upload, &mut download, req, probe_id).await?);
        }
        let mut stream =
            open_forward_stream(node, &target_for_probe, record, Ingress::Uds, true).await?;
        Ok(quic_tools::stream_client::probe(&mut stream, hdr, req).await?)
    })
    .await
    .map_err(|_| anyhow::anyhow!("probe.start timed out against {effective_target:?}"))??;

    let total_bytes = result.upload_bytes.saturating_add(result.download_bytes);
    let elapsed_us = result.transfer.elapsed_us;
    let mbps = if elapsed_us == 0 {
        0.0
    } else {
        (total_bytes as f64 * 8.0) / (elapsed_us as f64)
    };
    let mut payload = serde_json::json!({
        "status": "ok",
        "peer": effective_target,
        "requested_bytes": bytes,
        "received_bytes": total_bytes,
        "upload_bytes": result.upload_bytes,
        "download_bytes": result.download_bytes,
        "elapsed_us": elapsed_us,
        "upload_elapsed_us": result.upload_elapsed_us,
        "download_elapsed_us": result.download_elapsed_us,
        "mbps": mbps,
        "upload_mbps": result.upload_mbps(),
        "download_mbps": result.download_mbps(),
    });
    if let Some(link) = link_str {
        payload["link"] = serde_json::Value::String(link);
    }
    if let Some(via) = via_str {
        payload["via"] = serde_json::Value::String(via);
    }
    Ok(payload)
}

async fn handle_probe_start(node: &MeshNode, record: &TaggedRecord) -> Option<TaggedRecord> {
    let one_way = matches!(record.kind(), Ok(RecordKind::Message));
    let outcome = run_probe_start_record(node, record).await;
    if one_way {
        return None;
    }
    let req_id = record.id.clone().unwrap_or_else(|| serde_json::json!(1));
    Some(match outcome {
        Ok(result) => mesh::wire::response_ok(req_id, result),
        Err(error) => mesh::wire::response_error(
            req_id,
            serde_json::json!({ "error": format!("{error:#}") }),
        ),
    })
}

struct OpenedForward {
    stream: Box<dyn MeshStream>,
    encoding: Option<RpcEncoding>,
}

async fn open_forward_target(
    node: &MeshNode,
    to: &str,
    record: &TaggedRecord,
    ingress: Ingress,
    local: bool,
) -> Result<OpenedForward> {
    let mut resolved = resolve_forward_target(node, to)?;
    if node.discovery.config().auto_discover_on_miss
        && !has_explicit_transport_scheme(to)
        && resolved.target == to
        && node.peers.resolve(to).is_none()
    {
        let _ = crate::discovery::run_on_demand_discovery(
            node,
            crate::discovery::OnDemandDiscoveryRequest {
                duration_ms: 1_000,
                retained: true,
                active: true,
                target: Some(to.to_owned()),
                ..Default::default()
            },
        )
        .await;
        resolved = resolve_forward_target(node, to)?;
    }
    open_resolved_target(node, to, resolved, record, ingress, local).await
}

async fn open_resolved_target(
    node: &MeshNode,
    to: &str,
    resolved: ResolvedForwardTarget,
    record: &TaggedRecord,
    ingress: Ingress,
    local: bool,
) -> Result<OpenedForward> {
    let target = resolved.target;
    let encoding = resolved
        .encoding
        .as_deref()
        .map(RpcEncoding::parse)
        .transpose()?;

    if let Some(addr) = target
        .strip_prefix("quic://")
        .or_else(|| target.strip_prefix("udp://"))
    {
        let (client, _acceptor) = connect_quic_udp(addr, resolved.crypto).await?;
        let stream = client
            .open_owned_stream()
            .await
            .with_context(|| format!("open QUIC UDP stream to {addr}"))?;
        return Ok(OpenedForward {
            stream: Box::new(stream),
            encoding,
        });
    }
    if target.starts_with("via://") {
        let (client, _acceptor) = connect_quic_circuit(&target, resolved.crypto).await?;
        return Ok(OpenedForward {
            stream: Box::new(client.open_owned_stream().await?),
            encoding,
        });
    }
    if let Some(qmux_target) = target
        .strip_prefix("qmux://")
        .or_else(|| target.strip_prefix("mux+unix://"))
    {
        if target.starts_with("mux+unix://")
            || qmux_target.starts_with('/')
            || qmux_target.starts_with("./")
        {
            let (client, _acceptor) = mesh::QuicMuxClient::connect_uds(qmux_target).await?;
            return Ok(OpenedForward {
                stream: Box::new(client.open_mux_stream().await?),
                encoding,
            });
        }
        let addr = default_qmux_tcp_target(qmux_target);
        let (client, _acceptor) = mesh::QuicMuxClient::connect_tcp(&addr).await?;
        return Ok(OpenedForward {
            stream: Box::new(client.open_mux_stream().await?),
            encoding,
        });
    }
    if let Some(uds_path) = target
        .strip_prefix("uds://")
        .or_else(|| target.starts_with('/').then_some(target.as_str()))
    {
        let stream = mesh::route::UdsClient
            .open_stream(&MeshTarget::node(uds_path))
            .await?;
        return Ok(OpenedForward { stream, encoding });
    }
    let authority = target
        .strip_prefix("tcp://")
        .or_else(|| target.strip_prefix("mesh://"))
        .unwrap_or(&target);
    let destination = Destination::from_authority(authority)
        .with_context(|| format!("unsupported forward destination {to:?}"))?;
    let stream = node
        .router
        .open_stream(StreamRequest {
            destination,
            caller: Caller {
                identity: None,
                ingress,
                local,
            },
            header: record.clone(),
        })
        .await?;
    Ok(OpenedForward { stream, encoding })
}

pub(crate) async fn open_egress_stream_for_discovery(
    node: &MeshNode,
    to: &str,
    record: &TaggedRecord,
) -> Result<Box<dyn MeshStream>> {
    let resolved = resolve_forward_target(node, to)?;
    Ok(open_resolved_target(node, to, resolved, record, Ingress::Uds, true)
        .await?
        .stream)
}

async fn open_forward_stream(
    node: &MeshNode,
    to: &str,
    record: &TaggedRecord,
    ingress: Ingress,
    local: bool,
) -> Result<Box<dyn MeshStream>> {
    Ok(open_forward_target(node, to, record, ingress, local)
        .await?
        .stream)
}

#[async_trait]
impl TaggedRecordHandler for QuicNodeHandler {
    async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        self.dispatch_local(record).await
    }

    async fn forward_record(&self, mut record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        if record.kind()? != RecordKind::Request {
            bail!("QUIC record forwarding requires a correlated request");
        }
        let req_id = record
            .id
            .clone()
            .context("forwarded QUIC request is missing an id")?;
        let to = record
            .to
            .as_ref()
            .and_then(Value::as_str)
            .context("forwarded QUIC request is missing a string `to` destination")?
            .trim()
            .to_owned();

        if let Some(dgram_addr) = to
            .strip_prefix("dgram://")
            .or_else(|| to.strip_prefix("quic-dgram://"))
        {
            record.to = None;
            let timeout = Duration::from_millis(record.timeout.unwrap_or(5_000));
            let reply = call_cbor_datagram(dgram_addr, &record, timeout)
                .await?
                .context("forwarded UDP datagram peer returned no response")?;
            if reply.id != Some(req_id) {
                bail!("forwarded UDP datagram peer returned an uncorrelated response");
            }
            return Ok(Some(reply));
        }

        let opened = open_forward_target(&self.node, &to, &record, Ingress::Quic, false).await?;
        let mut stream = opened.stream;
        record.to = None;
        let encoding = opened.encoding.unwrap_or(RpcEncoding::TaggedCbor);
        let reply = call_stream(&mut stream, &record, None, &encoding)
            .await?
            .context("forwarded peer closed stream without response")?;
        if reply.id != Some(req_id) {
            bail!("forwarded peer returned an uncorrelated response");
        }
        Ok(Some(reply))
    }
}

/// Serve tagged-CBOR gateway requests over a local `ssh-mesh` UDS stream.
///
/// Requests carrying `to` (`quic://`, `udp://`, `dgram://`, `quic-dgram://`,
/// `mesh://`, `tcp://`, `uds://`, or authority) are forwarded using `ssh-mesh`'s
/// keys and routes; `dgram://`/`quic-dgram://` executes via [`call_cbor_datagram`],
/// while stream transports strip `to`, write the header, and bridge the remaining
/// stream bytes (supporting `--in`, `--out`, and `--stream`) bidirectionally.
/// Requests without `to` dispatch to local `ssh-mesh` services.
pub async fn handle_gateway_cbor_stream<S>(node: MeshNode, stream: S) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    handle_gateway_cbor_stream_as(node, stream, None).await
}

pub async fn handle_gateway_cbor_stream_as<S>(
    node: MeshNode,
    mut stream: S,
    caller: Option<mesh::auth::PeerIdentity>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    while let Some(header_bytes) = mesh::wire::read_cbor_header_bytes(&mut stream).await? {
        let mut record = mesh::cbor::decode_record(&header_bytes)?;
        record.from = caller.clone();
        let req_id = record.id.clone();
        let one_way = matches!(record.kind()?, RecordKind::Message);
        let destination = record
            .to
            .as_ref()
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        if let Some(to) = destination {
            if let Some(dgram_addr) = to
                .strip_prefix("dgram://")
                .or_else(|| to.strip_prefix("quic-dgram://"))
            {
                record.to = None;
                let timeout = Duration::from_millis(record.timeout.unwrap_or(5_000));
                let outcome = call_cbor_datagram(dgram_addr, &record, timeout).await;
                if one_way {
                    if let Err(err) = outcome {
                        warn!(%err, to = %to, "gateway_dgram_forward_failed");
                    }
                    continue;
                }
                let reply = match outcome {
                    Ok(Some(resp)) => resp,
                    Ok(None) => return Ok(()),
                    Err(err) => {
                        let Some(id) = req_id else { return Err(err) };
                        mesh::wire::response_error(
                            id,
                            serde_json::json!({"error": err.to_string()}),
                        )
                    }
                };
                mesh::wire::write_cbor_record(&mut stream, &reply).await?;
                continue;
            }

            let opened =
                match open_forward_target(&node, &to, &record, Ingress::Uds, true).await {
                    Ok(opened) => opened,
                    Err(err) => {
                        if let Some(id) = req_id
                            && !one_way
                        {
                            let reply = mesh::wire::response_error(
                                id,
                                serde_json::json!({"error": err.to_string()}),
                            );
                            mesh::wire::write_cbor_record(&mut stream, &reply).await?;
                            return Ok(());
                        }
                        return Err(err);
                    }
                };
            let mut outbound = opened.stream;
            record.to = None;
            if let Some(encoding) = opened.encoding
                && encoding != RpcEncoding::TaggedCbor
            {
                let reply = match call_stream(&mut outbound, &record, None, &encoding).await {
                    Ok(Some(resp)) => resp,
                    Ok(None) => return Ok(()),
                    Err(err) => {
                        let Some(id) = req_id else { return Err(err) };
                        mesh::wire::response_error(
                            id,
                            serde_json::json!({"error": err.to_string()}),
                        )
                    }
                };
                if !one_way {
                    mesh::wire::write_cbor_record(&mut stream, &reply).await?;
                }
                return Ok(());
            }
            mesh::wire::write_cbor_record(&mut outbound, &record).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut outbound).await?;
            return Ok(());
        }

        if try_serve_files_stream(&node, &record, &mut stream).await? {
            return Ok(());
        }

        match mesh::registry::ServiceRegistry::new("ssh-mesh")
            .dispatch_tagged(&record)
            .await
        {
            Ok(Some(reply)) => {
                if !one_way {
                    mesh::wire::write_cbor_record(&mut stream, &reply).await?;
                }
                continue;
            }
            Ok(None) => {}
            Err(err) => {
                if one_way {
                    warn!(%err, "gateway_local_message_failed");
                    continue;
                }
                let Some(id) = req_id else { return Err(err) };
                let reply =
                    mesh::wire::response_error(id, serde_json::json!({"error": err.to_string()}));
                mesh::wire::write_cbor_record(&mut stream, &reply).await?;
                continue;
            }
        }

        let outcome = QuicNodeHandler::new(node.clone())
            .with_caller(caller.clone())
            .handle_record(record)
            .await;
        if one_way {
            if let Err(err) = outcome {
                warn!(%err, "gateway_local_message_failed");
            }
            continue;
        }
        let reply = match outcome {
            Ok(Some(resp)) => resp,
            Ok(None) => bail!("tagged-CBOR gateway request did not receive a response"),
            Err(err) => {
                let Some(id) = req_id else { return Err(err) };
                mesh::wire::response_error(id, serde_json::json!({"error": err.to_string()}))
            }
        };
        mesh::wire::write_cbor_record(&mut stream, &reply).await?;
    }
    Ok(())
}

/// Serve both `0x444d_0002` CBOR datagrams (via `on_version`) and `quic-mux`
/// tagged-CBOR streams on `listener` using `handler`.
///
/// `0x444d_0002` datagrams remain supported alongside QUIC streams (encryption planned separately)
/// because on ESP32 they have lower overhead and are simpler than QUIC datagrams inside a framed
/// QUIC payload.
pub async fn serve_records_listener<H: TaggedRecordHandler + 'static>(
    listener: QuicUdpListener,
    handler: Arc<H>,
) -> Result<()> {
    let dgram_handler = handler.clone();
    let stream_handler = handler;
    let listener = listener.on_version(VERSION_CBOR_DGRAM, move |_peer, payload| {
        let handler = dgram_handler.clone();
        async move {
            let Ok(record) = mesh::cbor::decode_record(&payload) else {
                return None;
            };
            let req_id = record.id.clone();
            let one_way = matches!(record.kind(), Ok(RecordKind::Message));
            let outcome = if record.to.is_some() {
                handler.forward_record(record).await
            } else {
                handler.handle_record(record).await
            };
            if one_way {
                return None;
            }
            let reply = match outcome {
                Ok(Some(resp)) => resp,
                Ok(None) => return None,
                Err(err) => {
                    let id = req_id?;
                    mesh::wire::response_error(id, serde_json::json!({"error": err.to_string()}))
                }
            };
            mesh::cbor::encode_record(&reply).ok()
        }
    });
    listener
        .serve_streams(move |stream, peer| {
            let handler = stream_handler.clone();
            async move {
                if let Err(error) = serve_mux_stream(handler, stream).await {
                    warn!(%error, %peer, "quic_udp_cbor_session_failed");
                }
            }
        })
        .await
        .map_err(Into::into)
}

/// Serve one bidirectional QUIC/`quic-mux` stream: handles `probe.handler`
/// directly and rewinds any other envelope into [`mesh::wire::serve_cbor_session`].
pub async fn serve_mux_stream<S, H>(handler: Arc<H>, stream: S) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin,
    H: TaggedRecordHandler + 'static,
{
    let (envelope, mut framed) = mesh::read_envelope_prefix(stream).await?;
    let is_probe_handler = envelope.record().is_some_and(|record| {
        let comp_ok = matches!(
            record.component,
            Some(frpc::envelope::Name::Tag(tag)) if tag == quic_tools::PROBE_COMPONENT
        ) || matches!(
            record.component,
            Some(frpc::envelope::Name::Text(b"probe"))
        );
        let method_ok = matches!(
            record.method,
            Some(frpc::envelope::Name::Tag(tag)) if tag == quic_tools::PROBE_HANDLER
        ) || matches!(
            record.method,
            Some(frpc::envelope::Name::Text(b"handler"))
        );
        comp_ok && method_ok && record.to.is_none()
    });
    if is_probe_handler {
        let id = envelope.id.unwrap_or(1);
        let fields = envelope.record().and_then(|rec| rec.fields);
        quic_tools::stream_client::serve_framed_probe_stream(id, fields, &mut framed).await?;
        return Ok(());
    }
    let mut rewound = mesh::rewind_envelope(envelope, framed);
    mesh::wire::serve_cbor_session(&mut rewound, handler.as_ref()).await
}

async fn serve_node_mux_stream<S>(
    node: MeshNode,
    handler: Arc<QuicNodeHandler>,
    stream: S,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin,
{
    let (envelope, mut framed) = mesh::read_envelope_prefix(stream).await?;
    let is_probe_handler = envelope.record().is_some_and(|record| {
        let comp_ok = matches!(
            record.component,
            Some(frpc::envelope::Name::Tag(tag)) if tag == quic_tools::PROBE_COMPONENT
        ) || matches!(
            record.component,
            Some(frpc::envelope::Name::Text(b"probe"))
        );
        let method_ok = matches!(
            record.method,
            Some(frpc::envelope::Name::Tag(tag)) if tag == quic_tools::PROBE_HANDLER
        ) || matches!(
            record.method,
            Some(frpc::envelope::Name::Text(b"handler"))
        );
        comp_ok && method_ok && record.to.is_none()
    });
    if is_probe_handler {
        let id = envelope.id.unwrap_or(1);
        let fields = envelope.record().and_then(|rec| rec.fields);
        quic_tools::stream_client::serve_framed_probe_stream(id, fields, &mut framed).await?;
        return Ok(());
    }
    let is_numeric_discovery_nodes = envelope.record().is_some_and(|record| {
        record.component == Some(frpc::envelope::Name::Tag(crate::discovery::DISCOVERY_COMPONENT))
            && record.method
                == Some(frpc::envelope::Name::Tag(
                    crate::discovery::DISCOVERY_NODES_METHOD,
                ))
            && record.to.is_none()
    });
    if is_numeric_discovery_nodes {
        let id = envelope.id.unwrap_or(1);
        let mut duration_ms = 0u32;
        let mut retained = true;
        let mut active = false;
        if let Some(fields) = envelope.record().and_then(|rec| rec.fields) {
            let mut d = fval::wire::Decoder::new(fields);
            if d.begin_tagged_or_map().is_ok() {
                while !d.at_container_end() {
                    let Ok(k) = d.u64() else { break };
                    match k {
                        1 => {
                            if let Ok(v) = d.u64().and_then(|v| u32::try_from(v).map_err(|_| fval::Error::Bounds)) {
                                duration_ms = v;
                            }
                        }
                        2 => {
                            if let Ok(v) = d.bool() {
                                retained = v;
                            }
                        }
                        3 => {
                            if let Ok(v) = d.bool() {
                                active = v;
                            }
                        }
                        _ => {
                            let _ = d.skip();
                        }
                    }
                }
            }
        }
        if active && duration_ms > 0 {
            let _ = crate::discovery::run_discovery_scan(&node, duration_ms, retained, active).await;
        }
        let payload = node.discovery.encode_nodes_stream(id)?;
        tokio::io::AsyncWriteExt::write_all(&mut framed, &payload).await?;
        tokio::io::AsyncWriteExt::shutdown(&mut framed).await?;
        return Ok(());
    }
    if let Ok(decoded_rec) = mesh::cbor::decode_record(&envelope.raw_header)
        && try_serve_files_stream(&node, &decoded_rec, &mut framed).await?
    {
        return Ok(());
    }
    let mut rewound = mesh::rewind_envelope(envelope, framed);
    mesh::wire::serve_cbor_session(&mut rewound, handler.as_ref()).await
}

async fn serve_qmux_connection<S>(node: MeshNode, transport_stream: S, peer: String)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin + 'static,
{
    let handler = Arc::new(QuicNodeHandler::new(node.clone()));
    let (mux, mut acceptor) =
        quic_mux::TokioMux::server(transport_stream, quic_mux::TokioMuxConfig::default());
    while let Some(mux_stream) = acceptor.accept().await {
        let stream_node = node.clone();
        let stream_handler = handler.clone();
        let peer_label = peer.clone();
        tokio::spawn(async move {
            if let Err(error) =
                serve_node_mux_stream(stream_node, stream_handler, mux_stream).await
            {
                warn!(%error, peer = %peer_label, "qmux_stream_session_failed");
            }
        });
    }
    drop(mux);
}

/// Accept `quic-mux` connections over TCP and dispatch streams via [`serve_mux_stream`].
pub async fn serve_qmux_tcp_listener(
    node: MeshNode,
    listener: tokio::net::TcpListener,
) -> Result<()> {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let node = node.clone();
                tokio::spawn(serve_qmux_connection(node, stream, peer.to_string()));
            }
            Err(error) => {
                warn!(%error, "qmux_tcp_accept_failed");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// Spawn [`serve_qmux_tcp_listener`] on the current Tokio runtime.
pub fn spawn_qmux_tcp_listener(
    node: MeshNode,
    listener: tokio::net::TcpListener,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(error) = serve_qmux_tcp_listener(node, listener).await {
            warn!(%error, "qmux_tcp_listener_stopped");
        }
    })
}

/// Accept `quic-mux` connections over AF_UNIX and dispatch streams via [`serve_mux_stream`].
pub async fn serve_qmux_uds_listener(
    node: MeshNode,
    listener: tokio::net::UnixListener,
) -> Result<()> {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let peer_label = peer
                    .as_pathname()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "uds".to_owned());
                let node = node.clone();
                tokio::spawn(serve_qmux_connection(node, stream, peer_label));
            }
            Err(error) => {
                warn!(%error, "qmux_uds_accept_failed");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// Spawn [`serve_qmux_uds_listener`] on the current Tokio runtime.
pub fn spawn_qmux_uds_listener(
    node: MeshNode,
    listener: tokio::net::UnixListener,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(error) = serve_qmux_uds_listener(node, listener).await {
            warn!(%error, "qmux_uds_listener_stopped");
        }
    })
}

/// Run the QUIC-over-UDP listener until cancelled or an unrecoverable error occurs.
pub async fn serve_quic_listener(node: MeshNode, listener: QuicUdpListener) -> Result<()> {
    match listener.local_addr() {
        Ok(addr) => info!("ssh-mesh QUIC UDP listener listening on {addr}"),
        Err(err) => warn!("ssh-mesh QUIC UDP listener local_addr unavailable: {err}"),
    }
    let listener = listener.with_crypto(node.peers.identity().server_crypto());
    serve_records_listener(listener, Arc::new(QuicNodeHandler::new(node))).await
}

/// Spawn [`serve_quic_listener`] in the background and log any terminal error.
pub fn spawn_quic_listener(
    node: MeshNode,
    listener: QuicUdpListener,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(err) = serve_quic_listener(node, listener).await {
            error!("QUIC UDP listener failed: {err:#}");
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh_rest::{MeshService, MeshServiceBackend, MeshServiceEncoding};
    use mesh::wire::response_ok;
    use serde_json::json;

    struct DirectEcho;

    #[async_trait]
    impl TaggedRecordHandler for DirectEcho {
        async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
            Ok(Some(response_ok(
                record.id.unwrap_or_else(|| json!(0)),
                json!({
                    "component": record.component.text(),
                    "method": record.method.text(),
                    "echo": record.env.get(&NameOrTag::Name("msg".to_owned())).cloned().unwrap_or(Value::Null),
                }),
            )))
        }
    }

    #[test]
    fn is_udp_socket_fd_recognizes_udp_and_rejects_tcp() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP socket");
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind TCP socket");
        assert!(is_udp_socket_fd(udp.as_raw_fd()).unwrap());
        assert!(!is_udp_socket_fd(tcp.as_raw_fd()).unwrap());
    }

    #[tokio::test]
    async fn quic_listener_dispatches_local_services_and_forwards_remote_records() {
        let dir = tempfile::tempdir().unwrap();
        let node = MeshNode::new(Some(dir.path().to_path_buf()), None);
        node.mesh_services.register(
            "echo",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(DirectEcho)),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "echo".to_owned(),
            },
        );

        let listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server_task = spawn_quic_listener(node.clone(), listener);

        // Local direct dispatch over quic-mux/UDP stream
        let reply = call_quic_stream(
            &addr,
            &TaggedRecord {
                component: NameOrTag::Name("echo".to_owned()),
                method: NameOrTag::Name("ping".to_owned()),
                id: Some(json!(1)),
                env: [(NameOrTag::Name("msg".to_owned()), json!("hello"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            None,
            &RpcEncoding::TaggedCbor,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            reply.result,
            Some(json!({"component": "echo", "method": "ping", "echo": "hello"}))
        );

        // Second peer for forwarding (`to = quic://<peer_addr>`) via 0x444d_0002 CBOR datagram
        let peer_listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_task = tokio::spawn(serve_records_listener(peer_listener, Arc::new(DirectEcho)));

        let forwarded_reply = call_cbor_datagram(
            &addr,
            &TaggedRecord {
                component: NameOrTag::Name("echo".to_owned()),
                method: NameOrTag::Name("hop".to_owned()),
                id: Some(json!(2)),
                to: Some(json!(format!("quic://{peer_addr}"))),
                env: [(NameOrTag::Name("msg".to_owned()), json!("relayed"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            forwarded_reply.result,
            Some(json!({"component": "echo", "method": "hop", "echo": "relayed"}))
        );

        server_task.abort();
        peer_task.abort();
    }

    #[tokio::test]
    async fn gateway_uds_forwards_quic_streams_binary_bodies_and_dgrams() {
        use mesh::rpc::{RpcRegistry, RpcTransport};
        use tokio::io::AsyncWriteExt as _;

        let dir = tempfile::tempdir().unwrap();
        let gateway_sock = dir.path().join("ssh-mesh.sock");
        let node = MeshNode::new(Some(dir.path().to_path_buf()), None);

        // Remote QUIC peer serving tagged-CBOR records and 0x444d_0002 datagrams.
        let quic_listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let quic_addr = quic_listener.local_addr().unwrap().to_string();
        let quic_task = tokio::spawn(serve_records_listener(quic_listener, Arc::new(DirectEcho)));

        // Second QUIC peer serving raw binary stream frames ([CBOR][body][FIN]).
        let bin_listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let bin_addr = bin_listener.local_addr().unwrap().to_string();
        let bin_task = tokio::spawn(bin_listener.serve_streams(|mut stream, _peer| async move {
            let frame = mesh::wire::read_cbor_stream_frame(&mut stream)
                .await
                .unwrap()
                .unwrap();
            let mut reversed = frame.body;
            reversed.reverse();
            mesh::wire::write_cbor_stream_frame(
                &mut stream,
                &response_ok(frame.record.id.unwrap(), json!({"len": reversed.len()})),
                &reversed,
            )
            .await
            .unwrap();
            stream.shutdown().await.unwrap();
        }));

        // Local ssh-mesh gateway UDS listener.
        let uds_listener = tokio::net::UnixListener::bind(&gateway_sock).unwrap();
        let gw_node = node.clone();
        let gw_task = tokio::spawn(async move {
            loop {
                let (stream, _) = uds_listener.accept().await.unwrap();
                let node = gw_node.clone();
                tokio::spawn(async move {
                    let _ = handle_gateway_cbor_stream(node, stream).await;
                });
            }
        });

        let registry = RpcRegistry::with_gateway_links(Some(gateway_sock));

        // 1. quic:// record exchange over gateway UDS -> QUIC mux stream
        let quic_ep = registry
            .resolve_destination(&format!("quic://{quic_addr}"), None)
            .unwrap()
            .unwrap();
        let quic_reply = registry
            .call(
                &quic_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("echo".to_owned()),
                    method: NameOrTag::Name("via-gw".to_owned()),
                    id: Some(json!(21)),
                    env: [(NameOrTag::Name("msg".to_owned()), json!("stream-gw"))]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            quic_reply.result,
            Some(json!({"component": "echo", "method": "via-gw", "echo": "stream-gw"}))
        );

        // 2. dgram:// exchange over gateway UDS -> 0x444d_0002 UDP datagram
        let dgram_ep = registry
            .resolve_destination(&format!("dgram://{quic_addr}"), None)
            .unwrap()
            .unwrap();
        let dgram_reply = registry
            .call(
                &dgram_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("echo".to_owned()),
                    method: NameOrTag::Name("dgram-gw".to_owned()),
                    id: Some(json!(22)),
                    env: [(NameOrTag::Name("msg".to_owned()), json!("udp-gw"))]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            dgram_reply.result,
            Some(json!({"component": "echo", "method": "dgram-gw", "echo": "udp-gw"}))
        );

        // 3. Binary stream body (--in / --out style) bridged over UDS -> QUIC
        let bin_ep = registry
            .resolve_destination(&format!("quic://{bin_addr}"), None)
            .unwrap()
            .unwrap();
        let RpcTransport::Custom { scheme, target } = &bin_ep.transport else {
            panic!("expected Custom transport");
        };
        let link = registry.link(scheme).unwrap();
        let mut req = TaggedRecord {
            component: NameOrTag::Name("files".to_owned()),
            method: NameOrTag::Name("flip".to_owned()),
            id: Some(json!(23)),
            ..Default::default()
        };
        link.prepare_request(target, &mut req);
        let stream = link.open_stream(target).await.unwrap().unwrap();
        let frame = mesh::wire::exchange_cbor_stream(&mut { stream }, &req, b"abc123")
            .await
            .unwrap();
        assert_eq!(frame.record.result, Some(json!({"len": 6})));
        assert_eq!(frame.body, b"321cba");

        gw_task.abort();
        quic_task.abort();
        bin_task.abort();
    }

    #[tokio::test]
    async fn qmux_tcp_and_uds_listeners_serve_rpc_and_gateway_forwards() {
        let dir = tempfile::tempdir().unwrap();
        let node = MeshNode::new(Some(dir.path().to_path_buf()), None);
        node.mesh_services.register(
            "echo",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(DirectEcho)),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "echo".to_owned(),
            },
        );

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_task = spawn_qmux_tcp_listener(node.clone(), tcp_listener);

        let uds_path = dir.path().join("peer.mux.sock");
        let uds_listener = tokio::net::UnixListener::bind(&uds_path).unwrap();
        let uds_task = spawn_qmux_uds_listener(node.clone(), uds_listener);

        let gw_path = dir.path().join("gw.sock");
        let gw_listener = tokio::net::UnixListener::bind(&gw_path).unwrap();
        let gw_node = node.clone();
        let gw_task = tokio::spawn(async move {
            loop {
                let (stream, _) = gw_listener.accept().await.unwrap();
                let n = gw_node.clone();
                tokio::spawn(async move {
                    let _ = handle_gateway_cbor_stream(n, stream).await;
                });
            }
        });

        let mut registry = mesh::rpc::RpcRegistry::default();
        registry.register_gateway_links(Some(gw_path));

        for (target, expected) in [
            (format!("qmux://{tcp_addr}"), "via-qmux-tcp"),
            (format!("mux+unix://{}", uds_path.display()), "via-mux-unix"),
        ] {
            let endpoint = registry.resolve_destination(&target, None).unwrap().unwrap();
            let reply = registry
                .call(
                    &endpoint,
                    &TaggedRecord {
                        component: NameOrTag::Name("echo".to_owned()),
                        method: NameOrTag::Name("ping".to_owned()),
                        id: Some(json!(11)),
                        env: [(NameOrTag::Name("msg".to_owned()), json!(expected))]
                            .into_iter()
                            .collect(),
                        ..Default::default()
                    },
                    None,
                    Duration::from_secs(3),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                reply.result,
                Some(json!({"component": "echo", "method": "ping", "echo": expected}))
            );
        }

        // Also exercise gateway forwarding to qmux:// and mux+unix:// via `to`.
        for (to, msg) in [
            (format!("qmux://{tcp_addr}"), "gw-qmux-tcp"),
            (format!("mux+unix://{}", uds_path.display()), "gw-mux-unix"),
        ] {
            let endpoint = registry
                .resolve_destination("quic://ignored", None)
                .unwrap()
                .unwrap();
            let reply = registry
                .call(
                    &endpoint,
                    &TaggedRecord {
                        component: NameOrTag::Name("echo".to_owned()),
                        method: NameOrTag::Name("ping".to_owned()),
                        id: Some(json!(12)),
                        to: Some(json!(to)),
                        env: [(NameOrTag::Name("msg".to_owned()), json!(msg))]
                            .into_iter()
                            .collect(),
                        ..Default::default()
                    },
                    None,
                    Duration::from_secs(3),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                reply.result,
                Some(json!({"component": "echo", "method": "ping", "echo": msg}))
            );
        }

        gw_task.abort();
        tcp_task.abort();
        uds_task.abort();
    }

    #[tokio::test]
    async fn gateway_and_probe_start_work_across_quic_qmux_and_via_circuit() {
        let dir = tempfile::tempdir().unwrap();
        let node = MeshNode::new(Some(dir.path().to_path_buf()), None);
        node.mesh_services.register(
            "echo",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(DirectEcho)),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "echo".to_owned(),
            },
        );

        let quic_listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let quic_addr = quic_listener.local_addr().unwrap();
        let quic_task = spawn_quic_listener(node.clone(), quic_listener);

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_task = spawn_qmux_tcp_listener(node.clone(), tcp_listener);

        let uds_path = dir.path().join("probe.mux.sock");
        let uds_listener = tokio::net::UnixListener::bind(&uds_path).unwrap();
        let uds_task = spawn_qmux_uds_listener(node.clone(), uds_listener);

        // Mock relay hop for via://<relay_addr>:02 -> quic_addr
        let relay_in = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_in.local_addr().unwrap();
        let relay_out = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        relay_out.connect(quic_addr).await.unwrap();
        let client_addr: Arc<tokio::sync::Mutex<Option<std::net::SocketAddr>>> =
            Arc::new(tokio::sync::Mutex::new(None));

        let ri = relay_in.clone();
        let ro = relay_out.clone();
        let ca = client_addr.clone();
        let up_task = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            while let Ok((len, from)) = ri.recv_from(&mut buf).await {
                if len > 3 && buf[..3] == [0x40, 0x02, 0x00] {
                    *ca.lock().await = Some(from);
                    let _ = ro.send(&buf[3..len]).await;
                }
            }
        });
        let di = relay_out.clone();
        let do_ = relay_in.clone();
        let ca2 = client_addr.clone();
        let down_task = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            while let Ok(len) = di.recv(&mut buf).await {
                if let Some(peer) = *ca2.lock().await {
                    let mut wrapped = vec![0x40, 0x09, 0x00];
                    wrapped.extend_from_slice(&buf[..len]);
                    let _ = do_.send_to(&wrapped, peer).await;
                }
            }
        });

        let gw_path = dir.path().join("gw-via.sock");
        let gw_listener = tokio::net::UnixListener::bind(&gw_path).unwrap();
        let gw_node = node.clone();
        let gw_task = tokio::spawn(async move {
            loop {
                let (stream, _) = gw_listener.accept().await.unwrap();
                let n = gw_node.clone();
                tokio::spawn(async move {
                    let _ = handle_gateway_cbor_stream(n, stream).await;
                });
            }
        });

        let mut registry = mesh::rpc::RpcRegistry::default();
        registry.register_gateway_links(Some(gw_path));

        // 1. Gateway RPC routed through `via://` relay circuit.
        let via_url = format!("via://{relay_addr}:02");
        let endpoint = registry.resolve_destination(&via_url, None).unwrap().unwrap();
        let via_reply = registry
            .call(
                &endpoint,
                &TaggedRecord {
                    component: NameOrTag::Name("echo".to_owned()),
                    method: NameOrTag::Name("ping".to_owned()),
                    id: Some(json!(20)),
                    env: [(NameOrTag::Name("msg".to_owned()), json!("via-echo"))]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
                None,
                Duration::from_secs(3),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            via_reply.result,
            Some(json!({"component": "echo", "method": "ping", "echo": "via-echo"}))
        );

        // 2. Built-in `probe.start` over `quic://`, `qmux://`, `mux+unix://`, and `via://`.
        let handler = QuicNodeHandler::new(node.clone());
        for (id, peer, dir_str, expected_bytes) in [
            (21_u64, format!("quic://{quic_addr}"), "both", 16_384_u64),
            (22_u64, format!("qmux://{tcp_addr}"), "upload", 8_192_u64),
            (
                23_u64,
                format!("mux+unix://{}", uds_path.display()),
                "download",
                8_192_u64,
            ),
            (24_u64, via_url.clone(), "both", 16_384_u64),
        ] {
            let reply = handler
                .handle_record(TaggedRecord {
                    component: NameOrTag::Name("probe".to_owned()),
                    method: NameOrTag::Name("start".to_owned()),
                    id: Some(json!(id)),
                    env: [
                        (NameOrTag::Name("peer".to_owned()), json!(peer)),
                        (NameOrTag::Name("bytes".to_owned()), json!(8192)),
                        (NameOrTag::Name("packet_size".to_owned()), json!(512)),
                        (NameOrTag::Name("direction".to_owned()), json!(dir_str)),
                        (NameOrTag::Name("verify".to_owned()), json!(true)),
                    ]
                    .into_iter()
                    .collect(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .unwrap();
            let res = reply.result.expect("probe result");
            assert_eq!(res["status"], "ok", "probe failed for {dir_str}: {res}");
            assert_eq!(res["received_bytes"], expected_bytes);
        }

        gw_task.abort();
        up_task.abort();
        down_task.abort();
        quic_task.abort();
        tcp_task.abort();
        uds_task.abort();
    }

    #[tokio::test]
    async fn gateway_egress_resolves_fqdn_authenticates_quic_and_translates_encoding() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let devices_dir = dir.path().join("devices");
        std::fs::create_dir_all(devices_dir.join("lora1-slot")).unwrap();

        // 1. Start a remote authenticated QUIC peer (require_auth=true) with its own P-256 key.
        let peer_pub = [0x03u8; quic_link::PUBLIC_KEY_COMPRESSED_LEN];
        let peer_vip = std::net::Ipv6Addr::from(quic_link::vip6_from_public_key(&peer_pub));
        let peer_listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();

        // 2. Start a local JSON-RPC-only UDS peer to exercise encoding translation by ssh-mesh.
        let json_sock = dir.path().join("legacy.sock");
        let json_listener = tokio::net::UnixListener::bind(&json_sock).unwrap();
        let json_task = tokio::spawn(async move {
            let (stream, _) = json_listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["jsonrpc"], "2.0");
            assert_eq!(req["method"], "legacy.ping");
            let resp = json!({"jsonrpc": "2.0", "id": req["id"], "result": {"translated": true}});
            write
                .write_all(format!("{resp}\n").as_bytes())
                .await
                .unwrap();
            write.flush().await.unwrap();
        });

        // Write managed `device.toml` for lora1 and flat TOML for legacy-json peer.
        std::fs::write(
            devices_dir.join("lora1-slot/device.toml"),
            format!(
                r#"
generation = 1
[identity]
name = "lora1"
public_key = "{}"
vip6 = "{}"
device_type = "esp32c6"

[endpoints]
udp = "{}"
"#,
                peer_pub.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                peer_vip,
                peer_addr
            ),
        )
        .unwrap();
        std::fs::write(
            devices_dir.join("legacy.toml"),
            format!(
                r#"
name = "legacy"
domain = "mesh"
encoding = "json-rpc"

[endpoints]
uds = "{}"
"#,
                json_sock.display()
            ),
        )
        .unwrap();

        // 3. Create ssh-mesh gateway node and provision the derived node_secret onto lora1.
        let gw_base = dir.path().join("gw");
        let node = MeshNode::new(
            Some(gw_base),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![devices_dir.clone()],
                ..Default::default()
            }),
        );
        let peer_node_secret = node
            .peers
            .identity()
            .derive_peer_node_secret(&peer_pub)
            .unwrap();
        let peer_server = peer_listener.with_crypto(quic_link::mux::QuicUdpServerCrypto {
            provider: quic_link::CryptoProvider::rust_crypto(),
            local_public_key: Some(peer_pub),
            node_secret: Some(peer_node_secret),
            send_api_key: None,
            require_auth: true,
            random_source: std::sync::Arc::new(|| [0x77u8; quic_link::ASSOCIATION_RANDOM_LEN]),
        });
        let peer_task = tokio::spawn(serve_records_listener(peer_server, Arc::new(DirectEcho)));

        let gw_sock = dir.path().join("ssh-mesh.sock");
        let gw_listener = tokio::net::UnixListener::bind(&gw_sock).unwrap();
        let gw_node = node.clone();
        let gw_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = gw_listener.accept().await else {
                    break;
                };
                let n = gw_node.clone();
                tokio::spawn(async move {
                    let _ = handle_gateway_cbor_stream(n, stream).await;
                });
            }
        });

        // 4. Unprivileged keyless client calls bare FQDN `lora1.mesh` via UDS gateway.
        let registry = mesh::rpc::RpcRegistry::with_gateway_links(Some(gw_sock.clone()));
        let lora_ep = registry
            .resolve_destination("lora1.mesh", None)
            .unwrap()
            .unwrap();
        let reply = registry
            .call(
                &lora_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("sys".to_owned()),
                    method: NameOrTag::Name("status".to_owned()),
                    id: Some(json!(41)),
                    ..Default::default()
                },
                None,
                Duration::from_secs(4),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply.result,
            Some(json!({"component": "sys", "echo": null, "method": "status"}))
        );

        // 5. Same client calls `legacy.mesh` (CBOR to gateway, JSON-RPC to backend).
        let legacy_ep = registry
            .resolve_destination("legacy.mesh", None)
            .unwrap()
            .unwrap();
        let translated = registry
            .call(
                &legacy_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("legacy".to_owned()),
                    method: NameOrTag::Name("ping".to_owned()),
                    id: Some(json!(42)),
                    ..Default::default()
                },
                None,
                Duration::from_secs(3),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(translated.result, Some(json!({"translated": true})));
        json_task.await.unwrap();

        // 6. Inspect peers.identity / peers.list / peers.resolve (no secrets exposed).
        let local_stream = tokio::net::UnixStream::connect(&gw_sock).await.unwrap();
        let id_reply = call_stream(
            local_stream,
            &TaggedRecord {
                component: NameOrTag::Name("peers".to_owned()),
                method: NameOrTag::Name("identity".to_owned()),
                id: Some(json!(43)),
                ..Default::default()
            },
            None,
            &RpcEncoding::TaggedCbor,
        )
        .await
        .unwrap()
        .unwrap();
        let id_val = id_reply.result.unwrap();
        assert!(id_val.get("public_key").and_then(Value::as_str).is_some());
        assert!(id_val.get("node_secret").is_none());
        assert!(id_val.get("control_root").is_none());

        let resolve_stream = tokio::net::UnixStream::connect(&gw_sock).await.unwrap();
        let res_reply = call_stream(
            resolve_stream,
            &TaggedRecord {
                component: NameOrTag::Name("peers".to_owned()),
                method: NameOrTag::Name("resolve".to_owned()),
                id: Some(json!(44)),
                env: [(NameOrTag::Name("dest".to_owned()), json!("lora1.mesh"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            None,
            &RpcEncoding::TaggedCbor,
        )
        .await
        .unwrap()
        .unwrap();
        let resolved_json = res_reply.result.unwrap();
        assert_eq!(resolved_json["name"], json!("lora1"));
        assert_eq!(resolved_json["authenticated"], json!(true));
        assert!(resolved_json.get("secret").is_none());

        // 7. A second ssh-mesh node with a different MasterSecret must be rejected by lora1.
        let rogue_base = dir.path().join("rogue");
        let rogue_node = MeshNode::new(
            Some(rogue_base),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![devices_dir],
                ..Default::default()
            }),
        );
        let rogue_sock = dir.path().join("rogue.sock");
        let rogue_listener = tokio::net::UnixListener::bind(&rogue_sock).unwrap();
        let rogue_task = tokio::spawn(async move {
            if let Ok((stream, _)) = rogue_listener.accept().await {
                let _ = handle_gateway_cbor_stream(rogue_node, stream).await;
            }
        });
        let rogue_reg = mesh::rpc::RpcRegistry::with_gateway_links(Some(rogue_sock));
        let rogue_ep = rogue_reg
            .resolve_destination("lora1.mesh", None)
            .unwrap()
            .unwrap();
        let rogue_res = rogue_reg
            .call(
                &rogue_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("sys".to_owned()),
                    method: NameOrTag::Name("status".to_owned()),
                    id: Some(json!(45)),
                    ..Default::default()
                },
                None,
                Duration::from_millis(350),
            )
            .await;
        assert!(
            rogue_res.is_err(),
            "gateway with mismatched MasterSecret must not authenticate to lora1"
        );

        rogue_task.abort();
        gw_task.abort();
        peer_task.abort();
    }

    #[tokio::test]
    async fn discovery_syncs_from_multiple_servers_verifies_identities_and_feeds_egress() {
        use crate::auth::load_or_generate_keys_save;
        use crate::discovery::{
            DiscoveryConfig, DiscoveryObservation, encode_discovery_nodes_header,
            encode_discovery_nodes_request, sign_local_announce,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let lmesh_sock = dir.path().join("lmesh.mux.sock");
        let state_dir = dir.path().join("disc-state");

        let nan_key = load_or_generate_keys_save(&dir.path().join("k-nan"));
        let cloud_key = load_or_generate_keys_save(&dir.path().join("k-cloud"));

        // 1. Mock local `lmesh` discovery server over qmux UDS serving 1 valid peer + 1 tampered peer.
        let nan_announce =
            sign_local_announce(&nan_key, Some("nanpeer"), Some("mesh"), 5228, None, 33).unwrap();
        let mut tampered_announce = nan_announce.clone();
        *tampered_announce.last_mut().unwrap() ^= 0xff;
        let lmesh_listener = tokio::net::UnixListener::bind(&lmesh_sock).unwrap();
        let lmesh_task = tokio::spawn(async move {
            if let Ok((stream, _)) = lmesh_listener.accept().await {
                let (mux, mut acceptor) =
                    quic_mux::TokioMux::server(stream, quic_mux::TokioMuxConfig::default());
                if let Some(mut s) = acceptor.accept().await {
                    let mut req = Vec::new();
                    let _ = s.read_to_end(&mut req).await;
                    let mut resp = encode_discovery_nodes_header(1).unwrap();
                    let valid_obs = DiscoveryObservation {
                        record: nan_announce,
                        peer_mac: Some([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]),
                        rssi_dbm: Some(-42),
                        channel: Some(6),
                        received_us: None,
                        bearer: "nan".into(),
                        last_seen_ms: None,
                        age_ms: Some(50),
                        origin_crawled: false,
                        retained: true,
                        via: None,
                    };
                    let bad_obs = DiscoveryObservation {
                        record: tampered_announce,
                        peer_mac: Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
                        rssi_dbm: Some(-90),
                        channel: Some(6),
                        received_us: None,
                        bearer: "now".into(),
                        last_seen_ms: None,
                        age_ms: None,
                        origin_crawled: false,
                        retained: false,
                        via: None,
                    };
                    resp.extend_from_slice(&valid_obs.encode().unwrap());
                    resp.extend_from_slice(&bad_obs.encode().unwrap());
                    resp.extend_from_slice(crate::discovery::DISCOVERY_NODES_END);
                    let _ = s.write_all(&resp).await;
                    let _ = s.shutdown().await;
                }
                drop(mux);
            }
        });

        // 2. Remote `ssh-mesh` discovery server over qmux/TCP advertising `cloudpeer.mesh`
        //    (verifies ssh-mesh <-> ssh-mesh control-plane discovery sync without any local radio).
        let remote_disc_node = MeshNode::new(
            Some(dir.path().join("remote-disc")),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![dir.path().join("empty")],
                discovery: DiscoveryConfig {
                    disable_default_servers: true,
                    ..Default::default()
                },
                ..Default::default()
            }),
        );
        let cloud_announce =
            sign_local_announce(&cloud_key, Some("cloudpeer"), Some("mesh"), 5228, None, 70)
                .unwrap();
        remote_disc_node
            .discovery
            .observe_announce(
                &cloud_announce,
                "control-plane",
                "remote-gw",
                "udp",
                None,
                Some("quic://10.20.30.40:5228".into()),
                None,
                None,
                false,
                true,
                None,
            )
            .unwrap();
        let remote_qmux_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote_qmux_addr = remote_qmux_tcp.local_addr().unwrap();
        let remote_disc_task = spawn_qmux_tcp_listener(remote_disc_node, remote_qmux_tcp);

        // 3. Local `ssh-mesh` node configured with 3 discovery servers: local lmesh,
        //    remote ssh-mesh qmux/TCP, and one missing UDS socket (graceful degradation).
        let missing_sock = dir.path().join("missing-lmesh.mux.sock");
        let node = MeshNode::new(
            Some(dir.path().join("gw")),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![dir.path().join("empty")],
                discovery: DiscoveryConfig {
                    servers: vec![
                        format!("qmux://{}", lmesh_sock.display()),
                        format!("qmux://{remote_qmux_addr}"),
                        format!("qmux://{}", missing_sock.display()),
                    ],
                    disable_default_servers: true,
                    state_dir: Some(state_dir),
                    ..Default::default()
                },
                ..Default::default()
            }),
        );

        let gw_sock = dir.path().join("ssh-mesh.sock");
        let gw_listener = tokio::net::UnixListener::bind(&gw_sock).unwrap();
        let gw_node = node.clone();
        let gw_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = gw_listener.accept().await else {
                    break;
                };
                let n = gw_node.clone();
                tokio::spawn(async move {
                    let _ = handle_gateway_cbor_stream(n, stream).await;
                });
            }
        });

        let scan_stream = tokio::net::UnixStream::connect(&gw_sock).await.unwrap();
        let scan_reply = call_stream(
            scan_stream,
            &TaggedRecord {
                component: NameOrTag::Name("discovery".into()),
                method: NameOrTag::Name("scan".into()),
                id: Some(json!(1)),
                env: [(NameOrTag::Name("duration_ms".into()), json!(200))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            None,
            &RpcEncoding::TaggedCbor,
        )
        .await
        .unwrap()
        .unwrap();
        let scan_res = scan_reply.result.unwrap();
        assert_eq!(scan_res["observed"], json!(2));
        let sources = scan_res["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 3);
        assert_eq!(sources[0]["status"], json!("ok"));
        assert_eq!(sources[1]["status"], json!("ok"));
        assert_eq!(sources[2]["status"], json!("unavailable"));

        // Both verified peers are now in `PeerRegistry` (tampered peer rejected).
        assert!(node.peers.resolve("nanpeer.mesh").is_some());
        assert!(node.peers.resolve("cloudpeer.mesh").is_some());

        // `ssh-mesh` re-serves its merged database over standard `discovery.nodes` qmux stream.
        let qmux_sock = dir.path().join("ssh-mesh.mux.sock");
        let qmux_listener = tokio::net::UnixListener::bind(&qmux_sock).unwrap();
        let qmux_task = spawn_qmux_uds_listener(node.clone(), qmux_listener);
        let (qmux_client, _acc) = mesh::QuicMuxClient::connect_uds(&qmux_sock).await.unwrap();
        let mut s = qmux_client.open_mux_stream().await.unwrap();
        s.write_all(&encode_discovery_nodes_request(7, 0, true, false).unwrap())
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let mut raw_nodes = Vec::new();
        s.read_to_end(&mut raw_nodes).await.unwrap();
        let streamed_rows = crate::discovery::decode_discovery_nodes_stream(&raw_nodes).unwrap();
        assert_eq!(streamed_rows.len(), 2);

        qmux_task.abort();
        gw_task.abort();
        remote_disc_task.abort();
        lmesh_task.abort();
    }

    #[tokio::test]
    async fn generic_files_api_streaming_sync_and_on_demand_discovery_e2e() {
        use crate::discovery::{DiscoveryConfig, sign_local_announce};

        let dir = tempfile::tempdir().unwrap();
        let peer1_key = crate::auth::load_or_generate_keys_save(&dir.path().join("peer1"));
        let peer2_key = crate::auth::load_or_generate_keys_save(&dir.path().join("peer2"));
        let peer3_key = crate::auth::load_or_generate_keys_save(&dir.path().join("peer3"));
        let wire1 = sign_local_announce(&peer1_key, Some("esp1"), Some("mesh"), 5228, None, 11)
            .unwrap();
        let wire2 = sign_local_announce(&peer2_key, Some("esp2"), Some("mesh"), 5228, None, 22)
            .unwrap();
        let wire3 = sign_local_announce(&peer3_key, Some("esp3"), Some("mesh"), 5228, None, 33)
            .unwrap();
        let wire1_hex: String = wire1.iter().map(|b| format!("{b:02x}")).collect();
        let wire3_hex: String = wire3.iter().map(|b| format!("{b:02x}")).collect();
        let id1 = crate::discovery::AnnounceRecord::decode(&wire1)
            .unwrap()
            .canonical_id()
            .unwrap();
        let id2 = crate::discovery::AnnounceRecord::decode(&wire2)
            .unwrap()
            .canonical_id()
            .unwrap();
        let id3 = crate::discovery::AnnounceRecord::decode(&wire3)
            .unwrap()
            .canonical_id()
            .unwrap();

        // Node B serves `files` (component 15) and `discovery.nodes` over qmux/TCP.
        let node_b = MeshNode::new(
            Some(dir.path().join("node_b")),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![dir.path().join("empty_b")],
                discovery: DiscoveryConfig {
                    disable_default_servers: true,
                    ..Default::default()
                },
                ..Default::default()
            }),
        );
        node_b
            .discovery
            .observe_announce(
                &wire2,
                "cloud-b",
                "node_b",
                "udp",
                None,
                Some("quic://10.0.0.22:5228".into()),
                None,
                None,
                false,
                true,
                None,
            )
            .unwrap();
        let tcp_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = tcp_b.local_addr().unwrap();
        let task_b = spawn_qmux_tcp_listener(node_b.clone(), tcp_b);

        // Node A points at Node B (discovery files automatically live under `<node_a>/files/discovery/`).
        let node_a = MeshNode::new(
            Some(dir.path().join("node_a")),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![dir.path().join("empty_a")],
                discovery: DiscoveryConfig {
                    servers: vec![format!("qmux://{addr_b}")],
                    disable_default_servers: true,
                    ..Default::default()
                },
                ..Default::default()
            }),
        );

        let call = |node: MeshNode, req: TaggedRecord| async move {
            QuicNodeHandler::new(node).handle_record(req).await.unwrap().unwrap()
        };

        // 1. Generic `files.put` (component 15) stores a verified discovery record under `discovery/<id1>.json`,
        //    plus an arbitrary generic file `cfg_ep` (ESP-style 6-byte name).
        let peer1_doc = serde_json::to_vec(&json!({
            "device_id": id1,
            "raw_announce": wire1_hex,
            "endpoint": "quic://10.0.0.11:5228",
            "paths": [{
                "source": "manual",
                "reporter": "manual",
                "bearer": "udp",
                "endpoint": "quic://10.0.0.11:5228",
                "last_seen_ms": 1_700_000_000_000u64,
                "origin_crawled": false,
                "retained": true,
            }]
        }))
        .unwrap();
        let put_disc = call(
            node_a.clone(),
            TaggedRecord {
                component: NameOrTag::Tag(crate::files::FILES_COMPONENT as u32),
                method: NameOrTag::Tag(crate::files::METHOD_PUT as u32),
                id: Some(json!(1)),
                env: [
                    (NameOrTag::Name("name".into()), json!(format!("discovery/{id1}.json"))),
                    (
                        NameOrTag::Name("data".into()),
                        json!(format!("hex:{}", crate::files::hex_encode(&peer1_doc))),
                    ),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        )
        .await;
        assert!(put_disc.error.is_none());
        assert_eq!(put_disc.result.unwrap()["version"], json!(1));
        assert!(node_a.peers.resolve("esp1.mesh").is_some());

        // 2. Streaming `files.write` and `files.read` over qmux/TCP to Node B.
        let (qmux_b, _acc) = mesh::QuicMuxClient::connect_tcp(&addr_b.to_string())
            .await
            .unwrap();
        let mut ws = qmux_b.open_mux_stream().await.unwrap();
        let write_req = TaggedRecord {
            component: NameOrTag::Name("files".into()),
            method: NameOrTag::Name("write".into()),
            id: Some(json!(10)),
            env: [
                (NameOrTag::Name("name".into()), json!("cfg_ep")),
                (NameOrTag::Name("size".into()), json!(8)),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let write_frame = mesh::wire::exchange_cbor_stream(&mut ws, &write_req, b"epoch001")
            .await
            .unwrap();
        assert!(write_frame.record.error.is_none());
        assert_eq!(write_frame.record.result.unwrap()["version"], json!(1));

        let mut rs = qmux_b.open_mux_stream().await.unwrap();
        let read_req = TaggedRecord {
            component: NameOrTag::Name("files".into()),
            method: NameOrTag::Name("read".into()),
            id: Some(json!(11)),
            env: [(NameOrTag::Name("name".into()), json!("cfg_ep"))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let read_frame = mesh::wire::exchange_cbor_stream(&mut rs, &read_req, b"")
            .await
            .unwrap();
        assert!(read_frame.record.error.is_none());
        assert_eq!(read_frame.body, b"epoch001");

        // 3. Bidirectional generic `files.sync prefix=discovery/ direction=both` between Node A and Node B:
        //    pulls `discovery/<id2>.json` from B and pushes `discovery/<id1>.json` to B.
        let sync1 = call(
            node_a.clone(),
            TaggedRecord {
                component: NameOrTag::Name("files".into()),
                method: NameOrTag::Name("sync".into()),
                id: Some(json!(20)),
                env: [
                    (NameOrTag::Name("server".into()), json!(format!("qmux://{addr_b}"))),
                    (NameOrTag::Name("prefix".into()), json!("discovery/")),
                    (NameOrTag::Name("direction".into()), json!("both")),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        )
        .await;
        assert!(sync1.error.is_none());
        let sync1_res = sync1.result.unwrap();
        assert_eq!(sync1_res["pulled"], json!(1));
        assert_eq!(sync1_res["pushed"], json!(1));
        assert!(node_a.peers.resolve("esp2.mesh").is_some());
        assert!(node_b.peers.resolve("esp1.mesh").is_some());

        // Immediate second sync uses cursors + sha256/origin -> 0 pulled, 0 pushed.
        let sync2 = call(
            node_a.clone(),
            TaggedRecord {
                component: NameOrTag::Name("files".into()),
                method: NameOrTag::Name("sync".into()),
                id: Some(json!(21)),
                env: [
                    (NameOrTag::Name("server".into()), json!(format!("qmux://{addr_b}"))),
                    (NameOrTag::Name("prefix".into()), json!("discovery/")),
                    (NameOrTag::Name("direction".into()), json!("both")),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        )
        .await;
        let sync2_res = sync2.result.unwrap();
        assert_eq!(sync2_res["pulled"], json!(0));
        assert_eq!(sync2_res["pushed"], json!(0));

        // 4. Direct same-UID `lmesh` file drop into `<files_root>/discovery/lmesh/<id3>.json` is
        //    immediately visible via BOTH `files.list` and `peers.resolve`!
        let lmesh_dir = node_a.files.root_dir().join("discovery/lmesh");
        std::fs::create_dir_all(&lmesh_dir).unwrap();
        std::fs::write(
            lmesh_dir.join(format!("{id3}.json")),
            serde_json::to_vec_pretty(&json!({
                "device_id": id3,
                "raw_announce": wire3_hex,
                "endpoint": "espnow://aa:bb:cc:dd:ee:03",
                "paths": [{
                    "source": "lmesh",
                    "reporter": "lmesh",
                    "bearer": "now",
                    "peer_mac": "aa:bb:cc:dd:ee:03",
                    "endpoint": "espnow://aa:bb:cc:dd:ee:03",
                    "rssi_dbm": -38,
                    "channel": 6,
                    "last_seen_ms": 1_700_000_000_000u64,
                    "origin_crawled": false,
                    "retained": true,
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let list_disc = call(
            node_a.clone(),
            TaggedRecord {
                component: NameOrTag::Name("files".into()),
                method: NameOrTag::Name("list".into()),
                id: Some(json!(22)),
                env: [(NameOrTag::Name("prefix".into()), json!("discovery/"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
        )
        .await;
        let entries = list_disc.result.unwrap()["entries"].as_array().unwrap().clone();
        assert!(entries.iter().any(|e| e["name"] == json!(format!("discovery/lmesh/{id3}.json"))));
        assert!(node_a.peers.resolve("esp3.mesh").is_some());

        // 5. Generic `files.remove` removes `discovery/<id2>.json`, then on-demand
        //    `peers.resolve dest=esp2.mesh discover=true` re-discovers it from Node B!
        let rm_reply = call(
            node_a.clone(),
            TaggedRecord {
                component: NameOrTag::Name("files".into()),
                method: NameOrTag::Name("remove".into()),
                id: Some(json!(23)),
                env: [(NameOrTag::Name("name".into()), json!(format!("discovery/{id2}.json")))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
        )
        .await;
        assert!(rm_reply.error.is_none());
        assert!(node_a.peers.resolve("esp2.mesh").is_none());

        let on_demand = call(
            node_a.clone(),
            TaggedRecord {
                component: NameOrTag::Name("peers".into()),
                method: NameOrTag::Name("resolve".into()),
                id: Some(json!(24)),
                env: [
                    (NameOrTag::Name("dest".into()), json!("esp2.mesh")),
                    (NameOrTag::Name("discover".into()), json!(true)),
                    (NameOrTag::Name("duration_ms".into()), json!(100)),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        )
        .await;
        assert!(on_demand.error.is_none());
        assert_eq!(on_demand.result.unwrap()["name"], json!("esp2"));

        task_b.abort();
    }

    struct LocalTestEnvGuard {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl LocalTestEnvGuard {
        fn set(vars: &[(&'static str, &std::path::Path)]) -> Self {
            let mut saved = Vec::with_capacity(vars.len());
            for (key, value) in vars {
                saved.push((*key, std::env::var_os(key)));
                unsafe {
                    std::env::set_var(key, value);
                }
            }
            Self { saved }
        }
    }

    impl Drop for LocalTestEnvGuard {
        fn drop(&mut self) {
            for (key, prev) in self.saved.drain(..).rev() {
                unsafe {
                    match prev {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
    }

    fn write_test_tools_schema(schema_root: &std::path::Path, service: &str, tools: Value) {
        let dir = schema_root.join(service);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tools.json"),
            serde_json::to_vec_pretty(&tools).unwrap(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn dispatch_local_resolves_numeric_component_tag_and_prefers_fval_seqpacket() {
        let _env_lock = crate::test_utils::TEST_MUTEX.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let schema_root = dir.path().join("schemas");
        let run_base = dir.path().join("run");
        let svc_dir = run_base.join("demo_fval");
        std::fs::create_dir_all(&svc_dir).unwrap();
        write_test_tools_schema(
            &schema_root,
            "demo_fval",
            json!([{
                "name": "demo_fval.ping",
                "x-component-index": 1901,
                "x-method-index": 1,
                "inputSchema": {
                    "properties": {
                        "msg": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "string"}
                    }
                }
            }]),
        );
        let _env_guard = LocalTestEnvGuard::set(&[
            ("MESH_SCHEMA_DIR", &schema_root),
            ("MESH_RUN_BASE", &run_base),
        ]);

        // Bind both `.sock` (should NOT be used) and `.sock.fval` (preferred).
        let _dummy_stream =
            tokio::net::UnixListener::bind(svc_dir.join("mesh.sock")).unwrap();
        let fval_listener =
            mesh::seqpacket::UnixSeqpacketListener::bind(svc_dir.join("mesh.sock.fval"))
                .unwrap();
        let fval_task = tokio::spawn(async move {
            let conn = fval_listener.accept().await.unwrap();
            let (rec, _fds) = conn.recv_cbor_record().await.unwrap().unwrap();
            assert_eq!(rec.component, NameOrTag::Tag(1901));
            assert_eq!(rec.method, NameOrTag::Tag(1));
            assert_eq!(rec.env.get(&NameOrTag::Tag(1)), Some(&json!("hello")));
            let reply = response_ok(rec.id.unwrap(), json!({"transport": "fval", "echo": "hello"}));
            conn.send_cbor_record(&reply, &[]).await.unwrap();
        });

        let node = MeshNode::new(Some(dir.path().join("node")), None);
        assert!(node.mesh_services.service("demo_fval").is_err());

        let reply = QuicNodeHandler::new(node)
            .handle_record(TaggedRecord {
                component: NameOrTag::Tag(1901),
                method: NameOrTag::Tag(1),
                id: Some(json!(11)),
                env: [(NameOrTag::Tag(1), json!("hello"))].into_iter().collect(),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            reply.result,
            Some(json!({"transport": "fval", "echo": "hello"}))
        );
        fval_task.await.unwrap();
    }

    #[tokio::test]
    async fn dispatch_local_translates_numeric_tag_to_json_rpc_stream() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let _env_lock = crate::test_utils::TEST_MUTEX.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let schema_root = dir.path().join("schemas");
        let run_base = dir.path().join("run");
        let svc_dir = run_base.join("demo_json");
        std::fs::create_dir_all(&svc_dir).unwrap();
        write_test_tools_schema(
            &schema_root,
            "demo_json",
            json!([{
                "name": "demo_json.echo",
                "x-component-index": 1902,
                "x-method-index": 2,
                "inputSchema": {
                    "properties": {
                        "text": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "string"}
                    }
                }
            }]),
        );
        let _env_guard = LocalTestEnvGuard::set(&[
            ("MESH_SCHEMA_DIR", &schema_root),
            ("MESH_RUN_BASE", &run_base),
        ]);

        let stream_listener =
            tokio::net::UnixListener::bind(svc_dir.join("mesh.sock")).unwrap();
        let json_task = tokio::spawn(async move {
            let (stream, _) = stream_listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["jsonrpc"], json!("2.0"));
            assert_eq!(req["method"], json!("demo_json.echo"));
            assert_eq!(req["params"]["text"], json!("hello"));
            let resp = json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {"echoed": "hello"}
            });
            let mut stream = reader.into_inner();
            stream
                .write_all(format!("{resp}\n").as_bytes())
                .await
                .unwrap();
            stream.flush().await.unwrap();
        });

        let node = MeshNode::new(Some(dir.path().join("node")), None);
        let reply = QuicNodeHandler::new(node)
            .handle_record(TaggedRecord {
                component: NameOrTag::Tag(1902),
                method: NameOrTag::Tag(2),
                id: Some(json!(22)),
                env: [(NameOrTag::Tag(1), json!("hello"))].into_iter().collect(),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.id, Some(json!(22)));
        assert_eq!(reply.result, Some(json!({"echoed": "hello"})));
        json_task.await.unwrap();
    }

    #[tokio::test]
    async fn dispatch_local_activates_missing_component_via_router_activator() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct MockActivator {
            run_base: std::path::PathBuf,
            calls: Arc<AtomicUsize>,
            server_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
        }

        #[async_trait]
        impl crate::router::Activator for MockActivator {
            async fn activate(&self, to: &Address, caller: &Caller) -> Result<()> {
                assert!(caller.local);
                self.calls.fetch_add(1, Ordering::SeqCst);
                let svc_dir = self.run_base.join(&to.component);
                std::fs::create_dir_all(&svc_dir)?;
                let listener =
                    mesh::seqpacket::UnixSeqpacketListener::bind(svc_dir.join("mesh.sock.fval"))?;
                let task = tokio::spawn(async move {
                    let conn = listener.accept().await.unwrap();
                    let (rec, _fds) = conn.recv_cbor_record().await.unwrap().unwrap();
                    let reply = response_ok(rec.id.unwrap(), json!({"activated": true}));
                    conn.send_cbor_record(&reply, &[]).await.unwrap();
                });
                *self.server_task.lock().unwrap() = Some(task);
                Ok(())
            }
        }

        let _env_lock = crate::test_utils::TEST_MUTEX.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let schema_root = dir.path().join("schemas");
        let run_base = dir.path().join("run");
        write_test_tools_schema(
            &schema_root,
            "demo_act",
            json!([{
                "name": "demo_act.ping",
                "x-component-index": 1903,
                "x-method-index": 1,
                "inputSchema": {
                    "properties": {
                        "msg": {"type": "string", "x-protobuf-index": 1, "x-protobuf-type": "string"}
                    }
                }
            }]),
        );
        let _env_guard = LocalTestEnvGuard::set(&[
            ("MESH_SCHEMA_DIR", &schema_root),
            ("MESH_RUN_BASE", &run_base),
        ]);

        let calls = Arc::new(AtomicUsize::new(0));
        let activator = Arc::new(MockActivator {
            run_base: run_base.clone(),
            calls: calls.clone(),
            server_task: Mutex::new(None),
        });
        let mut node = MeshNode::new(Some(dir.path().join("node")), None);
        node.router = Arc::new(crate::router::Router {
            table: node.router.table.clone(),
            client: node.router.client.clone(),
            locator: node.router.locator.clone(),
            activator: Some(activator.clone()),
            hooks: node.router.hooks.clone(),
        });

        let reply = QuicNodeHandler::new(node)
            .handle_record(TaggedRecord {
                component: NameOrTag::Tag(1903),
                method: NameOrTag::Tag(1),
                id: Some(json!(33)),
                env: [(NameOrTag::Tag(1), json!("wake"))].into_iter().collect(),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(reply.result, Some(json!({"activated": true})));
        let task = activator.server_task.lock().unwrap().take().unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn gateway_cbor_stream_dispatches_local_numeric_component_without_to() {
        let _env_lock = crate::test_utils::TEST_MUTEX.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let schema_root = dir.path().join("schemas");
        let run_base = dir.path().join("run");
        let svc_dir = run_base.join("demo_gw");
        std::fs::create_dir_all(&svc_dir).unwrap();
        write_test_tools_schema(
            &schema_root,
            "demo_gw",
            json!([{
                "name": "demo_gw.status",
                "x-component-index": 1904,
                "x-method-index": 1,
                "inputSchema": {"properties": {}}
            }]),
        );
        let _env_guard = LocalTestEnvGuard::set(&[
            ("MESH_SCHEMA_DIR", &schema_root),
            ("MESH_RUN_BASE", &run_base),
        ]);

        let fval_listener =
            mesh::seqpacket::UnixSeqpacketListener::bind(svc_dir.join("mesh.sock.fval"))
                .unwrap();
        let fval_task = tokio::spawn(async move {
            let conn = fval_listener.accept().await.unwrap();
            let (rec, _fds) = conn.recv_cbor_record().await.unwrap().unwrap();
            let reply = response_ok(rec.id.unwrap(), json!({"service": "demo_gw", "ok": true}));
            conn.send_cbor_record(&reply, &[]).await.unwrap();
        });

        let node = MeshNode::new(Some(dir.path().join("node")), None);
        let gw_sock = dir.path().join("ssh-mesh.sock");
        let gw_listener = tokio::net::UnixListener::bind(&gw_sock).unwrap();
        let gw_task = tokio::spawn(async move {
            let (stream, _) = gw_listener.accept().await.unwrap();
            handle_gateway_cbor_stream(node, stream).await.unwrap();
        });

        let client_stream = tokio::net::UnixStream::connect(&gw_sock).await.unwrap();
        let reply = call_stream(
            client_stream,
            &TaggedRecord {
                component: NameOrTag::Tag(1904),
                method: NameOrTag::Tag(1),
                id: Some(json!(44)),
                to: None,
                ..Default::default()
            },
            None,
            &RpcEncoding::TaggedCbor,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply.id, Some(json!(44)));
        assert_eq!(reply.result, Some(json!({"service": "demo_gw", "ok": true})));

        fval_task.await.unwrap();
        gw_task.await.unwrap();
    }

    #[tokio::test]
    async fn gateway_cbor_stream_handles_lifecycle_notify() {
        let dir = tempfile::tempdir().unwrap();
        let node = MeshNode::new(Some(dir.path().join("node")), None);
        let gw_sock = dir.path().join("mesh.sock");
        let gw_listener = tokio::net::UnixListener::bind(&gw_sock).unwrap();
        let mut rx = mesh::lifecycle::subscribe();
        let gw_task = tokio::spawn(async move {
            let (stream, _) = gw_listener.accept().await.unwrap();
            handle_gateway_cbor_stream(node, stream).await.unwrap();
        });

        let event = mesh::lifecycle::LifecycleEvent {
            action: mesh::lifecycle::LifecycleAction::Unfreeze,
            cause: mesh::lifecycle::LifecycleCause::External,
            observed: false,
        };
        let reply = mesh::lifecycle::notify(&gw_sock, &event).await.unwrap();
        assert!(reply.success, "{reply:?}");

        let observed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match rx.recv().await {
                    Ok(ev) if ev == event => return ev,
                    Ok(_) => continue,
                    Err(err) => panic!("lifecycle bus closed: {err}"),
                }
            }
        })
        .await
        .expect("timed out waiting for lifecycle event");
        assert_eq!(observed, event);
        gw_task.await.unwrap();
    }
}
