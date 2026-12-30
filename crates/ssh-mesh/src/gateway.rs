//! Transport-agnostic mesh gateway dispatch, local schema/FVal4 forwarding,
//! multi-scheme egress forwarding, and built-in node RPC handlers
//! (`files.*`, `discovery.*`, `peers.*`, `probe.start`).

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde_json::Value;
use tracing::{debug, warn};

use crate::{
    MeshNode,
    mesh_rest::{MeshService, dispatch},
    router::{Address, Caller, Destination, Endpoint, Ingress, StreamRequest},
};
use mesh::{
    client::{MeshClient, MeshStream, MeshTarget, call_record},
    rpc::{RpcEncoding, call_seqpacket_record, call_stream},
    tagged::{NameOrTag, RecordKind, TaggedCatalog, TaggedRecord},
    wire::TaggedRecordHandler,
};
use quic_link::AssocCryptoConfig;

const SSH_MESH_COMPONENT: u32 = 4;
const METHOD_SSH_MESH_CERTS_RELOAD: u32 = 2;
const METHOD_SSH_MESH_SSHC_CONNECT: u32 = 3;
const METHOD_SSH_MESH_SSHC_EXEC: u32 = 4;
const METHOD_SSH_MESH_SSHC_FORWARD: u32 = 5;

#[derive(Clone)]
struct SshMeshAdmin {
    manager: Arc<crate::sshc::SshClientManager>,
    certificates: Arc<crate::certs::ReloadableCertificates>,
}

/// [`TaggedRecordHandler`] backed by a [`MeshNode`]'s service registry and router.
pub struct GatewayHandler {
    node: MeshNode,
    caller: Option<mesh::auth::PeerIdentity>,
    ingress: Ingress,
    local: bool,
    admin: Option<SshMeshAdmin>,
}

impl GatewayHandler {
    pub fn new(node: MeshNode) -> Self {
        Self {
            node,
            caller: None,
            ingress: Ingress::Uds,
            local: false,
            admin: None,
        }
    }

    pub fn with_caller(mut self, caller: Option<mesh::auth::PeerIdentity>) -> Self {
        self.caller = caller;
        self
    }

    pub fn with_ingress(mut self, ingress: Ingress, local: bool) -> Self {
        self.ingress = ingress;
        self.local = local;
        self
    }

    /// Enable local `ssh-mesh` admin RPC methods (`certs_reload`, `sshc_connect`,
    /// `sshc_exec`, `sshc_forward`; legacy `certs/reload`, `sshc/connect` aliases
    /// remain accepted). Attach only on local peer-UID-authorized IPC listeners.
    pub fn with_admin(
        mut self,
        manager: Arc<crate::sshc::SshClientManager>,
        certificates: Arc<crate::certs::ReloadableCertificates>,
    ) -> Self {
        self.admin = Some(SshMeshAdmin {
            manager,
            certificates,
        });
        self
    }

    fn stamp_caller(&self, record: &mut TaggedRecord) {
        // Absence is reserved for broker-owned operations. A forwarded request
        // without an authenticated principal must remain explicitly anonymous.
        record.from = Some(
            self.caller
                .clone()
                .unwrap_or_else(mesh::auth::PeerIdentity::anon),
        );
    }

    fn router_caller(&self) -> Caller {
        Caller {
            identity: self
                .caller
                .as_ref()
                .and_then(|peer| peer.email.clone().or_else(|| peer.id.clone())),
            ingress: self.ingress,
            local: self.local,
        }
    }

    fn can_forward_destination(&self, to: &str) -> bool {
        has_explicit_transport_scheme(to)
            || to.starts_with("mesh://")
            || self.node.peers.resolve(to).is_some()
            || Destination::from_authority(to)
                .is_some_and(|dest| self.node.router.table.lookup(&dest).is_some())
    }

    /// Dispatch one record through the gateway, honoring an optional registered
    /// service name hint (for HTTP `/services/:service/...` and JSON-RPC routes).
    pub async fn dispatch_for_service(
        &self,
        service_hint: Option<&str>,
        mut record: TaggedRecord,
    ) -> Result<Option<TaggedRecord>> {
        self.stamp_caller(&mut record);
        let destination = record
            .to
            .as_ref()
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(to) = destination {
            if self.can_forward_destination(&to) {
                return self.forward_record(record).await;
            }
            if let Some(name) = service_hint
                && let Ok(service) = self.node.mesh_services.service(name)
            {
                return dispatch(&service, record).await;
            }
            return self.forward_record(record).await;
        }
        if let Some(name) = service_hint
            && let Ok(service) = self.node.mesh_services.service(name)
        {
            return dispatch(&service, record).await;
        }
        self.dispatch_local(record).await
    }

    fn resolve_service(&self, record: &TaggedRecord) -> Option<(String, MeshService)> {
        match &record.component {
            NameOrTag::Name(name) if !name.is_empty() => self
                .node
                .mesh_services
                .service(name)
                .ok()
                .map(|svc| (name.clone(), svc)),
            NameOrTag::Tag(_) => self.node.mesh_services.find_service_by_record(record),
            _ => None,
        }
    }

    async fn dispatch_admin_and_common(
        &self,
        record: &TaggedRecord,
    ) -> Result<Option<Option<TaggedRecord>>> {
        let one_way = matches!(record.kind()?, RecordKind::Message);
        let req_id = record.id.clone().unwrap_or_else(|| serde_json::json!(1));

        let is_mesh_comp = match &record.component {
            NameOrTag::Name(c) => {
                c == "mesh"
                    || (c.is_empty()
                        && matches!(&record.method, NameOrTag::Name(m) if m.starts_with("mesh.")))
            }
            NameOrTag::Tag(t) => *t == mesh::generated_api_ids::COMPONENT_MESH,
        };
        if is_mesh_comp {
            let is_init = match &record.method {
                NameOrTag::Name(m) => m == "initialize" || m == "mesh.initialize",
                NameOrTag::Tag(t) => *t == mesh::generated_api_ids::METHOD_MESH_INITIALIZE,
            };
            if is_init {
                return Ok(Some((!one_way).then(|| {
                    mesh::wire::response_ok(
                        req_id,
                        serde_json::json!({
                            "name": "ssh-mesh",
                            "version": env!("CARGO_PKG_VERSION"),
                        }),
                    )
                })));
            }
            let is_lifecycle = match &record.method {
                NameOrTag::Name(m) => m == "lifecycle" || m == "mesh.lifecycle",
                NameOrTag::Tag(t) => *t == mesh::generated_api_ids::METHOD_MESH_LIFECYCLE,
            };
            if is_lifecycle {
                let reply = match mesh::lifecycle::LifecycleEvent::from_tagged_record(record) {
                    Ok(event) => mesh::wire::response_ok(
                        req_id,
                        serde_json::json!({ "1": mesh::lifecycle::publish(event) }),
                    ),
                    Err(error) => mesh::wire::response_error(
                        req_id,
                        serde_json::json!({ "error": format!("invalid mesh.lifecycle event: {error}") }),
                    ),
                };
                return Ok(Some((!one_way).then_some(reply)));
            }
        }

        let Some(admin) = &self.admin else {
            return Ok(None);
        };
        let is_ssh_mesh_comp = match &record.component {
            NameOrTag::Name(c) => c.is_empty() || c == "ssh-mesh",
            NameOrTag::Tag(t) => *t == SSH_MESH_COMPONENT,
        };
        if !is_ssh_mesh_comp {
            return Ok(None);
        }
        let is_certs_reload = match &record.method {
            NameOrTag::Name(m) => {
                m == "certs_reload"
                    || m == "ssh-mesh.certs_reload"
                    || m == "certs/reload"
                    || m == "ssh-mesh.certs/reload"
            }
            NameOrTag::Tag(t) => *t == METHOD_SSH_MESH_CERTS_RELOAD,
        };
        if is_certs_reload {
            let certs = match probe_field(record, 1, "certificates") {
                None | Some(Value::Null) => None,
                Some(Value::Array(items)) => {
                    let mut paths = Vec::with_capacity(items.len());
                    for item in items {
                        let Some(s) = item.as_str() else {
                            return Ok(Some((!one_way).then(|| {
                                mesh::wire::response_error(
                                    req_id,
                                    serde_json::json!({"error": "certificates entries must be strings"}),
                                )
                            })));
                        };
                        paths.push(std::path::PathBuf::from(s));
                    }
                    Some(paths)
                }
                Some(_) => {
                    return Ok(Some((!one_way).then(|| {
                        mesh::wire::response_error(
                            req_id,
                            serde_json::json!({"error": "certificates must be an array of strings"}),
                        )
                    })));
                }
            };
            let certificates = admin.certificates.clone();
            let outcome = tokio::task::spawn_blocking(move || certificates.reload(certs)).await;
            let reply = match outcome {
                Ok(Ok(loaded)) => {
                    mesh::wire::response_ok(req_id, serde_json::json!({ "loaded": loaded }))
                }
                Ok(Err(e)) => {
                    mesh::wire::response_error(req_id, serde_json::json!({ "error": e.to_string() }))
                }
                Err(e) => {
                    mesh::wire::response_error(req_id, serde_json::json!({ "error": e.to_string() }))
                }
            };
            return Ok(Some((!one_way).then_some(reply)));
        }

        let is_sshc_connect = match &record.method {
            NameOrTag::Name(m) => {
                m == "sshc_connect"
                    || m == "ssh-mesh.sshc_connect"
                    || m == "sshc/connect"
                    || m == "ssh-mesh.sshc/connect"
            }
            NameOrTag::Tag(t) => *t == METHOD_SSH_MESH_SSHC_CONNECT,
        };
        if is_sshc_connect {
            let host = match probe_str(record, 1, "host") {
                Some(h) => h.to_owned(),
                None => {
                    return Ok(Some((!one_way).then(|| {
                        mesh::wire::response_error(
                            req_id,
                            serde_json::json!({"error": "sshc_connect requires `host`"}),
                        )
                    })));
                }
            };
            let port = match probe_u64(record, 2, "port")
                .and_then(|v| v.map(u16::try_from).transpose().context("port exceeds u16"))
            {
                Ok(p) => p.unwrap_or(0),
                Err(e) => {
                    return Ok(Some((!one_way).then(|| {
                        mesh::wire::response_error(
                            req_id,
                            serde_json::json!({"error": e.to_string()}),
                        )
                    })));
                }
            };
            let user = probe_str(record, 3, "user").unwrap_or("");
            let server_key = probe_str(record, 4, "server_key").unwrap_or("");
            let reply = match admin.manager.connect(&host, port, user, server_key).await {
                Ok(id) => mesh::wire::response_ok(req_id, serde_json::json!({ "id": id })),
                Err(e) => {
                    mesh::wire::response_error(req_id, serde_json::json!({ "error": e.to_string() }))
                }
            };
            return Ok(Some((!one_way).then_some(reply)));
        }

        if is_local_sshc_exec_record(record) {
            return Ok(Some((!one_way).then(|| {
                mesh::wire::response_error(
                    req_id,
                    serde_json::json!({
                        "error": "sshc_exec requires FVal stream mode or 1/3 SCM_RIGHTS file descriptors (unbounded buffered output is not supported)"
                    }),
                )
            })));
        }

        let is_sshc_forward = match &record.method {
            NameOrTag::Name(m) => m == "sshc_forward" || m == "ssh-mesh.sshc_forward",
            NameOrTag::Tag(t) => *t == METHOD_SSH_MESH_SSHC_FORWARD,
        };
        if is_sshc_forward {
            let reply = match handle_sshc_forward_record(admin, record).await {
                Ok((actual_port, id)) => mesh::wire::response_ok(
                    req_id,
                    serde_json::json!({ "actual_port": actual_port, "id": id }),
                ),
                Err(e) => {
                    mesh::wire::response_error(req_id, serde_json::json!({ "error": e.to_string() }))
                }
            };
            return Ok(Some((!one_way).then_some(reply)));
        }

        Ok(None)
    }

    async fn dispatch_local(&self, mut record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        // Never trust a caller identity supplied in the wire envelope.
        self.stamp_caller(&mut record);
        if let Some(reply) = self.dispatch_admin_and_common(&record).await? {
            return Ok(reply);
        }
        if is_probe_start_record(&record) {
            return Ok(handle_probe_start(&self.node, &record, &self.router_caller()).await);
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
        if let Some((_name, service)) = self.resolve_service(&record) {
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
            let caller = self.router_caller();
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
            // The locator also serves raw stream routes. Local record delivery
            // uses the FVal4 sibling even when the stream was found first.
            Endpoint::UdsStream(path) => {
                call_seqpacket_record(mesh::seqpacket::seqpacket_path(&path), &wire_record()).await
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
                .resolve_by_record(record)
                .transpose()
                .map_err(|err| anyhow!("failed to load schema for component @{tag}: {err:#}"))?
                .ok_or_else(|| {
                    anyhow!("no registered service or installed schema for component @{tag}")
                })?;
            let declared_component = resolved
                .catalog
                .method_name(record)
                .and_then(|method_name| method_name.split_once('.').map(|(c, _)| c.to_owned()))
                .or_else(|| {
                    resolved.schema.as_ref().and_then(|schema| {
                        schema
                            .components
                            .iter()
                            .find(|c| c.index == Some(*tag))
                            .map(|c| c.name.clone())
                    })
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

async fn try_serve_files_seqpacket(
    node: &MeshNode,
    record: &TaggedRecord,
    stream: &mesh::seqpacket::UnixSeqpacket,
) -> Result<bool> {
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
                    stream.send_fval_record(&hdr, &[]).await?;
                    stream.send_body_packets(&read.data).await?;
                    let _ = stream.shutdown_write();
                }
                Err(err) => {
                    stream
                        .send_fval_record(&files_error_reply(req_id, err), &[])
                        .await?;
                    let _ = stream.shutdown_write();
                }
            }
            Ok(true)
        }
        "write" => {
            let name = files_name_arg(record)?;
            let declared_size = probe_u64(record, 2, "size")?.map(|v| v as usize);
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
            while let Some(pkt) = stream.recv_packet().await? {
                anyhow::ensure!(
                    pkt.fds.is_empty(),
                    "unexpected file descriptors in files.write body packet"
                );
                body.extend_from_slice(&pkt.bytes);
                if let Some(size) = declared_size
                    && body.len() >= size
                {
                    body.truncate(size);
                    break;
                }
            }
            if let Some(size) = declared_size
                && body.len() < size
            {
                bail!(
                    "files.write body truncated: expected {size} bytes, got {}",
                    body.len()
                );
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
            stream.send_fval_record(&reply, &[]).await?;
            let _ = stream.shutdown_write();
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn seqpacket_target_path(target: &str) -> Option<std::path::PathBuf> {
    if let Some(path) = target.strip_prefix("seqpacket://") {
        return (!path.is_empty()).then(|| std::path::PathBuf::from(path));
    }
    let path = target
        .strip_prefix("uds://")
        .or_else(|| target.starts_with('/').then_some(target))?;
    if path.ends_with(".fval") || mesh::paths::seqpacket_is_connectable(std::path::Path::new(path))
    {
        return Some(std::path::PathBuf::from(path));
    }
    None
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
    let (NameOrTag::Name(component), NameOrTag::Name(method)) = (&record.component, &record.method) else {
        return Ok(None);
    };
    if component != "peers" {
        return Ok(None);
    }
    let req_id = record.id.clone().unwrap_or_else(|| serde_json::json!(1));
    let data = match method.as_str() {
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
        || to.starts_with("seqpacket://")
        || to.starts_with("tcp://")
        || to.starts_with("http://")
        || to.starts_with("https://")
        || to.starts_with("dgram://")
        || to.starts_with("quic-dgram://")
        || to.starts_with("ssh://")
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

fn resolve_probe_target_with_link(
    node: &MeshNode,
    effective_target: &str,
    link: Option<&str>,
) -> Result<ResolvedForwardTarget> {
    let Some(raw_link) = link.map(str::trim).filter(|s| !s.is_empty()) else {
        return resolve_forward_target(node, effective_target);
    };
    if has_explicit_transport_scheme(raw_link) {
        let mut resolved = resolve_forward_target(node, raw_link)?;
        if resolved.crypto.is_none()
            && let Some(peer) = node.peers.resolve(effective_target)
        {
            resolved.crypto = node.peers.client_crypto_for_peer(&peer)?;
        }
        return Ok(resolved);
    }
    let link_key = raw_link.to_ascii_lowercase();
    if let Some(peer) = node.peers.resolve(effective_target)
        && let Some(endpoint) = peer.endpoints.get(&link_key)
    {
        return Ok(ResolvedForwardTarget {
            target: endpoint.clone(),
            crypto: node.peers.client_crypto_for_peer(&peer)?,
            encoding: peer.encoding,
        });
    }
    let scheme_matches = match link_key.as_str() {
        "quic" => effective_target.starts_with("quic://"),
        "udp" | "udp6" => effective_target.starts_with("udp://"),
        "qmux" => {
            effective_target.starts_with("qmux://") || effective_target.starts_with("mux+unix://")
        }
        "via" => effective_target.starts_with("via://"),
        "tcp" => effective_target.starts_with("tcp://"),
        "uds" => effective_target.starts_with("uds://") || effective_target.starts_with('/'),
        "ssh" => effective_target.starts_with("ssh://"),
        _ => false,
    };
    if scheme_matches {
        return resolve_forward_target(node, effective_target);
    }
    anyhow::bail!(
        "probe.start unsupported or unavailable link {raw_link:?} for target {effective_target:?}"
    )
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
    caller: &Caller,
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
    let resolved = resolve_probe_target_with_link(node, &effective_target, link_str.as_deref())?;
    let target_for_probe = resolved.target;
    let probe_crypto = resolved.crypto;
    let result = tokio::time::timeout(timeout, async move {
        if target_for_probe.starts_with("via://") {
            let (client, _acceptor) = crate::quic::connect_quic_circuit(&target_for_probe, probe_crypto).await?;
            return Ok::<_, anyhow::Error>(
                quic_tools::probe_mux(client.mux(), hdr, req).await?,
            );
        }
        if let Some(addr) = target_for_probe
            .strip_prefix("quic://")
            .or_else(|| target_for_probe.strip_prefix("udp://"))
        {
            let (client, _acceptor) = crate::quic::connect_quic_udp(addr, probe_crypto).await?;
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
                open_forward_stream(node, &target_for_probe, record, caller).await?;
            let mut download =
                open_forward_stream(node, &target_for_probe, record, caller).await?;
            return Ok(quic_tools::stream_client::probe_duplex(&mut upload, &mut download, req, probe_id).await?);
        }
        let mut stream =
            open_forward_stream(node, &target_for_probe, record, caller).await?;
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

async fn handle_probe_start(
    node: &MeshNode,
    record: &TaggedRecord,
    caller: &Caller,
) -> Option<TaggedRecord> {
    let one_way = matches!(record.kind(), Ok(RecordKind::Message));
    let outcome = run_probe_start_record(node, record, caller).await;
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

async fn resolve_forward_target_with_discovery(
    node: &MeshNode,
    to: &str,
) -> Result<ResolvedForwardTarget> {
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
    Ok(resolved)
}

async fn open_forward_target(
    node: &MeshNode,
    to: &str,
    record: &TaggedRecord,
    caller: &Caller,
) -> Result<OpenedForward> {
    let resolved = resolve_forward_target_with_discovery(node, to).await?;
    open_resolved_target(node, to, resolved, record, caller).await
}

async fn open_resolved_target(
    node: &MeshNode,
    to: &str,
    resolved: ResolvedForwardTarget,
    record: &TaggedRecord,
    caller: &Caller,
) -> Result<OpenedForward> {
    let target = resolved.target;
    let mut encoding = resolved
        .encoding
        .as_deref()
        .map(RpcEncoding::parse)
        .transpose()?;

    if let Some(addr) = target
        .strip_prefix("quic://")
        .or_else(|| target.strip_prefix("udp://"))
    {
        let (client, _acceptor) = crate::quic::connect_quic_udp(addr, resolved.crypto).await?;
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
        let (client, _acceptor) = crate::quic::connect_quic_circuit(&target, resolved.crypto).await?;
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
        if encoding.is_none() && (uds_path.ends_with(".text") || uds_path.ends_with(".txt")) {
            encoding = Some(RpcEncoding::Text);
        }
        let stream = mesh::route::UdsClient
            .open_stream(&MeshTarget::node(uds_path))
            .await?;
        return Ok(OpenedForward { stream, encoding });
    }
    if target.starts_with("ssh://") {
        use mesh::route::Route;
        let client = crate::route_ssh::SshRoute::new(node.route_client_manager.clone()).client();
        let stream = client.open_stream(&MeshTarget::node(&target)).await?;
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
            caller: caller.clone(),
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
    let caller = Caller {
        identity: None,
        ingress: Ingress::Uds,
        local: true,
    };
    Ok(open_resolved_target(node, to, resolved, record, &caller)
        .await?
        .stream)
}

async fn open_forward_stream(
    node: &MeshNode,
    to: &str,
    record: &TaggedRecord,
    caller: &Caller,
) -> Result<Box<dyn MeshStream>> {
    Ok(open_forward_target(node, to, record, caller)
        .await?
        .stream)
}

/// Execute one RPC exchange over a `quic-mux` stream on top of `quic-link` UDP.
pub async fn call_quic_stream(
    addr: &str,
    record: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    encoding: &RpcEncoding,
) -> Result<Option<TaggedRecord>> {
    let (client, _acceptor) = crate::quic::connect_quic_udp(addr, None).await?;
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
        crate::quic::send_cbor_datagram_bytes(addr, &wire).await?;
        return Ok(None);
    }
    let want_id = record.id.clone();
    let mut decoded_reply: Option<TaggedRecord> = None;
    crate::quic::exchange_cbor_datagram_bytes(addr, &wire, timeout, |payload| {
        let Ok(candidate) = mesh::cbor::decode_record(payload) else {
            return false;
        };
        if want_id.is_none() || candidate.id == want_id {
            decoded_reply = Some(candidate);
            true
        } else {
            false
        }
    })
    .await?;
    Ok(decoded_reply)
}

/// Decode, dispatch, and encode one `0x444d_0002` tagged-CBOR datagram record.
pub async fn dispatch_cbor_datagram<H: TaggedRecordHandler>(
    handler: &H,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let Ok(record) = mesh::cbor::decode_record(payload) else {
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

/// Serve both `0x444d_0002` CBOR datagrams (via `on_version`) and `quic-mux`
/// tagged-CBOR streams on `listener` using `handler`.
///
/// `0x444d_0002` datagrams remain supported alongside QUIC streams (encryption planned separately)
/// because on ESP32 they have lower overhead and are simpler than QUIC datagrams inside a framed
/// QUIC payload.
pub async fn serve_records_listener<H: TaggedRecordHandler + 'static>(
    listener: quic_link::mux::QuicUdpListener,
    handler: Arc<H>,
) -> Result<()> {
    let dgram_handler = handler.clone();
    let stream_handler = handler;
    let listener = listener.on_version(crate::quic::VERSION_CBOR_DGRAM, move |_peer, payload| {
        let handler = dgram_handler.clone();
        async move { dispatch_cbor_datagram(handler.as_ref(), &payload).await }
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

async fn try_serve_probe_handler_envelope<S>(
    envelope: &mesh::OwnedEnvelope,
    framed: &mut mesh::FramedStream<S>,
) -> Result<bool>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin,
{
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
    if !is_probe_handler {
        return Ok(false);
    }
    let id = envelope.id.unwrap_or(1);
    let fields = envelope.record().and_then(|rec| rec.fields);
    quic_tools::stream_client::serve_framed_probe_stream(id, fields, framed).await?;
    Ok(true)
}

/// Serve one bidirectional QUIC/`quic-mux` stream: dispatches line-based
/// JSON-RPC/JSONL/structured-text sessions via [`mesh::wire::serve_line_session`],
/// handles `probe.handler` directly, and rewinds any other envelope into
/// [`mesh::wire::serve_cbor_session`].
pub async fn serve_mux_stream<S, H>(handler: Arc<H>, mut stream: S) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin,
    H: TaggedRecordHandler + 'static,
{
    let mut first = [0_u8; 1];
    match tokio::io::AsyncReadExt::read_exact(&mut stream, &mut first).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    let mut stream = mesh::wire::PrefixedStream::new(first[0], stream);
    if !mesh::wire::is_wire_record_prefix(first[0]) {
        return mesh::wire::serve_line_session(&mut stream, handler.as_ref(), None).await;
    }
    let (envelope, mut framed) = mesh::read_envelope_prefix(stream).await?;
    if try_serve_probe_handler_envelope(&envelope, &mut framed).await? {
        return Ok(());
    }
    let mut rewound = mesh::rewind_envelope(envelope, framed);
    mesh::wire::serve_cbor_session(&mut rewound, handler.as_ref()).await
}

#[async_trait]
impl TaggedRecordHandler for GatewayHandler {
    async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        self.dispatch_local(record).await
    }

    async fn forward_record(&self, mut record: TaggedRecord) -> Result<Option<TaggedRecord>> {
        // Never trust a caller identity supplied in the wire envelope.
        self.stamp_caller(&mut record);
        let (one_way, req_id) = match record.kind()? {
            RecordKind::Request => (
                false,
                Some(
                    record
                        .id
                        .clone()
                        .context("forwarded request is missing an id")?,
                ),
            ),
            RecordKind::Message => (true, None),
            RecordKind::Response | RecordKind::Error => {
                bail!("record forwarding requires a request or one-way message");
            }
        };
        let to = record
            .to
            .as_ref()
            .and_then(Value::as_str)
            .context("forwarded record is missing a string `to` destination")?
            .trim()
            .to_owned();

        if let Some(dgram_addr) = to
            .strip_prefix("dgram://")
            .or_else(|| to.strip_prefix("quic-dgram://"))
        {
            record.to = None;
            let timeout = Duration::from_millis(record.timeout.unwrap_or(5_000));
            let outcome = call_cbor_datagram(dgram_addr, &record, timeout).await?;
            if one_way {
                return Ok(None);
            }
            let reply = outcome.context("forwarded UDP datagram peer returned no response")?;
            if reply.id != req_id {
                bail!("forwarded UDP datagram peer returned an uncorrelated response");
            }
            return Ok(Some(reply));
        }

        let resolved = resolve_forward_target_with_discovery(&self.node, &to).await?;
        if let Some(path) = seqpacket_target_path(&resolved.target) {
            record.to = None;
            let outcome = call_seqpacket_record(&path, &record).await?;
            if one_way {
                return Ok(None);
            }
            let reply = outcome.context("forwarded seqpacket peer closed without response")?;
            if reply.id != req_id {
                bail!("forwarded seqpacket peer returned an uncorrelated response");
            }
            return Ok(Some(reply));
        }

        let opened =
            open_resolved_target(&self.node, &to, resolved, &record, &self.router_caller()).await?;
        let mut stream = opened.stream;
        record.to = None;
        let encoding = opened.encoding.unwrap_or(RpcEncoding::TaggedCbor);
        let outcome = call_stream(&mut stream, &record, None, &encoding).await?;
        if one_way {
            return Ok(None);
        }
        let reply = outcome.context("forwarded peer closed stream without response")?;
        if reply.id != req_id {
            bail!("forwarded peer returned an uncorrelated response");
        }
        Ok(Some(reply))
    }
}

fn is_peer_closed_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::NotConnected
                        | std::io::ErrorKind::UnexpectedEof
                )
            })
    })
}

fn is_local_sshc_exec_record(record: &TaggedRecord) -> bool {
    let has_to = record
        .to
        .as_ref()
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if has_to {
        return false;
    }
    let comp_ok = match &record.component {
        NameOrTag::Name(c) => c.is_empty() || c == "ssh-mesh",
        NameOrTag::Tag(t) => *t == SSH_MESH_COMPONENT,
    };
    let method_ok = match &record.method {
        NameOrTag::Name(m) => m == "sshc_exec" || m == "ssh-mesh.sshc_exec",
        NameOrTag::Tag(t) => *t == METHOD_SSH_MESH_SSHC_EXEC,
    };
    comp_ok && method_ok
}

fn nested_field<'a>(obj: &'a serde_json::Map<String, Value>, name: &str, tag: &str) -> Option<&'a Value> {
    obj.get(tag).or_else(|| obj.get(name))
}

fn nested_str<'a>(obj: &'a serde_json::Map<String, Value>, name: &str, tag: &str) -> Option<&'a str> {
    nested_field(obj, name, tag).and_then(Value::as_str)
}

fn nested_u16(obj: &serde_json::Map<String, Value>, name: &str, tag: &str) -> Result<Option<u16>> {
    match nested_field(obj, name, tag) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                .with_context(|| format!("invalid integer for forward.{name}"))?;
            Ok(Some(
                u16::try_from(n).with_context(|| format!("forward.{name} exceeds u16"))?,
            ))
        }
    }
}

async fn handle_sshc_forward_record(admin: &SshMeshAdmin, record: &TaggedRecord) -> Result<(u32, u64)> {
    let id = probe_u64(record, 1, "cid")?;
    let target_host = probe_str(record, 2, "target_host");
    let target_port = probe_u64(record, 3, "target_port")?
        .map(u16::try_from)
        .transpose()
        .context("target_port exceeds u16")?
        .unwrap_or(0);
    let user = probe_str(record, 4, "user").unwrap_or("");
    let server_key = probe_str(record, 5, "server_key").unwrap_or("");
    let direction = probe_str(record, 6, "direction")
        .context("sshc_forward requires `direction` (\"local\" or \"remote\")")?;
    let forward = probe_field(record, 7, "forward")
        .and_then(Value::as_object)
        .context("sshc_forward requires `forward` object (bind_address, port, host, host_port)")?;
    let bind_address = nested_str(forward, "bind_address", "1").unwrap_or("127.0.0.1");
    let port = nested_u16(forward, "port", "2")?.unwrap_or(0);
    let host = nested_str(forward, "host", "3")
        .filter(|s| !s.trim().is_empty())
        .context("sshc_forward requires `forward.host`")?;
    let host_port = nested_u16(forward, "host_port", "4")?
        .filter(|p| *p != 0)
        .context("sshc_forward requires non-zero `forward.host_port`")?;

    let conn_id = admin
        .manager
        .resolve_or_connect(id, target_host, target_port, user, server_key)
        .await?;
    let actual_port = match direction {
        "local" => u32::from(
            admin
                .manager
                .add_local_forward_with_bind(conn_id, bind_address, port, host, host_port)
                .await?,
        ),
        "remote" => {
            admin
                .manager
                .add_remote_forward_with_bind(conn_id, bind_address, port, host, host_port)
                .await?
        }
        other => anyhow::bail!("unsupported sshc_forward direction {other:?}; expected \"local\" or \"remote\""),
    };
    Ok((actual_port, conn_id))
}

async fn try_serve_sshc_exec_seqpacket(
    handler: &GatewayHandler,
    record: &TaggedRecord,
    fds: Vec<std::os::fd::OwnedFd>,
    stream: &mesh::seqpacket::UnixSeqpacket,
) -> Result<bool> {
    let Some(admin) = &handler.admin else {
        anyhow::bail!("unexpected sshc_exec on non-admin seqpacket connection");
    };
    let one_way = matches!(record.kind()?, RecordKind::Message);
    let req_id = record.id.clone().unwrap_or_else(|| serde_json::json!(1));
    let id = probe_u64(record, 1, "cid")?;
    let target_host = probe_str(record, 2, "target_host");
    let target_port = probe_u64(record, 3, "target_port")?
        .map(u16::try_from)
        .transpose()
        .context("target_port exceeds u16")?
        .unwrap_or(0);
    let user = probe_str(record, 4, "user").unwrap_or("");
    let server_key = probe_str(record, 5, "server_key").unwrap_or("");
    let command = probe_str(record, 6, "command").unwrap_or("");
    let pty = probe_bool(record, 7, "pty")?.unwrap_or(false);
    let subsystem = probe_bool(record, 8, "subsystem")?.unwrap_or(false);
    let term = probe_str(record, 9, "term").unwrap_or("xterm");
    let col_width = probe_u64(record, 10, "col_width")?
        .map(u32::try_from)
        .transpose()
        .context("col_width exceeds u32")?
        .unwrap_or(80);
    let row_height = probe_u64(record, 11, "row_height")?
        .map(u32::try_from)
        .transpose()
        .context("row_height exceeds u32")?
        .unwrap_or(24);
    let declared_fd_count = probe_u64(record, 12, "fd_count")?
        .map(u8::try_from)
        .transpose()
        .context("fd_count exceeds u8")?;

    let spec = crate::sshc::ExecSessionSpec {
        command,
        pty,
        subsystem,
        term,
        col_width,
        row_height,
    };

    if !fds.is_empty() {
        let valid_count = matches!(fds.len(), 1 | 3)
            && declared_fd_count
                .filter(|c| *c != 0)
                .is_none_or(|c| usize::from(c) == fds.len());
        if !valid_count {
            if !one_way {
                let reply = mesh::wire::response_error(
                    req_id,
                    serde_json::json!({
                        "error": format!("sshc_exec expects 1 or 3 SCM_RIGHTS FDs matching fd_count (got {} fds, fd_count={declared_fd_count:?})", fds.len())
                    }),
                );
                stream.send_fval_record(&reply, &[]).await?;
            }
            return Ok(false);
        }
        let outcome = async {
            let conn_id = admin
                .manager
                .resolve_or_connect(id, target_host, target_port, user, server_key)
                .await?;
            let exit_code = admin.manager.run_session_with_fds(conn_id, &spec, fds).await?;
            Ok::<_, anyhow::Error>((exit_code, conn_id))
        }
        .await;
        if !one_way {
            let reply = match outcome {
                Ok((exit_code, conn_id)) => mesh::wire::response_ok(
                    req_id,
                    serde_json::json!({ "exit_code": exit_code, "id": conn_id }),
                ),
                Err(err) => {
                    mesh::wire::response_error(req_id, serde_json::json!({ "error": err.to_string() }))
                }
            };
            stream.send_fval_record(&reply, &[]).await?;
        }
        return Ok(false);
    }

    if declared_fd_count.is_some_and(|c| c != 0) {
        if !one_way {
            let reply = mesh::wire::response_error(
                req_id,
                serde_json::json!({
                    "error": format!("sshc_exec declared fd_count={} but attached 0 FDs", declared_fd_count.unwrap())
                }),
            );
            stream.send_fval_record(&reply, &[]).await?;
        }
        return Ok(false);
    }

    let opened = async {
        let conn_id = admin
            .manager
            .resolve_or_connect(id, target_host, target_port, user, server_key)
            .await?;
        let channel = admin.manager.open_session_channel(conn_id, &spec).await?;
        Ok::<_, anyhow::Error>((conn_id, channel))
    }
    .await;
    let (conn_id, mut channel) = match opened {
        Ok(pair) => pair,
        Err(err) => {
            if !one_way {
                let reply = mesh::wire::response_error(
                    req_id,
                    serde_json::json!({ "error": err.to_string() }),
                );
                stream.send_fval_record(&reply, &[]).await?;
            }
            return Ok(false);
        }
    };

    if !one_way {
        let hdr = mesh::wire::response_ok(
            req_id,
            serde_json::json!({ "exit_code": 0, "id": conn_id }),
        );
        stream.send_fval_record(&hdr, &[]).await?;
    }

    let mut stdin_closed = false;
    loop {
        tokio::select! {
            pkt = stream.recv_packet(), if !stdin_closed => {
                match pkt {
                    Ok(Some(pkt)) => {
                        if !pkt.fds.is_empty() {
                            bail!("unexpected file descriptors on sshc_exec stream");
                        }
                        if !pkt.bytes.is_empty() && channel.data(&pkt.bytes[..]).await.is_err() {
                            stdin_closed = true;
                        }
                    }
                    Ok(None) => {
                        stdin_closed = true;
                        let _ = channel.eof().await;
                    }
                    Err(err) if is_peer_closed_error(&err) => {
                        stdin_closed = true;
                        let _ = channel.eof().await;
                    }
                    Err(err) => return Err(err),
                }
            }
            msg = channel.wait() => {
                match msg {
                    Some(russh::ChannelMsg::Data { ref data }) => {
                        if !one_way {
                            for chunk in data.chunks(mesh::cbor::MAX_RECORD_LEN) {
                                stream.send_packet(chunk, &[]).await?;
                            }
                        }
                    }
                    Some(russh::ChannelMsg::ExtendedData { ref data, ext }) if ext == 1 => {
                        if !one_way {
                            for chunk in data.chunks(mesh::cbor::MAX_RECORD_LEN) {
                                stream.send_packet(chunk, &[]).await?;
                            }
                        }
                    }
                    Some(russh::ChannelMsg::Eof) | Some(russh::ChannelMsg::Close) | None => break,
                    _ => {}
                }
            }
        }
    }
    let _ = channel.close().await;
    let _ = stream.shutdown_write();
    Ok(true)
}

/// Serve pure FVal4 `SOCK_SEQPACKET` gateway/admin requests (no line/JSONL fallback).
///
/// Supports sequential local/admin RPCs, `dgram://` forwarding, `seqpacket://`/`.fval`
/// forwarding, local `files.read`/`files.write` body packets, local `sshc_exec`
/// (`SCM_RIGHTS` 1/3 FDs or bidirectional packet stream), multi-record `*subscribe`
/// replies, and concurrent packet-to-stream forwarding (supporting `--in`, `--out`,
/// `--stream`, and egress translation to `TaggedCbor`, `JsonRpc`, or `Text`).
pub async fn serve_gateway_seqpacket(
    handler: GatewayHandler,
    stream: mesh::seqpacket::UnixSeqpacket,
) -> Result<()> {
    let router_caller = handler.router_caller();
    while let Some((mut record, fds)) = stream.recv_fval_record().await? {
        handler.stamp_caller(&mut record);
        if handler.admin.is_some() && is_local_sshc_exec_record(&record) {
            if try_serve_sshc_exec_seqpacket(&handler, &record, fds, &stream).await? {
                return Ok(());
            }
            continue;
        }
        anyhow::ensure!(
            fds.is_empty(),
            "unexpected file descriptors on ssh-mesh FVal4 seqpacket connection"
        );
        let req_id = record.id.clone();
        let one_way = match record.kind()? {
            RecordKind::Request => false,
            RecordKind::Message => true,
            RecordKind::Response | RecordKind::Error => {
                bail!("seqpacket gateway server received a response envelope");
            }
        };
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
                stream.send_fval_record(&reply, &[]).await?;
                continue;
            }

            let resolved = match resolve_forward_target_with_discovery(&handler.node, &to).await {
                Ok(r) => r,
                Err(err) => {
                    if let Some(id) = req_id
                        && !one_way
                    {
                        let reply = mesh::wire::response_error(
                            id,
                            serde_json::json!({"error": err.to_string()}),
                        );
                        stream.send_fval_record(&reply, &[]).await?;
                        return Ok(());
                    }
                    return Err(err);
                }
            };

            if let Some(path) = seqpacket_target_path(&resolved.target) {
                record.to = None;
                let outcome = call_seqpacket_record(&path, &record).await;
                if one_way {
                    if let Err(err) = outcome {
                        warn!(%err, to = %to, "gateway_seqpacket_forward_failed");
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
                stream.send_fval_record(&reply, &[]).await?;
                continue;
            }

            let opened =
                match open_resolved_target(&handler.node, &to, resolved, &record, &router_caller)
                    .await
                {
                    Ok(opened) => opened,
                    Err(err) => {
                        if let Some(id) = req_id
                            && !one_way
                        {
                            let reply = mesh::wire::response_error(
                                id,
                                serde_json::json!({"error": err.to_string()}),
                            );
                            stream.send_fval_record(&reply, &[]).await?;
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
                    stream.send_fval_record(&reply, &[]).await?;
                }
                return Ok(());
            }

            let is_subscribe = record.method.text().ends_with("subscribe")
                || record.component.text().ends_with("subscribe");
            mesh::wire::write_cbor_record(&mut outbound, &record).await?;
            let (mut outbound_read, mut outbound_write) = tokio::io::split(outbound);

            let c2o = async {
                loop {
                    match stream.recv_packet().await {
                        Ok(Some(pkt)) => {
                            if !pkt.fds.is_empty() {
                                bail!("unexpected file descriptors on seqpacket stream forward");
                            }
                            tokio::io::AsyncWriteExt::write_all(&mut outbound_write, &pkt.bytes)
                                .await?;
                            tokio::io::AsyncWriteExt::flush(&mut outbound_write).await?;
                        }
                        Ok(None) => {
                            let _ = tokio::io::AsyncWriteExt::shutdown(&mut outbound_write).await;
                            return Ok::<(), anyhow::Error>(());
                        }
                        Err(err) if is_peer_closed_error(&err) => {
                            let _ = tokio::io::AsyncWriteExt::shutdown(&mut outbound_write).await;
                            return Ok(());
                        }
                        Err(err) => return Err(err),
                    }
                }
            };

            let o2c = async {
                if one_way {
                    return Ok::<(), anyhow::Error>(());
                }
                if let Some(hdr_bytes) =
                    mesh::wire::read_cbor_header_bytes(&mut outbound_read).await?
                {
                    let reply = mesh::cbor::decode_record(&hdr_bytes)?;
                    stream.send_fval_record(&reply, &[]).await?;
                    if is_subscribe {
                        while let Some(next) = mesh::wire::read_cbor_record(&mut outbound_read).await?
                        {
                            stream.send_fval_record(&next, &[]).await?;
                        }
                    } else {
                        let mut buf = vec![0_u8; mesh::cbor::MAX_RECORD_LEN];
                        loop {
                            let n =
                                tokio::io::AsyncReadExt::read(&mut outbound_read, &mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            stream.send_packet(&buf[..n], &[]).await?;
                        }
                    }
                }
                let _ = stream.shutdown_write();
                Ok(())
            };

            let (c2o_res, o2c_res) = tokio::join!(c2o, o2c);
            if let Err(err) = o2c_res
                && !is_peer_closed_error(&err)
            {
                return Err(err);
            }
            if let Err(err) = c2o_res
                && !is_peer_closed_error(&err)
            {
                return Err(err);
            }
            return Ok(());
        }

        if try_serve_files_seqpacket(&handler.node, &record, &stream).await? {
            return Ok(());
        }

        let outcome = handler.handle_record(record).await;
        if one_way {
            if let Err(err) = outcome {
                warn!(%err, "gateway_local_message_failed");
            }
            continue;
        }
        let reply = match outcome {
            Ok(Some(resp)) => resp,
            Ok(None) => bail!("seqpacket gateway request did not receive a response"),
            Err(err) => {
                let Some(id) = req_id else { return Err(err) };
                mesh::wire::response_error(id, serde_json::json!({"error": err.to_string()}))
            }
        };
        stream.send_fval_record(&reply, &[]).await?;
    }
    Ok(())
}

/// Serve tagged-CBOR gateway requests over a local `ssh-mesh` UDS stream.
///
/// Requests carrying `to` (`quic://`, `udp://`, `dgram://`, `quic-dgram://`,
/// `ssh://`, `mesh://`, `tcp://`, `uds://`, or authority) are forwarded using `ssh-mesh`'s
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
    stream: S,
    caller: Option<mesh::auth::PeerIdentity>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let handler = GatewayHandler::new(node)
        .with_caller(caller)
        .with_ingress(Ingress::Uds, true);
    serve_gateway_cbor_stream(handler, stream).await
}

/// Serve tagged gateway requests over any `AsyncRead + AsyncWrite` stream
/// using the caller identity and ingress attached to `handler`.
///
/// Auto-detects FVal2/CBOR wire records vs JSON-RPC/JSONL/structured-text lines.
pub async fn serve_gateway_cbor_stream<S>(handler: GatewayHandler, mut stream: S) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut first = [0_u8; 1];
    match tokio::io::AsyncReadExt::read_exact(&mut stream, &mut first).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    let mut stream = mesh::wire::PrefixedStream::new(first[0], stream);
    if !mesh::wire::is_wire_record_prefix(first[0]) {
        return mesh::wire::serve_line_session(&mut stream, &handler, None).await;
    }
    let router_caller = handler.router_caller();
    while let Some(header_bytes) = mesh::wire::read_cbor_header_bytes(&mut stream).await? {
        let mut record = mesh::cbor::decode_record(&header_bytes)?;
        handler.stamp_caller(&mut record);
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
                match open_forward_target(&handler.node, &to, &record, &router_caller).await {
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

        if try_serve_files_stream(&handler.node, &record, &mut stream).await? {
            return Ok(());
        }

        let outcome = handler.handle_record(record).await;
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

pub(crate) async fn serve_node_mux_stream<S>(
    node: MeshNode,
    handler: Arc<GatewayHandler>,
    mut stream: S,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin,
{
    let mut first = [0_u8; 1];
    match tokio::io::AsyncReadExt::read_exact(&mut stream, &mut first).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    let mut stream = mesh::wire::PrefixedStream::new(first[0], stream);
    if !mesh::wire::is_wire_record_prefix(first[0]) {
        return mesh::wire::serve_line_session(&mut stream, handler.as_ref(), None).await;
    }
    let (envelope, mut framed) = mesh::read_envelope_prefix(stream).await?;
    if try_serve_probe_handler_envelope(&envelope, &mut framed).await? {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh_rest::{MeshService, MeshServiceBackend, MeshServiceEncoding};
    use mesh::wire::response_ok;
    use quic_link::mux::QuicUdpListener;
    use serde_json::json;
    use std::sync::Mutex;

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
        let quic_task = crate::quic::spawn_quic_listener(node.clone(), quic_listener);

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_task = crate::quic::spawn_qmux_tcp_listener(node.clone(), tcp_listener);

        let uds_path = dir.path().join("probe.mux.sock");
        let uds_listener = tokio::net::UnixListener::bind(&uds_path).unwrap();
        let uds_task = crate::quic::spawn_qmux_uds_listener(node.clone(), uds_listener);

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
        let handler = GatewayHandler::new(node.clone());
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

    #[test]
    fn resolve_probe_target_with_link_selects_and_rejects() {
        let dir = tempfile::tempdir().unwrap();
        let peers_dir = dir.path().join("peers");
        std::fs::create_dir_all(&peers_dir).unwrap();
        std::fs::write(
            peers_dir.join("demo.toml"),
            concat!(
                "name = \"demo\"\n",
                "[endpoints]\n",
                "quic = \"quic://127.0.0.1:5228\"\n",
                "qmux = \"qmux://127.0.0.1:5229\"\n",
            ),
        )
        .unwrap();
        let node = MeshNode::new(
            Some(dir.path().join("node")),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![peers_dir],
                ..Default::default()
            }),
        );

        let selected = resolve_probe_target_with_link(&node, "demo", Some("qmux")).unwrap();
        assert_eq!(selected.target, "qmux://127.0.0.1:5229");

        let explicit_match =
            resolve_probe_target_with_link(&node, "quic://127.0.0.1:5228", Some("quic")).unwrap();
        assert_eq!(explicit_match.target, "quic://127.0.0.1:5228");

        let explicit_uri =
            resolve_probe_target_with_link(&node, "demo", Some("udp://127.0.0.1:5228")).unwrap();
        assert_eq!(explicit_uri.target, "udp://127.0.0.1:5228");

        assert!(resolve_probe_target_with_link(&node, "demo", Some("ble")).is_err());
        assert!(resolve_probe_target_with_link(&node, "demo", Some("espnow")).is_err());
        assert!(
            resolve_probe_target_with_link(&node, "quic://127.0.0.1:5228", Some("tcp")).is_err()
        );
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
        let remote_disc_task = crate::quic::spawn_qmux_tcp_listener(remote_disc_node, remote_qmux_tcp);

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
        let qmux_task = crate::quic::spawn_qmux_uds_listener(node.clone(), qmux_listener);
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
        let task_b = crate::quic::spawn_qmux_tcp_listener(node_b.clone(), tcp_b);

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
            GatewayHandler::new(node).handle_record(req).await.unwrap().unwrap()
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

        let reply = GatewayHandler::new(node)
            .with_ingress(Ingress::Uds, true)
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
    async fn dispatch_local_does_not_fall_back_to_json_stream() {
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

        let _stream_listener =
            tokio::net::UnixListener::bind(svc_dir.join("mesh.sock")).unwrap();

        let node = MeshNode::new(Some(dir.path().join("node")), None);
        let reply = GatewayHandler::new(node)
            .with_ingress(Ingress::Uds, true)
            .handle_record(TaggedRecord {
                component: NameOrTag::Tag(1902),
                method: NameOrTag::Tag(2),
                id: Some(json!(22)),
                env: [(NameOrTag::Tag(1), json!("hello"))].into_iter().collect(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(reply.to_string().contains("mesh.sock.fval"), "{reply:#}");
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

        let reply = GatewayHandler::new(node)
            .with_ingress(Ingress::Uds, true)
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

    #[tokio::test]
    async fn dispatch_local_clears_spoofed_from_when_caller_is_none() {
        struct CaptureFrom(Arc<std::sync::Mutex<Option<Option<mesh::auth::PeerIdentity>>>>);

        #[async_trait]
        impl TaggedRecordHandler for CaptureFrom {
            async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
                *self.0.lock().unwrap() = Some(record.from.clone());
                Ok(Some(response_ok(
                    record.id.unwrap_or_else(|| json!(0)),
                    json!({"ok": true}),
                )))
            }
        }

        let captured = Arc::new(std::sync::Mutex::new(None));
        let dir = tempfile::tempdir().unwrap();
        let node = MeshNode::new(Some(dir.path().to_path_buf()), None);
        node.mesh_services.register(
            "capture",
            MeshService {
                backend: crate::mesh_rest::MeshServiceBackend::Direct(Arc::new(CaptureFrom(
                    captured.clone(),
                ))),
                encoding: RpcEncoding::TaggedCbor,
                component: "capture".to_owned(),
            },
        );

        let reply = GatewayHandler::new(node)
            .with_ingress(Ingress::Uds, true)
            .handle_record(TaggedRecord {
                component: NameOrTag::Name("capture".into()),
                method: NameOrTag::Name("ping".into()),
                id: Some(json!(1)),
                from: Some(mesh::auth::PeerIdentity::from_name("root@example.com")),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.result, Some(json!({"ok": true})));
        assert_eq!(
            *captured.lock().unwrap(),
            Some(Some(mesh::auth::PeerIdentity::anon()))
        );
    }

    #[tokio::test]
    async fn resolve_local_candidates_disambiguates_shared_component_4_by_method() {
        let _env_lock = crate::test_utils::TEST_MUTEX.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let schema_root = dir.path().join("schemas");
        write_test_tools_schema(
            &schema_root,
            "alpha",
            json!([{"name": "alpha.one", "x-component-index": 4, "x-method-index": 2}]),
        );
        write_test_tools_schema(
            &schema_root,
            "zeta",
            json!([{"name": "zeta.two", "x-component-index": 4, "x-method-index": 8}]),
        );
        let _env_guard = LocalTestEnvGuard::set(&[("MESH_SCHEMA_DIR", &schema_root)]);

        let (zeta_candidates, _) = resolve_local_candidates(&TaggedRecord {
            component: NameOrTag::Tag(4),
            method: NameOrTag::Tag(8),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(zeta_candidates[0], "zeta");

        let (alpha_candidates, _) = resolve_local_candidates(&TaggedRecord {
            component: NameOrTag::Tag(4),
            method: NameOrTag::Tag(2),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(alpha_candidates[0], "alpha");
    }

    #[tokio::test]
    async fn dispatch_local_propagates_ingress_local_and_identity_to_activator() {
        struct CaptureActivator {
            run_base: std::path::PathBuf,
            captured: Arc<Mutex<Option<Caller>>>,
            server_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
        }

        #[async_trait]
        impl crate::router::Activator for CaptureActivator {
            async fn activate(&self, to: &Address, caller: &Caller) -> Result<()> {
                *self.captured.lock().unwrap() = Some(caller.clone());
                let svc_dir = self.run_base.join(&to.component);
                std::fs::create_dir_all(&svc_dir)?;
                let listener =
                    mesh::seqpacket::UnixSeqpacketListener::bind(svc_dir.join("mesh.sock.fval"))?;
                let task = tokio::spawn(async move {
                    let conn = listener.accept().await.unwrap();
                    let (rec, _fds) = conn.recv_cbor_record().await.unwrap().unwrap();
                    let reply = response_ok(rec.id.unwrap(), json!({"ok": true}));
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
            "demo_remote_act",
            json!([{
                "name": "demo_remote_act.ping",
                "x-component-index": 1909,
                "x-method-index": 1,
                "inputSchema": { "properties": {} }
            }]),
        );
        let _env_guard = LocalTestEnvGuard::set(&[
            ("MESH_SCHEMA_DIR", &schema_root),
            ("MESH_RUN_BASE", &run_base),
        ]);

        let captured = Arc::new(Mutex::new(None));
        let activator = Arc::new(CaptureActivator {
            run_base: run_base.clone(),
            captured: captured.clone(),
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

        let reply = GatewayHandler::new(node)
            .with_ingress(Ingress::Quic, false)
            .with_caller(Some(mesh::auth::PeerIdentity::from_name(
                "alice@example.com",
            )))
            .handle_record(TaggedRecord {
                component: NameOrTag::Tag(1909),
                method: NameOrTag::Tag(1),
                id: Some(json!(44)),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.result, Some(json!({"ok": true})));
        let caller = captured.lock().unwrap().clone().expect("activator called");
        assert_eq!(caller.ingress, Ingress::Quic);
        assert!(!caller.local);
        assert_eq!(caller.identity.as_deref(), Some("alice@example.com"));
        activator.server_task.lock().unwrap().take().unwrap().await.unwrap();
    }

    #[tokio::test]
    async fn forward_record_supports_one_way_message_over_stream() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("oneway.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<TaggedRecord>();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let rec = mesh::wire::read_cbor_record(&mut stream)
                .await
                .unwrap()
                .unwrap();
            let _ = tx.send(rec);
        });

        let node = MeshNode::new(Some(dir.path().join("node")), None);
        let outcome = GatewayHandler::new(node)
            .with_ingress(Ingress::Http, false)
            .forward_record(TaggedRecord {
                component: NameOrTag::Name("notify".into()),
                method: NameOrTag::Name("ping".into()),
                to: Some(Value::String(format!("uds://{}", sock_path.display()))),
                id: None,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(outcome.is_none());

        let received = rx.await.unwrap();
        assert!(received.id.is_none());
        assert!(received.to.is_none());
        assert_eq!(received.component.text(), "notify");
        assert_eq!(received.method.text(), "ping");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn forward_record_propagates_caller_ingress_local_and_identity_to_router() {
        struct CaptureStreamHandler(Arc<Mutex<Option<Caller>>>);

        #[async_trait]
        impl crate::router::StreamHandler for CaptureStreamHandler {
            async fn handle(
                &self,
                request: StreamRequest,
                mut stream: Box<dyn MeshStream>,
            ) -> Result<()> {
                *self.0.lock().unwrap() = Some(request.caller);
                let rec = mesh::wire::read_cbor_record(&mut stream)
                    .await?
                    .context("missing request record")?;
                let reply = response_ok(rec.id.unwrap_or_else(|| json!(0)), json!({"ok": true}));
                mesh::wire::write_cbor_record(&mut stream, &reply).await?;
                Ok(())
            }
        }

        let captured = Arc::new(Mutex::new(None));
        let dir = tempfile::tempdir().unwrap();
        let node = MeshNode::new(Some(dir.path().join("node")), None);
        node.router.table.set_static(vec![crate::router::RouteEntry {
            matches: crate::router::RouteMatch::Host("routed.local".to_owned()),
            target: crate::router::RouteTarget::Handler(Arc::new(CaptureStreamHandler(
                captured.clone(),
            ))),
            policy: crate::router::RoutePolicy::default(),
            source: crate::router::RouteSource::Static {
                file: "test".to_owned(),
            },
        }]);

        let reply = GatewayHandler::new(node)
            .with_ingress(Ingress::Http, false)
            .with_caller(Some(mesh::auth::PeerIdentity::from_name(
                "bob@example.com",
            )))
            .forward_record(TaggedRecord {
                component: NameOrTag::Name("svc".into()),
                method: NameOrTag::Name("ping".into()),
                id: Some(json!(9)),
                to: Some(Value::String("routed.local:1234".to_owned())),
                ..Default::default()
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.result, Some(json!({"ok": true})));
        let caller = captured.lock().unwrap().clone().expect("handler called");
        assert_eq!(caller.ingress, Ingress::Http);
        assert!(!caller.local);
        assert_eq!(caller.identity.as_deref(), Some("bob@example.com"));
    }

    #[tokio::test]
    async fn serve_gateway_seqpacket_supports_files_stream_dgram_binary_and_egress_translation() {
        use tokio::io::AsyncWriteExt as _;

        let dir = tempfile::tempdir().unwrap();
        let peers_dir = dir.path().join("peers");
        std::fs::create_dir_all(&peers_dir).unwrap();
        let jsonrpc_sock = dir.path().join("peer-json.sock");
        std::fs::write(
            peers_dir.join("json-peer.toml"),
            format!(
                "name = \"json-peer\"\nencoding = \"json-rpc\"\n\n[endpoints]\nuds = \"{}\"\n",
                jsonrpc_sock.display()
            ),
        )
        .unwrap();
        let node = MeshNode::new(
            Some(dir.path().join("node")),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![peers_dir],
                ..Default::default()
            }),
        );
        let gw_sock = dir.path().join("gw.sock.fval");
        let gw_listener = mesh::seqpacket::bind_seqpacket_replacing_stale(&gw_sock).unwrap();

        // QUIC peer serving echo records, dgrams, and binary stream bodies.
        let quic_listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let quic_addr = quic_listener.local_addr().unwrap().to_string();
        let quic_task = tokio::spawn(serve_records_listener(quic_listener, Arc::new(DirectEcho)));

        let bin_listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let bin_addr = bin_listener.local_addr().unwrap().to_string();
        let bin_task = tokio::spawn(bin_listener.serve_streams(|mut stream, _peer| async move {
            let frame = mesh::wire::read_cbor_stream_frame(&mut stream)
                .await
                .unwrap()
                .unwrap();
            if frame.record.method.text() == "subscribe" {
                for seq in 1..=2 {
                    mesh::wire::write_cbor_record(
                        &mut stream,
                        &response_ok(frame.record.id.clone().unwrap(), json!({"seq": seq})),
                    )
                    .await
                    .unwrap();
                }
                stream.shutdown().await.unwrap();
                return;
            }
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

        // Local FVal4 seqpacket:// peer.
        let seq_peer_path = dir.path().join("peer.sock.fval");
        let seq_peer_listener =
            mesh::seqpacket::bind_seqpacket_replacing_stale(&seq_peer_path).unwrap();
        let seq_peer_task = tokio::spawn(async move {
            let conn = seq_peer_listener.accept().await.unwrap();
            let (req, _) = conn.recv_fval_record().await.unwrap().unwrap();
            conn.send_fval_record(
                &response_ok(req.id.unwrap(), json!({"via": "seqpacket"})),
                &[],
            )
            .await
            .unwrap();
        });

        // Local JSON-RPC and text UDS stream peers registered via peer config.
        let jsonrpc_listener = tokio::net::UnixListener::bind(&jsonrpc_sock).unwrap();
        let jsonrpc_task = tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt as _;
            let (stream, _) = jsonrpc_listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(stream);
            let mut line = String::new();
            tokio::io::BufReader::new(r).read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["jsonrpc"], "2.0");
            w.write_all(
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"via\":\"jsonrpc\"}}}}\n",
                    req["id"]
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let text_sock = dir.path().join("peer.text");
        let text_listener = tokio::net::UnixListener::bind(&text_sock).unwrap();
        let text_task = tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt as _;
            let (stream, _) = text_listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(stream);
            let mut line = String::new();
            tokio::io::BufReader::new(r).read_line(&mut line).await.unwrap();
            assert_eq!(line.trim(), "echo.txt", "{line}");
            w.write_all(b"response via=text\n").await.unwrap();
        });

        let gw_node = node.clone();
        let gw_task = tokio::spawn(async move {
            loop {
                let conn = gw_listener.accept().await.unwrap();
                let n = gw_node.clone();
                tokio::spawn(async move {
                    let handler = GatewayHandler::new(n).with_ingress(Ingress::Uds, true);
                    let _ = serve_gateway_seqpacket(handler, conn).await;
                });
            }
        });

        // 1. Sequential local files.write + files.read (body packets)
        let write_conn = mesh::seqpacket::UnixSeqpacket::connect(&gw_sock)
            .await
            .unwrap();
        write_conn
            .send_fval_record(
                &TaggedRecord {
                    component: NameOrTag::Name("files".into()),
                    method: NameOrTag::Name("write".into()),
                    id: Some(json!(1)),
                    env: [(NameOrTag::Name("name".into()), json!("demo"))]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        write_conn.send_body_packets(b"hello-file").await.unwrap();
        write_conn.shutdown_write().unwrap();
        let (write_reply, _) = write_conn.recv_fval_record().await.unwrap().unwrap();
        assert_eq!(write_reply.id, Some(json!(1)));
        assert!(write_reply.result.is_some(), "{write_reply:?}");

        let read_conn = mesh::seqpacket::UnixSeqpacket::connect(&gw_sock)
            .await
            .unwrap();
        read_conn
            .send_fval_record(
                &TaggedRecord {
                    component: NameOrTag::Name("files".into()),
                    method: NameOrTag::Name("read".into()),
                    id: Some(json!(2)),
                    env: [(NameOrTag::Name("name".into()), json!("demo"))]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        read_conn.shutdown_write().unwrap();
        let (read_hdr, _) = read_conn.recv_fval_record().await.unwrap().unwrap();
        assert_eq!(read_hdr.id, Some(json!(2)));
        let mut downloaded = Vec::new();
        while let Some(pkt) = read_conn.recv_packet().await.unwrap() {
            downloaded.extend_from_slice(&pkt.bytes);
        }
        assert_eq!(downloaded, b"hello-file");

        // 2. dgram://, seqpacket://, json-peer (JsonRpc), and .text egress
        let dgram_reply = mesh::rpc::call_seqpacket_record(
            &gw_sock,
            &TaggedRecord {
                component: NameOrTag::Name("echo".into()),
                method: NameOrTag::Name("dgram".into()),
                id: Some(json!(3)),
                to: Some(json!(format!("dgram://{quic_addr}"))),
                env: [(NameOrTag::Name("msg".into()), json!("hi"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(dgram_reply.result.unwrap()["echo"], "hi");

        let seq_reply = mesh::rpc::call_seqpacket_record(
            &gw_sock,
            &TaggedRecord {
                component: NameOrTag::Name("echo".into()),
                method: NameOrTag::Name("seq".into()),
                id: Some(json!(4)),
                to: Some(json!(format!("seqpacket://{}", seq_peer_path.display()))),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(seq_reply.result, Some(json!({"via": "seqpacket"})));

        let jsonrpc_reply = mesh::rpc::call_seqpacket_record(
            &gw_sock,
            &TaggedRecord {
                component: NameOrTag::Name("echo".into()),
                method: NameOrTag::Name("json".into()),
                id: Some(json!(5)),
                to: Some(json!("json-peer")),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(jsonrpc_reply.result, Some(json!({"via": "jsonrpc"})));

        let text_reply = mesh::rpc::call_seqpacket_record(
            &gw_sock,
            &TaggedRecord {
                component: NameOrTag::Name("echo".into()),
                method: NameOrTag::Name("txt".into()),
                id: Some(json!(6)),
                to: Some(json!(format!("uds://{}", text_sock.display()))),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(text_reply.result, Some(json!({"via": "text"})));

        // 3. Binary --in/--out forwarding over quic://
        let fwd_conn = mesh::seqpacket::UnixSeqpacket::connect(&gw_sock)
            .await
            .unwrap();
        fwd_conn
            .send_fval_record(
                &TaggedRecord {
                    component: NameOrTag::Name("bin".into()),
                    method: NameOrTag::Name("rev".into()),
                    id: Some(json!(7)),
                    to: Some(json!(format!("quic://{bin_addr}"))),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        fwd_conn.send_body_packets(b"abcdef").await.unwrap();
        fwd_conn.shutdown_write().unwrap();
        let (fwd_hdr, _) = fwd_conn.recv_fval_record().await.unwrap().unwrap();
        assert_eq!(fwd_hdr.result, Some(json!({"len": 6})));
        let mut fwd_body = Vec::new();
        while let Some(pkt) = fwd_conn.recv_packet().await.unwrap() {
            fwd_body.extend_from_slice(&pkt.bytes);
        }
        assert_eq!(fwd_body, b"fedcba");

        // 4. *subscribe forwarding over quic:// yields multiple FVal4 packets
        let sub_conn = mesh::seqpacket::UnixSeqpacket::connect(&gw_sock)
            .await
            .unwrap();
        sub_conn
            .send_fval_record(
                &TaggedRecord {
                    component: NameOrTag::Name("trace".into()),
                    method: NameOrTag::Name("subscribe".into()),
                    id: Some(json!(8)),
                    to: Some(json!(format!("quic://{bin_addr}"))),
                    ..Default::default()
                },
                &[],
            )
            .await
            .unwrap();
        sub_conn.shutdown_write().unwrap();
        let mut seqs = Vec::new();
        while let Some((rec, _)) = sub_conn.recv_fval_record().await.unwrap() {
            seqs.push(rec.result.unwrap()["seq"].as_u64().unwrap());
        }
        assert_eq!(seqs, vec![1, 2]);

        // 5. Reject plain JSONL text directly on serve_gateway_seqpacket
        let bad_sock = dir.path().join("bad.sock.fval");
        let bad_listener = mesh::seqpacket::bind_seqpacket_replacing_stale(&bad_sock).unwrap();
        let bad_handler = GatewayHandler::new(node).with_ingress(Ingress::Uds, true);
        let bad_server = tokio::spawn(async move {
            let c = bad_listener.accept().await.unwrap();
            serve_gateway_seqpacket(bad_handler, c).await
        });
        let bad_conn = mesh::seqpacket::UnixSeqpacket::connect(&bad_sock)
            .await
            .unwrap();
        bad_conn
            .send_packet(br#"{"jsonrpc":"2.0","id":9,"method":"mesh.initialize"}"#, &[])
            .await
            .unwrap();
        drop(bad_conn);
        assert!(bad_server.await.unwrap().is_err());

        gw_task.abort();
        quic_task.abort();
        bin_task.abort();
        seq_peer_task.await.unwrap();
        jsonrpc_task.await.unwrap();
        text_task.await.unwrap();
    }

    #[tokio::test]
    async fn serve_node_mux_stream_accepts_line_formats_and_translates_egress() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let peers_dir = dir.path().join("peers");
        std::fs::create_dir_all(&peers_dir).unwrap();
        let json_path = dir.path().join("target.json.sock");
        std::fs::write(
            peers_dir.join("jpeer.toml"),
            format!(
                "name = \"jpeer\"\nencoding = \"json-rpc\"\n\n[endpoints]\nuds = \"{}\"\n",
                json_path.display()
            ),
        )
        .unwrap();
        let node = MeshNode::new(
            Some(dir.path().join("node")),
            Some(crate::MeshNodeConfig {
                peer_dirs: vec![peers_dir],
                ..Default::default()
            }),
        );

        // Egress targets: seqpacket://, JsonRpc peer, and .text peer.
        let seq_path = dir.path().join("target.sock.fval");
        let seq_listener = mesh::seqpacket::bind_seqpacket_replacing_stale(&seq_path).unwrap();
        let seq_task = tokio::spawn(async move {
            let conn = seq_listener.accept().await.unwrap();
            let (req, _) = conn.recv_fval_record().await.unwrap().unwrap();
            conn.send_fval_record(
                &response_ok(req.id.unwrap(), json!({"egress": "fval4"})),
                &[],
            )
            .await
            .unwrap();
        });

        let json_listener = tokio::net::UnixListener::bind(&json_path).unwrap();
        let json_task = tokio::spawn(async move {
            let (stream, _) = json_listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(stream);
            let mut line = String::new();
            tokio::io::BufReader::new(r).read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            w.write_all(
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"egress\":\"jsonrpc\"}}}}\n",
                    req["id"]
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        });

        let text_path = dir.path().join("target.text");
        let text_listener = tokio::net::UnixListener::bind(&text_path).unwrap();
        let text_task = tokio::spawn(async move {
            let (stream, _) = text_listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(stream);
            let mut line = String::new();
            tokio::io::BufReader::new(r).read_line(&mut line).await.unwrap();
            w.write_all(b"response egress=text\n").await.unwrap();
        });

        let handler = Arc::new(GatewayHandler::new(node.clone()).with_ingress(Ingress::Quic, false));

        // 1. JSON-RPC ingress -> FVal4 seqpacket:// egress
        let (mut client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(serve_node_mux_stream(node.clone(), handler.clone(), server));
        client
            .write_all(
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"svc.ping\",\"to\":\"seqpacket://{}\",\"params\":{{}}}}\n",
                    seq_path.display()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut line = String::new();
        tokio::io::BufReader::new(&mut client).read_line(&mut line).await.unwrap();
        let v: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["result"], json!({"egress": "fval4"}));
        client.shutdown().await.unwrap();
        t.await.unwrap().unwrap();

        // 2. JSONL ingress -> JsonRpc egress
        let (mut client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(serve_node_mux_stream(node.clone(), handler.clone(), server));
        client
            .write_all(b"{\"id\":2,\"method\":\"svc.ping\",\"to\":\"jpeer\"}\n")
            .await
            .unwrap();
        let mut line = String::new();
        tokio::io::BufReader::new(&mut client).read_line(&mut line).await.unwrap();
        let v: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["result"], json!({"egress": "jsonrpc"}));
        client.shutdown().await.unwrap();
        t.await.unwrap().unwrap();

        // 3. Structured text ingress -> .text egress
        let (mut client, server) = tokio::io::duplex(4096);
        let t = tokio::spawn(serve_node_mux_stream(node, handler, server));
        client
            .write_all(
                format!("svc.ping id=3 to=uds://{}\n", text_path.display()).as_bytes(),
            )
            .await
            .unwrap();
        let mut line = String::new();
        tokio::io::BufReader::new(&mut client).read_line(&mut line).await.unwrap();
        assert!(line.starts_with("response "), "{line}");
        assert!(line.contains("egress=text"), "{line}");
        client.shutdown().await.unwrap();
        t.await.unwrap().unwrap();

        seq_task.await.unwrap();
        json_task.await.unwrap();
        text_task.await.unwrap();
    }
}
