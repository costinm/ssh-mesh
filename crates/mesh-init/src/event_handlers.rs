//! Declarative (`[[EventHandler]]`) and runtime (`handler` RPC) event handler
//! registration and dispatch for `mesh-init`.
//!
//! Consumes `mesh-init`'s existing kernel `NETLINK_ROUTE` (`net.event`),
//! `NETLINK_KOBJECT_UEVENT` (`device.event`), `service.exit`, and injected
//! `event` streams in default builds without requiring `advanced-hooks` or CEL.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{debug, info, warn};

use crate::config::{AppConfig, ConfigDirEntry, EventHandlerConfig, manifest_triggers_trusted};
use crate::daemon::Daemon;

const DEFAULT_COOLDOWN_MS: u64 = 1_000;
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const BLOCKED_EVENT_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EventHandlerDescriptor {
    pub name: String,
    pub event: String,
    #[serde(rename = "match")]
    pub filter: BTreeMap<String, String>,
    #[serde(rename = "do")]
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_method: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, Value>,
    pub pass_event: bool,
    pub cooldown_ms: u64,
    pub once: bool,
    pub source: String,
    pub armed: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct RegisteredHandler {
    pub name: String,
    pub event: String,
    pub filter: BTreeMap<String, String>,
    pub action: String,
    pub service: Option<String>,
    pub method: Option<String>,
    pub params: BTreeMap<String, Value>,
    pub pass_event: bool,
    pub cooldown_ms: u64,
    pub once: bool,
    pub source: String,
    pub armed: bool,
    pub last_fired: Option<Instant>,
}

impl RegisteredHandler {
    fn from_config(cfg: &EventHandlerConfig, index: usize, owner_service: &str) -> Self {
        let name = if cfg.name.trim().is_empty() {
            format!("{owner_service}#handler-{index}")
        } else {
            cfg.name.trim().to_owned()
        };
        let service = cfg
            .service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| Some(owner_service.to_owned()));
        let method = cfg
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let action = resolve_effective_action(cfg.action.as_deref(), method.as_deref());
        Self {
            name,
            event: normalize_event_name(&cfg.event),
            filter: cfg.filter.clone(),
            action,
            service,
            method,
            params: cfg.params.clone(),
            pass_event: cfg.pass_event,
            cooldown_ms: cfg.cooldown_ms.unwrap_or(DEFAULT_COOLDOWN_MS),
            once: cfg.once,
            source: format!("manifest:{owner_service}"),
            armed: true,
            last_fired: None,
        }
    }

    pub fn descriptor(&self) -> EventHandlerDescriptor {
        EventHandlerDescriptor {
            name: self.name.clone(),
            event: self.event.clone(),
            filter: self.filter.clone(),
            action: self.action.clone(),
            service: self.service.clone(),
            call_method: self.method.clone(),
            params: self.params.clone(),
            pass_event: self.pass_event,
            cooldown_ms: self.cooldown_ms,
            once: self.once,
            source: self.source.clone(),
            armed: self.armed,
        }
    }
}

pub(crate) fn normalize_event_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "uevent" {
        "device.event".to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub(crate) fn resolve_effective_action(explicit: Option<&str>, method: Option<&str>) -> String {
    let trimmed = explicit.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        Some(act) => act.to_ascii_lowercase(),
        None if method.is_some_and(|m| !m.trim().is_empty()) => "call".to_owned(),
        None => "start".to_owned(),
    }
}

pub fn validate_handler_spec(action: &str, service: Option<&str>, method: Option<&str>) -> Result<(), String> {
    let svc = service
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "handler requires a target `service`".to_owned())?;
    match action {
        "call" => {
            if svc == "mesh-init" {
                return Err("handler `call` cannot target mesh-init itself".to_owned());
            }
            if method.map(str::trim).filter(|s| !s.is_empty()).is_none() {
                return Err("handler action `call` requires `call_method`".to_owned());
            }
            Ok(())
        }
        "start" | "restart" | "stop" | "unfreeze" => Ok(()),
        other => Err(format!(
            "unsupported handler `do` action {:?}; expected call, start, restart, stop, or unfreeze",
            other
        )),
    }
}

/// Glob matcher supporting literal characters and `*` wildcards.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let p = pattern.as_bytes();
    let v = value.as_bytes();
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_vi = 0usize;

    while vi < v.len() {
        if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_vi = vi;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_vi += 1;
            vi = star_vi;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn field_value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        Value::Array(_) | Value::Object(_) => Some(value.to_string()),
    }
}

fn handler_matches(filter: &BTreeMap<String, String>, fields: &BTreeMap<String, Value>) -> bool {
    for (key, pattern) in filter {
        let Some(raw) = fields.get(key) else {
            return false;
        };
        let Some(text) = field_value_to_string(raw) else {
            return false;
        };
        if !glob_match(pattern, &text) {
            return false;
        }
    }
    true
}

#[derive(Default)]
struct RegistryState {
    declarative: Vec<RegisteredHandler>,
    dynamic: BTreeMap<String, RegisteredHandler>,
}

/// Thread-safe registry holding declarative manifest `[[EventHandler]]` chains
/// and runtime RPC-registered handlers.
#[derive(Default)]
pub struct EventHandlerRegistry {
    state: Mutex<RegistryState>,
}

impl EventHandlerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace declarative handlers loaded from trusted manifests (preserving
    /// dynamic handlers registered over control RPC).
    pub(crate) fn load_declarative(&self, handlers: Vec<RegisteredHandler>) {
        self.state.lock().declarative = handlers;
    }

    pub(crate) fn register_dynamic(&self, handler: RegisteredHandler) -> EventHandlerDescriptor {
        let desc = handler.descriptor();
        self.state.lock().dynamic.insert(handler.name.clone(), handler);
        desc
    }

    pub fn unregister_dynamic(&self, name: &str) -> bool {
        self.state.lock().dynamic.remove(name).is_some()
    }

    pub fn get_dynamic_service(&self, name: &str) -> Option<String> {
        self.state
            .lock()
            .dynamic
            .get(name)
            .and_then(|h| h.service.clone())
    }

    pub fn list(&self) -> Vec<EventHandlerDescriptor> {
        let state = self.state.lock();
        let mut out: Vec<EventHandlerDescriptor> =
            state.declarative.iter().map(RegisteredHandler::descriptor).collect();
        out.extend(state.dynamic.values().map(RegisteredHandler::descriptor));
        out
    }

    /// Return handlers matching `(event_name, fields)` that are currently armed
    /// and outside their cooldown window, updating `last_fired` / `once` state.
    pub(crate) fn match_and_take_due(
        &self,
        event_name: &str,
        fields: &BTreeMap<String, Value>,
        now: Instant,
    ) -> Vec<RegisteredHandler> {
        let event_key = normalize_event_name(event_name);
        let mut state = self.state.lock();
        let mut due = Vec::new();

        for h in &mut state.declarative {
            if !h.armed || h.event != event_key || !handler_matches(&h.filter, fields) {
                continue;
            }
            if h.last_fired
                .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(h.cooldown_ms))
            {
                continue;
            }
            h.last_fired = Some(now);
            if h.once {
                h.armed = false;
            }
            due.push(h.clone());
        }

        let mut remove_names = Vec::new();
        for (name, h) in &mut state.dynamic {
            if !h.armed || h.event != event_key || !handler_matches(&h.filter, fields) {
                continue;
            }
            if h.last_fired
                .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(h.cooldown_ms))
            {
                continue;
            }
            h.last_fired = Some(now);
            if h.once {
                h.armed = false;
                remove_names.push(name.clone());
            }
            due.push(h.clone());
        }
        for name in remove_names {
            state.dynamic.remove(&name);
        }

        due
    }
}

/// Collect declarative `[[EventHandler]]` rules across trusted service configs
/// in deterministic service-name order.
pub(crate) fn collect_event_handlers(
    configs: &HashMap<String, AppConfig>,
    config_dirs: &[ConfigDirEntry],
) -> Vec<RegisteredHandler> {
    let mut keys: Vec<&String> = configs.keys().collect();
    keys.sort();
    let mut out = Vec::new();
    for key in keys {
        let Some(cfg) = configs.get(key) else {
            continue;
        };
        if cfg.event_handlers.is_empty() {
            continue;
        }
        if manifest_triggers_trusted(cfg, config_dirs) {
            for (idx, h) in cfg.event_handlers.iter().enumerate() {
                if h.event.trim().is_empty() {
                    warn!(service = %cfg.name, index = idx, "skipping_event_handler_without_event");
                    continue;
                }
                let reg = RegisteredHandler::from_config(h, idx, &cfg.name);
                if let Err(reason) =
                    validate_handler_spec(&reg.action, reg.service.as_deref(), reg.method.as_deref())
                {
                    warn!(service = %cfg.name, handler = %reg.name, %reason, "skipping_invalid_event_handler");
                    continue;
                }
                out.push(reg);
            }
        } else {
            warn!(
                service = %cfg.name,
                source = cfg.source_path.as_deref().unwrap_or("<none>"),
                count = cfg.event_handlers.len(),
                "skipping_event_handlers_from_untrusted_manifest"
            );
        }
    }
    out
}

fn sanitize_env_suffix(key: &str) -> Option<String> {
    let mut out = String::with_capacity(key.len());
    for b in key.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push((b as char).to_ascii_uppercase());
        } else if b == b'_' || b == b'-' || b == b'.' {
            out.push('_');
        }
    }
    (!out.is_empty()).then_some(out)
}

fn build_event_env(event_name: &str, fields: &BTreeMap<String, Value>) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("MESH_EVENT_NAME".to_owned(), event_name.to_owned());
    for (k, v) in fields {
        let Some(val_str) = field_value_to_string(v) else {
            continue;
        };
        let Some(suffix) = sanitize_env_suffix(k) else {
            continue;
        };
        let key = format!("MESH_EVENT_{suffix}");
        if BLOCKED_EVENT_ENV_VARS.contains(&key.as_str()) {
            continue;
        }
        env.insert(key, val_str);
    }
    env
}

async fn call_local_service_rpc(
    daemon: &Daemon,
    service: &str,
    raw_method: &str,
    params: &BTreeMap<String, Value>,
    pass_event: bool,
    fields: &BTreeMap<String, Value>,
) -> Result<(), String> {
    if service == "mesh-init" {
        return Err("re-entrant call to mesh-init refused".to_owned());
    }
    let configured_addr = daemon
        .configs
        .lock()
        .get(service)
        .and_then(|c| c.mesh.as_ref())
        .and_then(|m| m.address.clone());

    let endpoint = if let Some(addr) = configured_addr.filter(|s| !s.trim().is_empty()) {
        mesh::rpc::RpcEndpoint::detect_destination(addr.trim(), None)
            .map_err(|e| format!("invalid mesh address for {service:?}: {e}"))?
    } else {
        match mesh::rpc::RpcEndpoint::resolve_destination(service, None) {
            Ok(Some(ep)) => ep,
            _ => {
                let sock_path = mesh::paths::resolve_service_socket(service);
                mesh::rpc::RpcEndpoint::detect_destination(&sock_path.to_string_lossy(), None)
                    .map_err(|e| format!("resolve endpoint for {service:?}: {e}"))?
            }
        }
    };

    let socket_path = match &endpoint.transport {
        mesh::rpc::RpcTransport::UdsSeqpacket(p) | mesh::rpc::RpcTransport::UdsStream(p) => p,
        _ => return Err(format!("unsupported handler transport for {service:?}")),
    };
    if !daemon.config.socket_path.is_empty() {
        let own_stream = Path::new(&daemon.config.socket_path);
        let own_cbor_str = crate::server::seqpacket_socket_path(&daemon.config.socket_path);
        let own_cbor = Path::new(&own_cbor_str);
        if socket_path == own_stream
            || socket_path == own_cbor
            || mesh::seqpacket::seqpacket_path(socket_path) == own_cbor
        {
            return Err("re-entrant call to mesh-init control socket refused".to_owned());
        }
    }

    let (component_name, method_name) = if let Some((comp, meth)) = raw_method.split_once('.') {
        (comp, meth)
    } else {
        (service, raw_method)
    };
    if component_name.is_empty() || method_name.is_empty() {
        return Err(format!("invalid RPC method {raw_method:?}"));
    }

    let mut env = BTreeMap::new();
    for (k, v) in params {
        env.insert(mesh::tagged::NameOrTag::Name(k.clone()), v.clone());
    }
    if pass_event && !params.contains_key("event") {
        let event_obj: serde_json::Map<String, Value> =
            fields.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        env.insert(
            mesh::tagged::NameOrTag::Name("event".to_owned()),
            Value::Object(event_obj),
        );
    }

    let record = mesh::tagged::TaggedRecord {
        component: mesh::tagged::NameOrTag::Name(component_name.to_owned()),
        method: mesh::tagged::NameOrTag::Name(method_name.to_owned()),
        id: Some(json!(1)),
        env,
        ..Default::default()
    };

    let full_method = format!("{component_name}.{method_name}");
    let catalog = mesh::rpc::resolve_catalog_for_target(service, Some(&full_method))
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
            tokio::time::timeout(CALL_TIMEOUT, call_fut)
                .await
                .map_err(|_| format!("RPC call {full_method} to {service}: timed out"))?
                .map_err(|e| format!("RPC call {full_method} to {service}: {e}"))?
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
                    Err(seq_err) if endpoint.encoding == mesh::rpc::RpcEncoding::Text => {
                        Err(seq_err).map_err(|_| {
                            anyhow::anyhow!("unsupported text RPC encoding for {service:?}")
                        })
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
                        Err(_) => Err(seq_err),
                    },
                }
            };
            tokio::time::timeout(CALL_TIMEOUT, call_fut)
                .await
                .map_err(|_| format!("RPC call {full_method} to {service}: timed out"))?
                .map_err(|e| format!("RPC call {full_method} to {service}: {e}"))?
        }
        _ => return Err(format!("unsupported handler transport for {service:?}")),
    };
    if let Some(rec) = reply {
        mesh::rpc::unwrap_rpc_result(&rec)
            .map(|_| ())
            .map_err(|e| format!("RPC {full_method} to {service} failed: {e}"))?;
    }
    Ok(())
}

async fn execute_handler(
    daemon: Arc<Daemon>,
    handler: RegisteredHandler,
    event_name: String,
    fields: BTreeMap<String, Value>,
) {
    let Some(service) = handler.service.as_deref() else {
        return;
    };
    let result = match handler.action.as_str() {
        "call" => {
            let Some(method) = handler.method.as_deref() else {
                return;
            };
            call_local_service_rpc(
                &daemon,
                service,
                method,
                &handler.params,
                handler.pass_event,
                &fields,
            )
            .await
        }
        "start" => {
            let env = if handler.pass_event {
                build_event_env(&event_name, &fields)
            } else {
                HashMap::new()
            };
            daemon
                .hook_start_service(service, Vec::new(), env)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        "restart" => daemon
            .hook_restart_service(service)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        "stop" => daemon
            .hook_stop_service(service)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        "unfreeze" => daemon
            .hook_unfreeze_service(service)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string()),
        other => Err(format!("unknown handler action {other:?}")),
    };
    match result {
        Ok(()) => info!(
            handler = %handler.name,
            event = %event_name,
            action = %handler.action,
            service = %service,
            "event_handler_executed"
        ),
        Err(error) => warn!(
            handler = %handler.name,
            event = %event_name,
            action = %handler.action,
            service = %service,
            %error,
            "event_handler_failed"
        ),
    }
}

/// Match and asynchronously execute all registered handlers for `(event_name, fields)`.
pub(crate) fn dispatch_event(
    daemon: &Arc<Daemon>,
    event_name: &str,
    fields: &BTreeMap<String, Value>,
) -> usize {
    let due = daemon
        .event_handlers
        .match_and_take_due(event_name, fields, Instant::now());
    let count = due.len();
    for handler in due {
        let d = daemon.clone();
        let ev = event_name.to_owned();
        let f = fields.clone();
        tokio::spawn(async move {
            execute_handler(d, handler, ev, f).await;
        });
    }
    count
}

/// Background dispatcher bridging kernel netlink/uevent/service-exit streams
/// to registered `[[EventHandler]]` and dynamic `handler` entries.
pub(crate) fn spawn_event_handler_dispatcher(daemon: Arc<Daemon>) {
    let mut net_rx = daemon.net_event_tx.subscribe();
    let mut dev_rx = daemon.device_event_tx.subscribe();
    let mut exit_rx = daemon.service_exit_tx.subscribe();
    let mut shutdown_rx = daemon.shutdown_tx.subscribe();

    tokio::spawn(async move {
        debug!("event_handler_dispatcher_started");
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = net_rx.recv() => {
                    match res {
                        Ok(ev) => {
                            let fields = ev.to_hook_fields();
                            dispatch_event(&daemon, "net.event", &fields);
                            daemon.dispatch_jobs(mesh::jobs::event::SystemEvent::CustomCondition {
                                key: "net.event".into(), value: true,
                            }).await;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!(skipped = n, "event_handler_net_rx_lagged");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                res = dev_rx.recv() => {
                    match res {
                        Ok(ev) => {
                            let fields = ev.to_hook_fields();
                            dispatch_event(&daemon, "device.event", &fields);
                            daemon.dispatch_jobs(mesh::jobs::event::SystemEvent::CustomCondition {
                                key: "device.event".into(), value: true,
                            }).await;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!(skipped = n, "event_handler_device_rx_lagged");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                res = exit_rx.recv() => {
                    match res {
                        Ok(svc_name) => {
                            let mut fields = BTreeMap::new();
                            fields.insert("service".into(), Value::String(svc_name));
                            dispatch_event(&daemon, "service.exit", &fields);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            warn!(skipped = n, "event_handler_exit_rx_lagged");
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
        debug!("event_handler_dispatcher_stopped");
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::DaemonConfig;
    use mesh::config::{AppConfig, EventHandlerConfig, MeshSection};

    #[test]
    fn glob_match_handles_wildcards_and_literals() {
        assert!(glob_match("wlan*", "wlan0"));
        assert!(glob_match("wlan*", "wlan1"));
        assert!(!glob_match("wlan*", "eth0"));
        assert!(glob_match("*USB*", "ttyUSB0"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exact2"));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn match_and_take_due_enforces_filters_cooldown_and_once() {
        let reg = EventHandlerRegistry::new();
        let t0 = Instant::now();
        reg.register_dynamic(RegisteredHandler {
            name: "reconcile-wlan".to_owned(),
            event: "net.event".to_owned(),
            filter: BTreeMap::from([
                ("action".to_owned(), "new_link".to_owned()),
                ("ifname".to_owned(), "wlan*".to_owned()),
            ]),
            action: "call".to_owned(),
            service: Some("lmesh".to_owned()),
            method: Some("net.reconcile".to_owned()),
            params: BTreeMap::new(),
            pass_event: false,
            cooldown_ms: 500,
            once: false,
            source: "rpc:test".to_owned(),
            armed: true,
            last_fired: None,
        });
        reg.register_dynamic(RegisteredHandler {
            name: "one-shot".to_owned(),
            event: "net.event".to_owned(),
            filter: BTreeMap::from([("up".to_owned(), "true".to_owned())]),
            action: "start".to_owned(),
            service: Some("lmesh".to_owned()),
            method: None,
            params: BTreeMap::new(),
            pass_event: false,
            cooldown_ms: 0,
            once: true,
            source: "rpc:test".to_owned(),
            armed: true,
            last_fired: None,
        });

        let mut fields = BTreeMap::new();
        fields.insert("action".into(), Value::String("new_link".into()));
        fields.insert("ifname".into(), Value::String("wlan0".into()));
        fields.insert("up".into(), Value::Bool(true));

        let hit1 = reg.match_and_take_due("net.event", &fields, t0);
        assert_eq!(hit1.len(), 2);

        // Inside cooldown window: reconcile-wlan skipped; one-shot already removed
        let hit2 = reg.match_and_take_due("net.event", &fields, t0 + Duration::from_millis(200));
        assert!(hit2.is_empty());

        // After cooldown window: only persistent handler fires
        let hit3 = reg.match_and_take_due("net.event", &fields, t0 + Duration::from_millis(600));
        assert_eq!(hit3.len(), 1);
        assert_eq!(hit3[0].name, "reconcile-wlan");
    }

    #[test]
    fn parse_toml_event_handler_and_strip_untrusted() {
        let dir = tempfile::tempdir().unwrap();
        let toml_text = r#"
[Service]
ExecStart = "lmesh"

[[EventHandler]]
name = "wlan-up"
event = "net.event"
match = { action = "new_link", ifname = "wlan*" }
do = "call"
service = "lmesh"
method = "net.reconcile"
cooldown_ms = 2000
"#;
        let mut cfg = mesh::config::parse_service(toml_text, Some("lmesh")).unwrap();
        assert_eq!(cfg.event_handlers.len(), 1);
        assert_eq!(cfg.event_handlers[0].event, "net.event");
        assert_eq!(
            cfg.event_handlers[0].filter.get("ifname").map(String::as_str),
            Some("wlan*")
        );
        assert_eq!(cfg.event_handlers[0].method.as_deref(), Some("net.reconcile"));

        // UID-scoped directory must strip both triggers and event handlers.
        cfg.source_path = Some(dir.path().join("lmesh.toml").to_string_lossy().into_owned());
        let uid_dir = ConfigDirEntry {
            dir: dir.path().to_string_lossy().into_owned(),
            uid: Some(1006),
            gid: Some(1006),
            root_dir: None,
            workdir: None,
        };
        crate::config::strip_untrusted_triggers(&mut cfg, &[uid_dir], "test");
        assert!(cfg.event_handlers.is_empty());
    }

    #[tokio::test]
    async fn handler_rpc_enforces_uid_ownership_and_manages_handlers() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![dir.path().to_string_lossy().into_owned()],
            socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
        });
        {
            let mut cfgs = daemon.configs.lock();
            cfgs.insert(
                "lmesh".to_owned(),
                AppConfig {
                    name: "lmesh".to_owned(),
                    command: "lmesh".to_owned(),
                    uid: Some(1006),
                    gid: Some(1006),
                    ..AppConfig::default()
                },
            );
            cfgs.insert(
                "root-svc".to_owned(),
                AppConfig {
                    name: "root-svc".to_owned(),
                    command: "sleep 1".to_owned(),
                    uid: Some(0),
                    gid: Some(0),
                    ..AppConfig::default()
                },
            );
        }

        // Unprivileged UID 1006 cannot register a handler targeting root-svc
        let denied = daemon
            .handle_request(
                crate::protocol::Request::Handler {
                    action: Some("register".to_owned()),
                    name: Some("bad".to_owned()),
                    event: Some("net.event".to_owned()),
                    filter: None,
                    handler_action: Some("restart".to_owned()),
                    service: Some("root-svc".to_owned()),
                    call_method: None,
                    params: None,
                    pass_event: None,
                    cooldown_ms: None,
                    once: None,
                },
                1006,
                1006,
            )
            .await;
        assert!(!denied.success, "{denied:?}");

        // UID 1006 can register, list, and unregister a handler targeting lmesh
        let ok = daemon
            .handle_request(
                crate::protocol::Request::Handler {
                    action: Some("register".to_owned()),
                    name: Some("self-wlan".to_owned()),
                    event: Some("net.event".to_owned()),
                    filter: Some(BTreeMap::from([("ifname".to_owned(), "wlan*".to_owned())])),
                    handler_action: Some("call".to_owned()),
                    service: Some("lmesh".to_owned()),
                    call_method: Some("net.reconcile".to_owned()),
                    params: None,
                    pass_event: Some(false),
                    cooldown_ms: Some(100),
                    once: Some(false),
                },
                1006,
                1006,
            )
            .await;
        assert!(ok.success, "{ok:?}");

        let list = daemon
            .handle_request(
                crate::protocol::Request::Handler {
                    action: Some("list".to_owned()),
                    name: None,
                    event: None,
                    filter: None,
                    handler_action: None,
                    service: None,
                    call_method: None,
                    params: None,
                    pass_event: None,
                    cooldown_ms: None,
                    once: None,
                },
                1006,
                1006,
            )
            .await;
        assert!(list.success, "{list:?}");
        assert_eq!(list.data.unwrap()["handlers"].as_array().unwrap().len(), 1);

        let rm = daemon
            .handle_request(
                crate::protocol::Request::Handler {
                    action: Some("unregister".to_owned()),
                    name: Some("self-wlan".to_owned()),
                    event: None,
                    filter: None,
                    handler_action: None,
                    service: None,
                    call_method: None,
                    params: None,
                    pass_event: None,
                    cooldown_ms: None,
                    once: None,
                },
                1006,
                1006,
            )
            .await;
        assert!(rm.success, "{rm:?}");
        assert_eq!(rm.data.unwrap()["unregistered"], true);
    }

    #[tokio::test]
    async fn dispatcher_invokes_uds_service_on_matching_net_event() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("lmesh.sock");
        let seq_path = dir.path().join("lmesh.sock.fval");
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();

        let (called_tx, called_rx) = tokio::sync::oneshot::channel::<serde_json::Value>();
        tokio::spawn(async move {
            if let Ok(stream) = listener.accept().await
                && let Ok(Some((rec, _))) = stream.recv_fval_record().await
            {
                let id = rec.id.clone().unwrap_or(json!(1));
                let _ = called_tx.send(json!({
                    "component": rec.component.text(),
                    "method": format!("{}.{}", rec.component.text(), rec.method.text()),
                }));
                let reply = mesh::wire::response_ok(id, json!({ "state": "sta" }));
                let _ = stream.send_fval_record(&reply, &[]).await;
            }
        });

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![dir.path().to_string_lossy().into_owned()],
            socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
        });
        daemon.configs.lock().insert(
            "lmesh".to_owned(),
            AppConfig {
                name: "lmesh".to_owned(),
                command: "lmesh".to_owned(),
                mesh: Some(MeshSection {
                    address: Some(format!("unix://{}", sock_path.display())),
                    ..Default::default()
                }),
                event_handlers: vec![EventHandlerConfig {
                    name: "wlan-reconcile".to_owned(),
                    event: "net.event".to_owned(),
                    filter: BTreeMap::from([
                        ("action".to_owned(), "new_link".to_owned()),
                        ("ifname".to_owned(), "wlan*".to_owned()),
                    ]),
                    action: Some("call".to_owned()),
                    service: Some("lmesh".to_owned()),
                    method: Some("net.reconcile".to_owned()),
                    params: BTreeMap::new(),
                    pass_event: false,
                    cooldown_ms: Some(100),
                    once: false,
                }],
                ..AppConfig::default()
            },
        );
        daemon.event_handlers.load_declarative(vec![RegisteredHandler {
            name: "wlan-reconcile".to_owned(),
            event: "net.event".to_owned(),
            filter: BTreeMap::from([
                ("action".to_owned(), "new_link".to_owned()),
                ("ifname".to_owned(), "wlan*".to_owned()),
            ]),
            action: "call".to_owned(),
            service: Some("lmesh".to_owned()),
            method: Some("net.reconcile".to_owned()),
            params: BTreeMap::new(),
            pass_event: false,
            cooldown_ms: 100,
            once: false,
            source: "manifest:lmesh".to_owned(),
            armed: true,
            last_fired: None,
        }]);

        spawn_event_handler_dispatcher(daemon.clone());
        tokio::task::yield_now().await;

        daemon.broadcast_net_event(crate::netlink_route::NetEvent {
            action: "new_link".to_owned(),
            kind: "link".to_owned(),
            ifname: Some("wlan0".to_owned()),
            ifindex: Some(4),
            link_kind: None,
            up: Some(false),
            address: None,
            family: None,
            nsid: None,
            service: None,
            pid: None,
            netns: None,
            source: "rtnetlink".to_owned(),
        });

        let called = tokio::time::timeout(Duration::from_secs(3), called_rx)
            .await
            .expect("timed out waiting for handler RPC")
            .expect("oneshot canceled");
        assert_eq!(called["method"], "net.reconcile");
        let _ = daemon.shutdown_tx.send(true);
    }

    #[tokio::test]
    async fn dispatcher_invokes_cbor_stream_service_when_fval_absent() {
        struct CaptureHandler(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<String>>>);

        #[async_trait::async_trait]
        impl mesh::wire::TaggedRecordHandler for CaptureHandler {
            async fn handle_record(
                &self,
                record: mesh::tagged::TaggedRecord,
            ) -> anyhow::Result<Option<mesh::tagged::TaggedRecord>> {
                if let Some(tx) = self.0.lock().unwrap().take() {
                    let _ = tx.send(format!("{}.{}", record.component.text(), record.method.text()));
                }
                Ok(record
                    .id
                    .map(|id| mesh::wire::response_ok(id, json!({ "ok": true }))))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("stream-svc.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let (called_tx, called_rx) = tokio::sync::oneshot::channel::<String>();
        let handler = CaptureHandler(std::sync::Mutex::new(Some(called_tx)));
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = mesh::wire::serve_cbor_session(&mut stream, &handler).await;
            }
        });

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![dir.path().to_string_lossy().into_owned()],
            socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
        });
        daemon.configs.lock().insert(
            "stream-svc".to_owned(),
            AppConfig {
                name: "stream-svc".to_owned(),
                command: "stream-svc".to_owned(),
                mesh: Some(MeshSection {
                    address: Some(format!("unix://{}", sock_path.display())),
                    ..Default::default()
                }),
                ..AppConfig::default()
            },
        );
        daemon.event_handlers.load_declarative(vec![RegisteredHandler {
            name: "stream-call".to_owned(),
            event: "net.event".to_owned(),
            filter: BTreeMap::from([("action".to_owned(), "new_link".to_owned())]),
            action: "call".to_owned(),
            service: Some("stream-svc".to_owned()),
            method: Some("net.reconcile".to_owned()),
            params: BTreeMap::new(),
            pass_event: false,
            cooldown_ms: 100,
            once: false,
            source: "manifest:stream-svc".to_owned(),
            armed: true,
            last_fired: None,
        }]);

        spawn_event_handler_dispatcher(daemon.clone());
        tokio::task::yield_now().await;

        daemon.broadcast_net_event(crate::netlink_route::NetEvent {
            action: "new_link".to_owned(),
            kind: "link".to_owned(),
            ifname: Some("eth0".to_owned()),
            ifindex: Some(2),
            link_kind: None,
            up: Some(true),
            address: None,
            family: None,
            nsid: None,
            service: None,
            pid: None,
            netns: None,
            source: "rtnetlink".to_owned(),
        });

        let called = tokio::time::timeout(Duration::from_secs(3), called_rx)
            .await
            .expect("timed out waiting for stream CBOR handler RPC")
            .expect("oneshot canceled");
        assert_eq!(called, "net.reconcile");
        let _ = daemon.shutdown_tx.send(true);
    }
}
