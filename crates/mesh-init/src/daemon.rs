//! Main daemon loop for mesh-init.
//!
//! Manages service lifecycle: loads configs, starts system services,
//! handles control requests, manages signal handling and zombie reaping.

use std::collections::{HashMap, HashSet, VecDeque, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, atomic::AtomicU64};
use std::time::{Duration, Instant};

use anyhow::Result;

use parking_lot::Mutex;
use tracing::{debug, error, info, trace, warn};

use crate::config::{self, AppConfig, RestartPolicy};
use crate::observer::{self, ProcessDetailedInfo, ProcessObserver};
use crate::process::{self, ManagedProcess};
use crate::protocol::{
    ActivationContext, FreezeReason, NamespaceKind, Request, Response, ServiceState, ServiceStatus,
};
use crate::resource::ResourceManager;
use crate::states;

mod jobs;
mod terminal;

use self::terminal::TerminalSession;

#[derive(Debug, thiserror::Error)]
#[error("memory admission refused")]
pub(crate) struct MemoryPressure;

// ============================================================================
// Daemon
// ============================================================================

/// Default non-root UIDs permitted to act as a different user (i.e. spawn or
/// control a process whose UID differs from the peer's).
///
/// `root` (0), `admin` (2900), and the `ssh-mesh` broker UID (resolved via
/// `mesh::auth::ssh_mesh_uid`, env var `MESH_SSH_MESH_UID`, default 150) are
/// included by default. The full list can be overridden with the
/// `MESH_INIT_PRIVILEGED_UIDS` env var (comma-separated).
///
/// `system`/UI (1000) and `shell` (2000) are intentionally excluded so they
/// cannot impersonate arbitrary UIDs.
pub(crate) fn privileged_uids() -> Vec<u32> {
    if let Ok(v) = std::env::var("MESH_INIT_PRIVILEGED_UIDS") {
        let parsed: Vec<u32> = v
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    let mut uids = vec![0, mesh::auth::ADMIN_UID];
    if let Some(mesh) = mesh::auth::ssh_mesh_uid() {
        if !uids.contains(&mesh) {
            uids.push(mesh);
        }
    }
    uids
}

/// Require that the peer is authorized for system-wide observer mutations and
/// reconciliation (`reconcile`, `freeze_process`, `move_process`,
/// `cgroup_high`, `clear_refs`, `freeze_cgroup`).
///
/// Matches [`require_daemon_admin_authorized`]: on a root supervisor (UID 0),
/// requires root or the admin UID; on an unprivileged supervisor, allows root
/// or the daemon's own UID.
fn require_admin_or_root_for(peer_uid: u32, current_uid: u32) -> Result<(), Response> {
    let authorized = if current_uid == 0 {
        mesh::auth::is_admin_or_root(peer_uid)
    } else {
        peer_uid == 0 || peer_uid == current_uid
    };
    if authorized {
        Ok(())
    } else {
        Err(Response::err(format!(
            "permission denied: system-wide observer methods require root or admin UID (or daemon UID when unprivileged); peer UID {} is not authorized",
            peer_uid
        )))
    }
}

fn require_admin_or_root(peer_uid: u32) -> Result<(), Response> {
    require_admin_or_root_for(peer_uid, unsafe { libc::getuid() })
}

/// Require that the peer is authorized to perform daemon-level administrative
/// mutations (shutdown, events and reload).
///
/// When running as root (UID 0), requires root or the admin UID.
/// When running unprivileged, allows the daemon's own UID or root.
fn require_daemon_admin_authorized(peer_uid: u32, action: &str) -> Result<(), Response> {
    let current_uid = unsafe { libc::getuid() };
    let authorized = if current_uid == 0 {
        mesh::auth::is_admin_or_root(peer_uid)
    } else {
        peer_uid == 0 || peer_uid == current_uid
    };
    if authorized {
        Ok(())
    } else {
        Err(Response::err(format!(
            "permission denied: {action} requires root or admin UID (or daemon UID when unprivileged); peer UID {peer_uid} is not authorized"
        )))
    }
}

/// Require that the peer is authorized to replace the `mesh-init` process (`exec`).
///
/// Only the daemon owner or root can replace the supervisor or its trust paths.
fn require_exec_authorized(peer_uid: u32) -> Result<(), Response> {
    if peer_uid == 0 || peer_uid == unsafe { libc::getuid() } {
        Ok(())
    } else {
        Err(Response::err(
            "permission denied: requires root or daemon owner",
        ))
    }
}

/// Require that the peer is authorized to add or remove runtime configuration
/// directories (`config_dir`).
fn require_config_dir_authorized(peer_uid: u32) -> Result<(), Response> {
    require_exec_authorized(peer_uid)
}

struct ReconcileOutcome {
    changed: Vec<String>,
    removed: Vec<String>,
    stopped: Vec<String>,
}

fn validate_absolute_dir_arg(raw: Option<&str>, field: &str) -> Result<String, Response> {
    let raw = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Response::err(format!("config_dir requires {field}")))?;
    if raw.contains('\0') {
        return Err(Response::err(format!("{field} must not contain NUL bytes")));
    }
    let path = std::path::Path::new(raw);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(Response::err(format!(
            "{field} must be an absolute path without '..': {raw}"
        )));
    }
    Ok(config::normalize_dir_path(raw))
}

/// Check whether `peer_uid` is permitted to act as `target_uid`/`target_gid`.
///
/// Privileged UIDs (see [`privileged_uids`]) may target any UID. A non-
/// privileged peer may only target its own UID. Returns `Ok(())` if allowed,
/// or `Err(Response)` with a permission-denied response.
fn check_impersonation(
    peer_uid: u32,
    peer_gid: u32,
    target_uid: u32,
    target_gid: Option<u32>,
    name: &str,
) -> Result<(), Response> {
    if privileged_uids().contains(&peer_uid) {
        return Ok(());
    }
    if target_uid != peer_uid {
        return Err(Response::err(format!(
            "permission denied: peer UID {} may not operate on service '{}' (UID {})",
            peer_uid, name, target_uid
        )));
    }
    if let Some(g) = target_gid
        && g != peer_gid
    {
        return Err(Response::err(format!(
            "permission denied: peer GID {} may not operate on service '{}' (GID {})",
            peer_gid, name, g
        )));
    }
    Ok(())
}

/// The UID a service actually runs under: its configured `User`/uid when
/// set, otherwise the daemon's own UID — services without an explicit uid
/// are not privilege-dropped and run as the daemon. Lifecycle authorization
/// must target this effective UID so an unowned service belongs to the
/// daemon (root on a root daemon), not to whichever peer asks for it.
fn service_uid(config: &AppConfig) -> u32 {
    service_uid_with(config, unsafe { libc::getuid() })
}

/// [`service_uid`] with the daemon UID supplied explicitly, for tests.
fn service_uid_with(config: &AppConfig, daemon_uid: u32) -> u32 {
    config.uid.unwrap_or(daemon_uid)
}

// Managed spawns need CLOSE_RANGE_CLOEXEC (5.11), capability IDs through
// CAP_CHECKPOINT_RESTORE (5.9), and pidfds (5.3).
const MIN_KERNEL: (u32, u32) = (5, 11);

fn kernel_supported(raw: &str) -> bool {
    let mut parts = raw.trim().split(['.', '-']);
    let mut number = || parts.next()?.parse::<u32>().ok();
    matches!((number(), number()), (Some(major), Some(minor)) if (major, minor) >= MIN_KERNEL)
}

fn check_kernel_version() {
    let raw = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("mesh-init cannot determine Linux version from /proc/sys/kernel/osrelease");
    let (major, minor) = MIN_KERNEL;
    assert!(
        kernel_supported(&raw),
        "mesh-init requires Linux >= {major}.{minor} for close_range(CLOSE_RANGE_CLOEXEC); running kernel is {}",
        raw.trim()
    );
}

/// Configuration for the daemon.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Directories to scan for system service configs.
    pub config_dirs: Vec<String>,
    /// Path for the UDS control socket.
    pub socket_path: String,
}

/// The mesh-init daemon.
///
/// Holds the registry of managed services and handles control requests.
pub struct Daemon {
    pub config: DaemonConfig,
    /// Active runtime configuration directories (startup directories plus dynamic `config_dir` additions).
    pub config_dirs: Mutex<Vec<config::ConfigDirEntry>>,
    pub services: Arc<Mutex<HashMap<String, ManagedProcess>>>,
    /// All loaded configs, including those not yet started.
    pub configs: Arc<Mutex<HashMap<String, AppConfig>>>,
    /// Context prepared by a control request for a later socket activation.
    pub pending_activation_contexts: Arc<Mutex<HashMap<String, VecDeque<ActivationContext>>>>,
    terminal_sessions: Arc<Mutex<HashMap<String, TerminalSession>>>,
    // A compartment reserves its proposed UID until admission or cancellation.
    pub(crate) pending_instances: Mutex<HashMap<String, Option<(String, u32)>>>,
    managed_registration: tokio::sync::Mutex<()>,
    weak_self: std::sync::Weak<Self>,
    next_terminal_id: AtomicU64,
    observer: Arc<ProcessObserver>,
    pub(crate) resource_manager: Option<ResourceManager>,
    /// Set of tracked child PIDs for the reaper (only used when not PID 1).
    pub tracked_child_pids: Mutex<Option<Arc<parking_lot::Mutex<std::collections::HashSet<u32>>>>>,
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
    pub service_exit_tx: tokio::sync::broadcast::Sender<String>,
    pub device_event_tx: tokio::sync::broadcast::Sender<crate::uevent::DeviceEvent>,
    pub net_event_tx: tokio::sync::broadcast::Sender<crate::netlink_route::NetEvent>,
    scheduler_tx: tokio::sync::watch::Sender<u64>,
    jobs: mesh::jobs::scheduler::JobScheduler,
    pub(crate) activation_listeners: tokio::sync::Mutex<crate::activation::ListenerSet>,
    reload_lock: tokio::sync::Mutex<()>,
    reloading_services: Mutex<Vec<String>>,
    pub(crate) tty_watchers: tokio::sync::Mutex<crate::console_tty::TtyWatcherSet>,
    early_exits: Mutex<HashMap<u32, i32>>,
    /// Notify channels by service, bound before each spawn (phase 2b).
    notify_receivers: Arc<Mutex<HashMap<String, NotifyReceiverHandle>>>,
    /// Scheduled in-place `execve` target to run on the main thread after shutdown.
    exec_target: Mutex<Option<crate::exec::ExecPlan>>,
    /// Stop accepting new service starts before signalling the first child.
    /// shutdown_tx is sent only after cleanup, when the server can exit.
    draining: tokio::sync::RwLock<bool>,
    /// Original invocation arguments (used for self re-exec when `command` is omitted).
    self_argv: Mutex<Vec<String>>,
    /// Whether `mesh-init` was booted in non-pivotable VM PID 1 mode.
    vm_mode: std::sync::atomic::AtomicBool,
    /// Shared CEL trigger chains and active call registry.
    pub hooks: Arc<mesh::hooks::HookRegistry>,
    /// Declarative and dynamic event handlers fed by netlink, uevent, and service-exit streams.
    pub event_handlers: Arc<crate::event_handlers::EventHandlerRegistry>,
}

/// Handle for one service's notify channel. `stop` ends the reader thread
/// and removes the socket file.
pub struct NotifyReceiverHandle {
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    #[allow(dead_code)]
    receiver: Arc<crate::notify::NotifyReceiver>,
}

impl NotifyReceiverHandle {
    /// Stop the reader thread and release the socket file.
    pub fn stop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for NotifyReceiverHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// How long a service may sit in `Stopping` with a live PID before the
/// scheduler escalates to SIGKILL. Covers both a failed signal and a process
/// that ignores (or is stuck in uninterruptible sleep against) SIGTERM.
const STOPPING_ESCALATION_SECS: u64 = 5;

fn stop_grace(proc: &ManagedProcess) -> Duration {
    let timeout = if proc.has_managed_scope() {
        proc.config.timeout_stop_sec.unwrap_or(1)
    } else {
        STOPPING_ESCALATION_SECS
    };
    Duration::from_secs(timeout.max(1))
}

/// How long `cgroup.freeze=1` may take to confirm `frozen 1` in
/// `cgroup.events` before the freeze attempt is rolled back.
const CONFIRM_FREEZE_TIMEOUT: Duration = Duration::from_secs(2);

/// What [`Daemon::ensure_running`] decided for a wake/activation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnsureRunningOutcome {
    /// A fresh child was spawned.
    Started(u32),
    /// A frozen child was thawed and keeps serving.
    Thawed { pid: Option<u32> },
    /// The service is user-frozen; activity cannot thaw it.
    ThawedRefused,
    /// A pending freeze was cancelled before the cgroup froze.
    FreezeCancelled,
    /// The service is stopping; the request restarts after exit.
    QueuedWhileStopping,
    /// The service is already running.
    AlreadyRunning { pid: Option<u32> },
}

/// Map the wire `reason` of a freeze request onto the lifecycle reasons.
/// An unknown or missing value freezes as a user freeze: activity may not
/// thaw it.
fn freeze_reason(requested: Option<String>) -> FreezeReason {
    match requested.as_deref().map(str::trim) {
        Some("pressure") => FreezeReason::Pressure,
        _ => FreezeReason::User,
    }
}

fn ensure_outcome_pid(outcome: &EnsureRunningOutcome) -> Option<u32> {
    match outcome {
        EnsureRunningOutcome::Started(pid) => Some(*pid),
        EnsureRunningOutcome::Thawed { pid } | EnsureRunningOutcome::AlreadyRunning { pid } => *pid,
        _ => None,
    }
}

fn ensure_outcome_label(outcome: &EnsureRunningOutcome) -> &'static str {
    match outcome {
        EnsureRunningOutcome::Started(_) => "started",
        EnsureRunningOutcome::Thawed { .. } => "thawed",
        EnsureRunningOutcome::ThawedRefused => "thaw_refused",
        EnsureRunningOutcome::FreezeCancelled => "freeze_cancelled",
        EnsureRunningOutcome::QueuedWhileStopping => "queued",
        EnsureRunningOutcome::AlreadyRunning { .. } => "already_running",
    }
}

/// Environment variables that are dangerous when set by a caller because they
/// can hijack the spawned process (library injection, shell-config, etc.).
///
/// `PATH` is also listed because a trusted peer could shadow system
/// binaries (e.g. inject a `su` in `/tmp`).
const DEFAULT_DANGEROUS_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_BIND_NOW",
    "LD_DEBUG",
    "LD_DEBUG_OUTPUT",
    "LD_DYNAMIC_WEAK",
    "LD_HWCAP_MASK",
    "LD_KEEPDIR",
    "LD_NOEXEC",
    "LD_ORIGIN_PATH",
    "LD_POINTER_GUARD",
    "LD_PROFILE",
    "LD_SHOW_AUXV",
    "LD_USE_LOAD_BIAS",
    "BASH_ENV",
    "ENV",
    "BASH_FUNC_*",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "NODE_OPTIONS",
    "NODE_PATH",
    "RUBYOPT",
    "GEM_PATH",
    "JAVA_TOOL_OPTIONS",
    "PATH",
];

fn dangerous_env_patterns() -> Vec<String> {
    std::env::var("MESH_DANGEROUS_ENV")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_else(|| {
            DEFAULT_DANGEROUS_ENV_VARS
                .iter()
                .map(|entry| (*entry).to_string())
                .collect()
        })
}

fn env_name_matches(key: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        if let Some(prefix) = pattern.strip_suffix('*') {
            key.starts_with(prefix)
        } else {
            key == pattern
        }
    })
}

/// Strip dangerous caller-supplied environment variables unless the service
/// explicitly allowlists that name via `AllowDangerousEnv`.
pub(crate) fn scrub_dangerous_env(env: &mut HashMap<String, String>, config: &AppConfig) {
    let dangerous = dangerous_env_patterns();
    env.retain(|key, _| {
        !env_name_matches(key, &dangerous) || env_name_matches(key, &config.allow_dangerous_env)
    });
}

pub(crate) fn apply_activation_context_env(
    config: &mut AppConfig,
    context: Option<ActivationContext>,
) {
    if let Some(context) = context {
        let mut env = context.to_env();
        scrub_dangerous_env(&mut env, config);
        config.env.extend(env);
    }
}

fn run_service_commands(
    config: &AppConfig,
    commands: &[String],
    label: &str,
    timeout_secs: Option<u64>,
) -> Result<()> {
    for command in commands {
        let exit_code = process::run_service_command(config, command, timeout_secs)
            .map_err(|e| anyhow::anyhow!("{} command '{}' failed: {}", label, command, e))?;
        if exit_code != 0 {
            anyhow::bail!("{} command '{}' exited with {}", label, command, exit_code);
        }
    }
    Ok(())
}

fn should_restart_for_policy(policy: RestartPolicy, exit_code: i32) -> bool {
    match policy {
        RestartPolicy::No => false,
        RestartPolicy::Always => true,
        RestartPolicy::OnSuccess => exit_code == 0,
        RestartPolicy::OnFailure => exit_code != 0,
        RestartPolicy::OnAbnormal | RestartPolicy::OnAbort => exit_code < 0 || exit_code >= 128,
    }
}

fn start_exec_service_with_activation(daemon: Arc<Daemon>, config: AppConfig) {
    let expected_listener_fds = config.activation.iter().filter(|act| act.wait).count();
    if expected_listener_fds == 0 {
        return;
    }

    tokio::spawn(async move {
        let mut attempts = 0;
        let fds = loop {
            let fds = crate::activation::service_listener_fds(&config.name);
            if fds.len() >= expected_listener_fds || attempts >= 20 {
                break fds;
            }
            attempts += 1;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };

        if fds.is_empty() {
            error!(
                service = %config.name,
                "autostart_activation_service_no_listener_fds"
            );
            return;
        }

        let mut config = config;
        let config_name = config.name.clone();
        let context = daemon.take_activation_context(&config.name);
        apply_activation_context_env(&mut config, context);
        let passed_fd = Some(crate::process::ActivationFd::Listen(fds));
        let daemon_uid = unsafe { libc::geteuid() };
        if let Err(e) = daemon
            .start_service_with_config_triggered(config, passed_fd, daemon_uid, "autostart")
            .await
        {
            error!(
                service = %config_name,
                error = %e,
                "autostart_activation_service_failed"
            );
        }
    });
}

impl Daemon {
    /// Create a new daemon instance.
    pub fn new(config: DaemonConfig) -> Arc<Self> {
        check_kernel_version();

        let services = Arc::new(Mutex::new(HashMap::new()));
        let resource_manager = Some(ResourceManager::new(services.clone()));
        let observer = Arc::new(ProcessObserver::new().expect("create mesh-init process observer"));
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let (service_exit_tx, _) = tokio::sync::broadcast::channel(128);
        let (device_event_tx, _) = tokio::sync::broadcast::channel(256);
        let (net_event_tx, _) = tokio::sync::broadcast::channel(256);
        let (scheduler_tx, _) = tokio::sync::watch::channel(0_u64);
        let config_dirs = config
            .config_dirs
            .iter()
            .map(config::ConfigDirEntry::plain)
            .collect();

        Arc::new_cyclic(|weak| {
            let hooks = Arc::new(mesh::hooks::HookRegistry::new(
                crate::hooks::MESH_INIT_TRIGGERS,
            ));
            #[cfg(feature = "advanced-hooks")]
            {
                let cel = mesh_cel::CelHookEngine::new();
                cel.register_caller(Arc::new(crate::hooks::MeshInitHookCaller::new(
                    weak.clone(),
                )));
                hooks.set_trigger_compiler(cel);
            }
            #[cfg(not(feature = "advanced-hooks"))]
            mesh_cel::register_policy_cel(&hooks);
            Self {
                config,
                config_dirs: Mutex::new(config_dirs),
                services,
                configs: Arc::new(Mutex::new(HashMap::new())),
                pending_activation_contexts: Arc::new(Mutex::new(HashMap::new())),
                terminal_sessions: Arc::new(Mutex::new(HashMap::new())),
                pending_instances: Mutex::new(HashMap::new()),
                managed_registration: tokio::sync::Mutex::new(()),
                weak_self: weak.clone(),
                next_terminal_id: AtomicU64::new(1),
                observer,
                resource_manager,
                tracked_child_pids: Mutex::new(None),
                shutdown_tx,
                service_exit_tx,
                device_event_tx,
                net_event_tx,
                scheduler_tx,
                jobs: mesh::jobs::scheduler::JobScheduler::managed(jobs::directory()),
                activation_listeners: tokio::sync::Mutex::new(Default::default()),
                reload_lock: tokio::sync::Mutex::new(()),
                reloading_services: Mutex::new(Vec::new()),
                tty_watchers: tokio::sync::Mutex::new(Default::default()),
                early_exits: Mutex::new(HashMap::new()),
                notify_receivers: Arc::new(Mutex::new(HashMap::new())),
                exec_target: Mutex::new(None),
                draining: tokio::sync::RwLock::new(false),
                self_argv: Mutex::new(std::env::args().collect()),
                vm_mode: std::sync::atomic::AtomicBool::new(false),
                hooks,
                event_handlers: Arc::new(crate::event_handlers::EventHandlerRegistry::new()),
            }
        })
    }

    fn notify_service_exit(&self, name: &str) {
        let _ = self.service_exit_tx.send(name.to_string());
    }

    /// Broadcast a hardware or injected device event to interested internal watchers.
    pub fn broadcast_device_event(&self, event: crate::uevent::DeviceEvent) {
        let _ = self.device_event_tx.send(event);
    }

    /// Broadcast a route-netlink or namespace registration event to interested internal watchers.
    pub fn broadcast_net_event(&self, event: crate::netlink_route::NetEvent) {
        let _ = self.net_event_tx.send(event);
    }

    fn stop_for_config_restart(
        &self,
        name: &str,
        config: &AppConfig,
        target_state: states::ServiceState,
    ) -> Option<u32> {
        let maybe_pid = {
            let mut services = self.services.lock();
            if let Some(proc) = services.get_mut(name) {
                proc.config = config.clone();
                let _ = states::transition(
                    proc,
                    states::LifecycleEvent::StopRequested {
                        initiator: states::StopInitiator::Requested,
                    },
                );
                proc.target_state = target_state;
                proc.stop_reason = None;
                proc.consecutive_failures = 0;
                proc.next_restart_at = None;
                proc.pid
            } else {
                None
            }
        };
        if let Some(pid) = maybe_pid {
            let _ = process::send_signal(pid, libc::SIGTERM);
        }
        maybe_pid
    }

    #[allow(dead_code)]
    pub(crate) fn is_service_alive(&self, name: &str) -> bool {
        self.services
            .lock()
            .get(name)
            .is_some_and(|proc| proc.pid.is_some() || proc.state != states::ServiceState::Stopped)
    }

    pub(crate) async fn run_pre_start_hook(
        &self,
        config: &mut AppConfig,
        fallback_uid: u32,
        trigger: &str,
    ) -> std::result::Result<(), String> {
        if !self.hooks.has_triggers("service.pre_start") {
            return Ok(());
        }
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("service".into(), serde_json::json!(config.name));
        fields.insert("command".into(), serde_json::json!(config.command));
        fields.insert(
            "uid".into(),
            serde_json::json!(config.uid.unwrap_or(fallback_uid)),
        );
        fields.insert("gid".into(), serde_json::json!(config.gid));
        fields.insert("trigger".into(), serde_json::json!(trigger));
        fields.insert("env".into(), serde_json::json!(config.env));
        let outcome = self.hooks.fire("service.pre_start", &fields).await;
        if outcome.is_denied() {
            return Err(outcome
                .deny_reason()
                .unwrap_or("denied by service.pre_start hook")
                .to_string());
        }
        let mut hook_env = crate::hooks::extract_env_mutations(&outcome.mutations);
        scrub_dangerous_env(&mut hook_env, config);
        config.env.extend(hook_env);
        Ok(())
    }

    #[cfg_attr(not(feature = "advanced-hooks"), allow(unused_variables))]
    pub(crate) async fn fire_post_start_hook(&self, name: &str, pid: u32, trigger: &str) {
        #[cfg(feature = "advanced-hooks")]
        {
            if !self.hooks.has_triggers("service.post_start") {
                return;
            }
            let mut fields = std::collections::BTreeMap::new();
            fields.insert("service".into(), serde_json::json!(name));
            fields.insert("pid".into(), serde_json::json!(pid));
            fields.insert("trigger".into(), serde_json::json!(trigger));
            let _ = self.hooks.fire("service.post_start", &fields).await;
        }
    }

    #[allow(dead_code)]
    pub(crate) async fn spawn_tty_activated_service(&self, config: AppConfig) -> Result<u32> {
        let daemon_uid = unsafe { libc::geteuid() };
        if let Some(ref rm) = self.resource_manager
            && !rm.can_start(&config)
        {
            anyhow::bail!("insufficient resources to start service");
        }
        let pid = self
            .start_service_with_config_triggered(config.clone(), None, daemon_uid, "tty")
            .await?;
        let mut services = self.services.lock();
        if let Some(proc) = services.get_mut(&config.name) {
            proc.consecutive_failures = 0;
        }
        Ok(pid)
    }

    /// Recompile and atomically swap trigger chains from currently loaded configs.
    pub fn reload_hooks(&self) -> Result<()> {
        let config_dirs = self.config_dirs.lock().clone();
        let triggers = {
            let configs = self.configs.lock();
            crate::hooks::collect_triggers(&configs, &config_dirs)
        };
        self.hooks.load_configs(&triggers)
    }

    #[cfg(feature = "advanced-hooks")]
    pub(crate) fn hook_status_snapshot(&self, name: Option<&str>) -> serde_json::Value {
        let services = self.services.lock();
        let mut running = 0usize;
        let mut by_name = serde_json::Map::new();
        for (svc_name, proc) in services.iter() {
            if let Some(filter) = name
                && svc_name != filter
            {
                continue;
            }
            let state = proc.protocol_state();
            if state == ServiceState::Running {
                running += 1;
            }
            let state_str = match state {
                ServiceState::Stopped => "stopped",
                ServiceState::Starting => "starting",
                ServiceState::Running => "running",
                ServiceState::Frozen => "frozen",
                ServiceState::Stopping => "stopping",
                ServiceState::Failed => "failed",
            };
            by_name.insert(
                svc_name.clone(),
                serde_json::json!({
                    "state": state_str,
                    "pid": proc.pid,
                }),
            );
        }
        serde_json::json!({
            "total": by_name.len(),
            "running": running,
            "services": by_name,
        })
    }

    #[cfg(feature = "advanced-hooks")]
    pub(crate) fn hook_list_services(&self) -> Vec<String> {
        let configs = self.configs.lock();
        let mut names: Vec<String> = configs.keys().cloned().collect();
        names.sort();
        names
    }

    pub(crate) fn ok_hook_object(
        data: Option<serde_json::Value>,
        fallback: serde_json::Value,
    ) -> serde_json::Value {
        match data {
            Some(serde_json::Value::Object(mut map)) => {
                map.entry("ok".to_owned())
                    .or_insert_with(|| serde_json::Value::Bool(true));
                serde_json::Value::Object(map)
            }
            Some(other) => serde_json::json!({ "ok": true, "result": other }),
            None => match fallback {
                serde_json::Value::Object(mut map) => {
                    map.entry("ok".to_owned())
                        .or_insert_with(|| serde_json::Value::Bool(true));
                    serde_json::Value::Object(map)
                }
                other => serde_json::json!({ "ok": true, "result": other }),
            },
        }
    }

    pub(crate) async fn hook_start_service(
        self: &Arc<Self>,
        name: &str,
        args: Vec<String>,
        env: HashMap<String, String>,
    ) -> Result<serde_json::Value> {
        let resp = self
            .start_request_impl(name, args, env, None, 0, 0, None)
            .await;
        if resp.success {
            Ok(Self::ok_hook_object(
                resp.data,
                serde_json::json!({ "started": name }),
            ))
        } else {
            anyhow::bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "start service failed".to_owned())
            )
        }
    }

    pub(crate) async fn hook_stop_service(&self, name: &str) -> Result<serde_json::Value> {
        let resp = self.handle_stop(name, None, 0, 0).await;
        if resp.success {
            Ok(Self::ok_hook_object(
                resp.data,
                serde_json::json!({ "stopped": name }),
            ))
        } else {
            anyhow::bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "stop service failed".to_owned())
            )
        }
    }

    pub(crate) async fn hook_restart_service(
        self: &Arc<Self>,
        name: &str,
    ) -> Result<serde_json::Value> {
        let stop_resp = self.handle_stop(name, None, 0, 0).await;
        if !stop_resp.success
            && !stop_resp
                .error
                .as_deref()
                .is_some_and(|e| e.contains("not running"))
        {
            anyhow::bail!(
                "{}",
                stop_resp
                    .error
                    .unwrap_or_else(|| "stop during restart failed".to_owned())
            );
        }
        self.hook_start_service(name, Vec::new(), HashMap::new())
            .await
    }

    #[cfg(feature = "advanced-hooks")]
    pub(crate) async fn hook_freeze_service(
        &self,
        name: &str,
        reason: Option<String>,
    ) -> Result<serde_json::Value> {
        let resp = self.handle_freeze(name, reason, 0, 0).await;
        if resp.success {
            Ok(Self::ok_hook_object(
                resp.data,
                serde_json::json!({ "frozen": name }),
            ))
        } else {
            anyhow::bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "freeze service failed".to_owned())
            )
        }
    }

    pub(crate) async fn hook_unfreeze_service(&self, name: &str) -> Result<serde_json::Value> {
        let resp = self.handle_unfreeze(name, 0, 0).await;
        if resp.success {
            Ok(Self::ok_hook_object(
                resp.data,
                serde_json::json!({ "unfrozen": name }),
            ))
        } else {
            anyhow::bail!(
                "{}",
                resp.error
                    .unwrap_or_else(|| "unfreeze service failed".to_owned())
            )
        }
    }

    pub(crate) async fn check_control_request_hook(
        &self,
        request: &Request,
        peer_uid: u32,
    ) -> Option<Response> {
        // Both socket transports schedule shutdown outside handle_request.
        // Gate all three paths even when no policy hooks are configured.
        let action = match request {
            Request::Shutdown => Some("shutdown"),
            Request::Reload => Some("reload"),
            _ => None,
        };
        if let Some(action) = action
            && let Err(denied) = require_daemon_admin_authorized(peer_uid, action)
        {
            return Some(denied);
        }
        if !self.hooks.has_triggers("control.request") {
            return None;
        }
        let (action, service, args) = match request {
            Request::Start { name, args, .. } => {
                ("start", Some(name.as_str()), serde_json::json!(args))
            }
            Request::Stop { name, signal } => (
                "stop",
                Some(name.as_str()),
                serde_json::json!({ "signal": signal }),
            ),
            Request::Freeze { name, reason } => (
                "freeze",
                Some(name.as_str()),
                serde_json::json!({ "reason": format!("{reason:?}") }),
            ),
            Request::Unfreeze { name } => ("unfreeze", Some(name.as_str()), serde_json::json!({})),
            Request::Status { name } => ("status", name.as_deref(), serde_json::json!({})),
            Request::ScheduleJob(spec) => (
                "schedule_job",
                Some(spec.name.as_str()).filter(|n| !n.is_empty()),
                serde_json::json!({}),
            ),
            Request::ListJobs => ("list_jobs", None, serde_json::json!({})),
            Request::EnqueueWork { name, .. } => (
                "enqueue_work",
                Some(name.as_str()),
                serde_json::json!({}),
            ),
            Request::JobFinished { name, .. } => {
                ("job_finished", Some(name.as_str()), serde_json::json!({}))
            }
            Request::CancelJob { name } => {
                ("cancel_job", Some(name.as_str()), serde_json::json!({}))
            }
            Request::Reload => ("reload", None, serde_json::json!({})),
            Request::Reconcile => ("reconcile", None, serde_json::json!({})),
            Request::Shutdown => ("shutdown", None, serde_json::json!({})),
            Request::PrepareActivation { name, .. } => (
                "prepare_activation",
                Some(name.as_str()),
                serde_json::json!({}),
            ),
            Request::StartTerminal {
                name, compartment, ..
            } => (
                "start_terminal",
                Some(compartment.as_deref().unwrap_or(name)),
                serde_json::json!({}),
            ),
            Request::RegisterNamespace { name, .. } => (
                "register_namespace",
                Some(name.as_str()),
                serde_json::json!({}),
            ),
            Request::ConfigDir { action, dir, .. } => (
                "config_dir",
                None,
                serde_json::json!({ "action": action, "dir": dir }),
            ),
            Request::Processes => ("processes", None, serde_json::json!({})),
            Request::Process { pid } => ("process", None, serde_json::json!({ "pid": pid })),
            Request::ProcessOnly { pid } => {
                ("process_only", None, serde_json::json!({ "pid": pid }))
            }
            Request::Cgroups => ("cgroups", None, serde_json::json!({})),
            Request::Cgroup { path } => ("cgroup", None, serde_json::json!({ "path": path })),
            Request::Pressure => ("pressure", None, serde_json::json!({})),
            Request::Event {
                name,
                source,
                event,
                ..
            } => {
                let preview = name.as_deref().or_else(|| match event.as_ref() {
                    Some(serde_json::Value::String(s)) => Some(s.as_str()),
                    Some(serde_json::Value::Object(obj)) => obj
                        .get("name")
                        .or_else(|| obj.get("type"))
                        .or_else(|| obj.get("kind"))
                        .and_then(serde_json::Value::as_str),
                    _ => None,
                });
                (
                    "event",
                    None,
                    serde_json::json!({ "name": preview, "source": source }),
                )
            }
            Request::Handler {
                action,
                name,
                event,
                service,
                ..
            } => (
                "handler",
                service.as_deref(),
                serde_json::json!({ "action": action, "name": name, "event": event }),
            ),
            _ => ("other", None, serde_json::json!({})),
        };
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("action".into(), serde_json::json!(action));
        fields.insert("service".into(), serde_json::json!(service));
        fields.insert("caller_uid".into(), serde_json::json!(peer_uid));
        fields.insert("caller_pid".into(), serde_json::Value::Null);
        fields.insert("impersonated_user".into(), serde_json::Value::Null);
        fields.insert("args".into(), args);
        let outcome = self.hooks.fire("control.request", &fields).await;
        if outcome.is_denied() {
            Some(Response::err(
                outcome
                    .deny_reason()
                    .unwrap_or("denied by control.request hook"),
            ))
        } else {
            None
        }
    }

    #[cfg_attr(not(feature = "advanced-hooks"), allow(unused_variables))]
    fn spawn_service_exit_hook(
        &self,
        service: &str,
        pid: u32,
        exit_code: i32,
        uptime_ms: Option<u64>,
        restart_count: u32,
    ) {
        #[cfg(feature = "advanced-hooks")]
        {
            if !self.hooks.has_triggers("service.exit") {
                return;
            }
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                return;
            };
            let hooks = Arc::clone(&self.hooks);
            let mut fields = std::collections::BTreeMap::new();
            fields.insert("service".into(), serde_json::json!(service));
            fields.insert("pid".into(), serde_json::json!(pid));
            fields.insert("exit_code".into(), serde_json::json!(exit_code));
            fields.insert("signal".into(), serde_json::Value::Null);
            fields.insert("uptime_ms".into(), serde_json::json!(uptime_ms));
            fields.insert("restart_count".into(), serde_json::json!(restart_count));
            handle.spawn(async move {
                let _ = hooks.fire("service.exit", &fields).await;
            });
        }
    }

    /// Bind the sd_notify-compatible channel (phase 2b) for one service.
    ///
    /// The reader thread applies READY/WATCHDOG/activity messages to the
    /// service registry and wakes the scheduler when idle state changes.
    fn start_notify_receiver(&self, name: &str) -> Result<()> {
        let owning_name = name.to_string();
        let cgroup = crate::cgroup::cgroup_path_for(name).ok();
        let receiver = crate::notify::NotifyReceiver::bind_with(
            name,
            cgroup,
            self.services.clone(),
            self.scheduler_tx.clone(),
        )?;
        let receiver = Arc::new(receiver);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_ref = receiver.clone();
        let stop_ref = stop.clone();
        let thread = std::thread::Builder::new()
            .name(format!("notify-{name}"))
            .spawn({
                let thread_name = owning_name.clone();
                move || {
                    debug!(service = %thread_name, "notify_reader_started");
                    thread_ref.run_with_stop(&stop_ref);
                    debug!(service = %thread_name, "notify_reader_stopped");
                }
            })?;
        let _ = std::fs::metadata(crate::notify::notify_socket_path(name));
        let previous = self.notify_receivers.lock().insert(
            name.to_string(),
            NotifyReceiverHandle {
                stop,
                thread: Some(thread),
                receiver: receiver.clone(),
            },
        );
        if let Some(mut previous) = previous {
            previous.stop();
        }
        Ok(())
    }

    /// Stop a service's notify reader (also called on child exit).
    fn stop_notify_receiver(&self, name: &str) {
        if let Some(mut handle) = self.notify_receivers.lock().remove(name) {
            handle.stop();
        }
    }

    fn wake_scheduler(&self) {
        // `send_modify` panics when there are no receivers. The scheduler task
        // subscribes inside `start_child_manager`, but autostart and container
        // mode can call `wake_scheduler` synchronously before that task is
        // first polled. Wake-ups before subscription are safe to drop: the
        // scheduler computes deadlines from state on its first poll anyway.
        if self.scheduler_tx.receiver_count() == 0 {
            return;
        }
        self.scheduler_tx.send_modify(|revision| {
            *revision = revision.wrapping_add(1);
        });
    }

    /// Run the daemon main loop.
    ///
    /// 1. Load system configs
    /// 2. Start resource manager
    /// 3. Start child manager
    /// 4. Auto-start system services
    /// 5. Start UDS control server
    pub async fn run(self: &Arc<Self>) -> Result<()> {
        info!("daemon_starting");

        self.start_background_tasks().await?;

        // Start control server (blocks)
        let server =
            crate::server::ControlServer::new(self.config.socket_path.clone(), self.clone());
        server.run().await?;

        Ok(())
    }

    /// Start resource manager and background monitoring tasks.
    pub async fn start_background_tasks(self: &Arc<Self>) -> Result<()> {
        // 1. Load configs and validate/install startup triggers before changing
        // live state, cleaning scopes, spawning watchers, or starting services.
        let entries = self.config_dirs.lock().clone();
        let loaded_configs = config::load_startup_configs_from_entries(&entries);
        info!(count = loaded_configs.len(), "service_configs_loaded");

        let mut startup_map = HashMap::new();
        for cfg in &loaded_configs {
            startup_map.insert(cfg.name.clone(), cfg.clone());
        }
        let startup_triggers = crate::hooks::collect_triggers(&startup_map, &entries);
        if let Err(error) = self.hooks.load_configs(&startup_triggers) {
            error!(error = %error, "load_startup_triggers_failed");
            return Err(error);
        }
        let startup_handlers =
            crate::event_handlers::collect_event_handlers(&startup_map, &entries);
        self.event_handlers.load_declarative(startup_handlers);

        {
            let mut configs = self.configs.lock();
            configs.extend(startup_map);
        }

        // A previous mesh-init can leave children alive after it exits or is
        // replaced.  Their parent PID is no longer meaningful, but their
        // service cgroup is.  Clear only scopes named by the current config
        // before any new service is spawned, so old listeners cannot steal
        // ports or sockets from the replacement service.
        for cfg in &loaded_configs {
            if cfg.name == "default" {
                continue;
            }
            if let Err(error) = crate::cgroup::terminate_stale_service_scope(&cfg.name) {
                warn!(
                    service = %cfg.name,
                    error = %error,
                    "stale_service_scope_cleanup_failed"
                );
            }
        }

        // 2. Pressure policy task (phase 3): event-driven ladder built on
        // the pure plan() function. ResourceManager stays for admission
        // checks (can_start / committed_memory_low); its 5-second monitor
        // loop is retired in favor of the policy task below.
        Self::spawn_pressure_policy_task(self.clone());

        self.start_process_observer();
        crate::uevent::spawn_uevent_watcher(self.clone());
        crate::netlink_route::spawn_rtnetlink_watcher(self.clone());
        crate::event_handlers::spawn_event_handler_dispatcher(self.clone());

        // 3. Load persisted + declarative jobs and spawn child process manager
        // before autostart so non-PID1 runs can register service PIDs for SIGCHLD reaping.
        self.jobs.check_jobs().await?;
        let declarative_jobs = {
            let configs = self.configs.lock();
            jobs::collect_declarative_jobs(&entries, &configs)
        };
        if !declarative_jobs.is_empty() {
            let (added, updated, removed) = self.jobs.reconcile_declarative(declarative_jobs).await;
            info!(added, updated, removed, "declarative_jobs_loaded");
        }
        self.start_child_manager();

        // 4. Auto-start system services or start activation listeners.
        // init-* services run first (sorted by priority), then the rest.
        let startup_configs: Vec<AppConfig> = self.configs.lock().values().cloned().collect();
        let mut init_configs: Vec<AppConfig> = Vec::new();
        let mut other_configs: Vec<AppConfig> = Vec::new();
        for cfg in startup_configs {
            if cfg.name == "default" {
                // default.toml only provides defaults for execution mode
                continue;
            }
            if cfg.name.starts_with("init-") {
                init_configs.push(cfg);
            } else {
                other_configs.push(cfg);
            }
        }
        init_configs.sort_by_key(|c| c.priority);
        other_configs.sort_by_key(|c| c.priority);

        let listener_daemon = self.clone();
        tokio::spawn(async move {
            let configs: Vec<_> = listener_daemon.configs.lock().values().cloned().collect();
            listener_daemon
                .activation_listeners
                .lock()
                .await
                .reconcile(listener_daemon.clone(), &configs)
                .await;
            listener_daemon
                .tty_watchers
                .lock()
                .await
                .reconcile(listener_daemon.clone(), &configs, &HashSet::new())
                .await;
        });
        for cfg in init_configs.iter().chain(other_configs.iter()) {
            if !cfg.autostarts() {
                continue;
            } else if !cfg.activation.is_empty() {
                start_exec_service_with_activation(self.clone(), cfg.clone());
            } else if let Err(e) = self.start_service_internal(&cfg.name, "autostart").await {
                error!(service = %cfg.name, error = %e, "autostart_service_failed");
            }
        }

        Ok(())
    }

    fn start_process_observer(&self) {
        let (event_tx, mut event_rx) = tokio::sync::mpsc::channel(1024);
        match self.observer.start(true, true, Some(event_tx.clone())) {
            Ok(()) => {}
            Err(e) => {
                warn!(error = %e, "process_observer_start_failed");
                return;
            }
        }

        let running = self.observer.running.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = observer::proc_netlink::run_netlink_listener(event_tx, running) {
                debug!(error = %e, "netlink_listener_stopped");
            }
        });

        tokio::spawn(async move {
            while let Some(event) = event_rx.recv().await {
                match event {
                    observer::MonitoringEvent::Netlink(event) => {
                        trace!(?event, "process observer netlink event");
                    }
                    observer::MonitoringEvent::Pressure(event) => {
                        trace!(
                            cgroup = %event.cgroup_path,
                            avg10 = event.pressure_data.avg10,
                            avg60 = event.pressure_data.avg60,
                            total = event.pressure_data.total,
                            "process observer pressure event"
                        );
                    }
                }
            }
        });
    }

    /// Spawn the child process manager (zombie reaper + restart loop).
    pub fn start_child_manager(self: &Arc<Self>) {
        let (tx, mut rx) = tokio::sync::mpsc::channel(100);
        let tracked = process::start_child_reaper(tx);
        // Store the tracked PIDs set so spawn sites can register children when
        // the reaper is not in catch-all (PID 1) mode.
        *self.tracked_child_pids.lock() = Some(tracked);

        let daemon_clone = self.clone();
        tokio::spawn(async move {
            let mut scheduler_rx = daemon_clone.scheduler_tx.subscribe();
            loop {
                daemon_clone
                    .dispatch_jobs(mesh::jobs::event::SystemEvent::TimerTick)
                    .await;
                let deadline = daemon_clone
                    .next_service_deadline()
                    .into_iter()
                    .chain(daemon_clone.jobs.deadline().await)
                    .min();
                tokio::select! {
                    Some((pid, exit_code)) = rx.recv() => {
                        daemon_clone.handle_child_exit(pid, exit_code);
                    }
                    changed = scheduler_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = async {
                        match deadline {
                            Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {}
                }
                daemon_clone.check_restarts().await;
                // Idle policy needs an Arc for its async handshake tasks.
                let policy_daemon = daemon_clone.clone();
                tokio::spawn(async move {
                    policy_daemon.apply_idle_policy().await;
                });
            }
        });
    }

    /// Handle a control protocol request.
    pub async fn handle_request(
        self: &Arc<Self>,
        request: Request,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        if let Some(resp) = self.check_control_request_hook(&request, peer_uid).await {
            return resp;
        }
        match request {
            Request::Start {
                name,
                args,
                env,
                context,
            } => {
                self.handle_start(&name, args, env, context, peer_uid, peer_gid)
                    .await
            }
            Request::PrepareActivation { name, context } => {
                self.prepare_activation_context(name, context, peer_uid, peer_gid)
            }
            Request::StartTerminal { .. } => {
                Response::err("start_terminal requires a passed file descriptor")
            }
            Request::RegisterNamespace { .. } => {
                Response::err("register_namespace requires a passed file descriptor")
            }
            Request::TerminalResize {
                terminal_id,
                col_width,
                row_height,
                pix_width,
                pix_height,
            } => self.handle_terminal_resize(
                peer_uid,
                &terminal_id,
                col_width,
                row_height,
                pix_width,
                pix_height,
            ),
            Request::TerminalCommand {
                terminal_id,
                command,
                data,
            } => self.handle_terminal_command(peer_uid, &terminal_id, &command, data),
            Request::Stop { name, signal } => {
                self.handle_stop(&name, signal, peer_uid, peer_gid).await
            }
            Request::Freeze { name, reason } => {
                self.handle_freeze(&name, reason, peer_uid, peer_gid).await
            }
            Request::Unfreeze { name } => self.handle_unfreeze(&name, peer_uid, peer_gid).await,
            Request::Reconcile => self.handle_reconcile(peer_uid).await,
            Request::Status { name } => self.handle_status(name.as_deref()),
            Request::Shutdown => self.handle_shutdown().await,
            Request::Reload => self.handle_reload().await,
            Request::ConfigDir {
                action,
                dir,
                uid,
                gid,
                root_dir,
                workdir,
            } => {
                self.handle_config_dir(action, dir, uid, gid, root_dir, workdir, peer_uid)
                    .await
            }
            Request::Processes => self.handle_observer_processes(),
            Request::Process { pid } => self.handle_observer_process(pid),
            Request::ProcessOnly { pid } => self.handle_observer_process_only(pid),
            Request::Cgroups => self.handle_observer_cgroups(),
            Request::Cgroup { path } => self.handle_observer_cgroup(&path),
            Request::Pressure => self.handle_observer_pressure(),
            Request::CgroupHigh {
                path,
                percentage,
                interval,
            } => self.handle_observer_cgroup_high(path, percentage, interval, peer_uid),
            Request::CgroupProcs { path } => self.handle_observer_cgroup_procs(&path),
            Request::MoveProcess { pid, cgroup_name } => {
                self.handle_observer_move_process(pid, cgroup_name, peer_uid)
            }
            Request::ClearRefs { pid, value } => {
                self.handle_observer_clear_refs(pid, &value, peer_uid)
            }
            Request::FreezeProcess { pid, freeze } => {
                self.handle_observer_freeze_process(pid, freeze, peer_uid)
            }
            Request::FreezeCgroup { path, freeze } => {
                self.handle_observer_freeze_cgroup(&path, freeze, peer_uid)
            }
            Request::Event {
                name,
                source,
                data,
                event,
            } => self.handle_event(name, source, data, event, peer_uid).await,
            Request::Handler {
                action,
                name,
                event,
                filter,
                handler_action,
                service,
                call_method,
                params,
                pass_event,
                cooldown_ms,
                once,
            } => {
                self.handle_handler(
                    action,
                    name,
                    event,
                    filter,
                    handler_action,
                    service,
                    call_method,
                    params,
                    pass_event,
                    cooldown_ms,
                    once,
                    peer_uid,
                    peer_gid,
                )
                .await
            }
            job @ (Request::ScheduleJob(_)
            | Request::CancelJob { .. }
            | Request::ListJobs
            | Request::EnqueueWork { .. }
            | Request::JobFinished { .. }) => self.handle_job(job, peer_uid, peer_gid).await,
        }
    }

    /// Handle a control request that carries one or more Unix file descriptors.
    pub async fn handle_request_with_fds(
        &self,
        request: Request,
        fds: Vec<OwnedFd>,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        if fds.is_empty() {
            return Response::err("request is missing passed file descriptors");
        }
        if let Some(resp) = self.check_control_request_hook(&request, peer_uid).await {
            return resp;
        }

        match request {
            Request::StartTerminal {
                name,
                compartment,
                argv,
                home,
                uid,
                gid,
                pty,
                env,
                context,
                command,
                fd_count,
            } => {
                if fd_count.is_some_and(|n| n as usize != fds.len()) {
                    return Response::err("start_terminal descriptor count mismatch");
                }
                if compartment.is_some() || argv.is_some() {
                    let (Some(profile), Some(argv)) = (compartment, argv) else {
                        return Response::err("compartment and argv must be specified together");
                    };
                    if !name.is_empty()
                        || home.is_some()
                        || uid.is_some()
                        || gid.is_some()
                        || pty
                        || !env.is_empty()
                        || context.is_some()
                        || command.is_some()
                        || fds.len() != 1
                    {
                        return Response::err("compartment requires one stream and no overrides");
                    }
                    return crate::compartment::start(
                        self,
                        &profile,
                        argv,
                        fds.into_iter().next().unwrap(),
                        peer_uid,
                    )
                    .await;
                }
                if name.is_empty() {
                    return Response::err("missing terminal or template name");
                }
                match (home, uid) {
                    (Some(home), Some(uid)) => {
                        let draining = self.draining.read().await;
                        if *draining {
                            return Response::err("supervisor is shutting down");
                        }
                        self.handle_start_terminal(
                            &name, &home, uid, gid, pty, env, context, command, fds, peer_uid,
                            peer_gid,
                        )
                    }
                    (None, None) => {
                        if gid.is_some()
                            || pty
                            || !env.is_empty()
                            || context.is_some()
                            || command.is_some()
                            || fds.len() != 1
                        {
                            return Response::err("template requires one stream and no overrides");
                        }
                        let Some(config) = self.configs.lock().get(&name).cloned() else {
                            return Response::err("unknown template");
                        };
                        if config.activation_mode != config::ServiceActivationMode::Managed {
                            return Response::err("service is not a managed template");
                        }
                        crate::activation::start_managed(
                            self,
                            config,
                            fds.into_iter().next().unwrap(),
                            peer_uid,
                        )
                        .await
                    }
                    _ => Response::err("home and uid must be specified together"),
                }
            }
            Request::RegisterNamespace {
                name,
                kind,
                target_pid,
            } => {
                if fds.len() != 1 {
                    return Response::err(format!(
                        "register_namespace expected 1 fd, got {}",
                        fds.len()
                    ));
                }
                let fd = fds.into_iter().next().expect("one fd");
                self.handle_register_namespace(&name, kind, target_pid, fd, peer_uid, peer_gid)
                    .await
            }
            _ => Response::err("request does not accept passed file descriptors"),
        }
    }

    /// Handle a control request that carries one Unix file descriptor.
    pub async fn handle_request_with_fd(
        &self,
        request: Request,
        fd: OwnedFd,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        self.handle_request_with_fds(request, vec![fd], peer_uid, peer_gid)
            .await
    }

    // ========================================================================
    // Request Handlers
    // ========================================================================

    async fn handle_register_namespace(
        &self,
        name: &str,
        kind: NamespaceKind,
        target_pid: Option<u32>,
        fd: OwnedFd,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        if let Err(reason) = crate::config::validate_cgroup_name(name) {
            return Response::err(format!("invalid service name: {reason}"));
        }

        let service_pid = {
            let services = self.services.lock();
            let Some(proc) = services.get(name) else {
                return Response::err(format!("service '{}' not found", name));
            };
            if proc.pid.is_none() {
                return Response::err(format!("service '{}' is not running", name));
            }
            if let Err(resp) = check_impersonation(
                peer_uid,
                peer_gid,
                service_uid(&proc.config),
                proc.config.gid,
                name,
            ) {
                return resp;
            }
            target_pid
                .or(proc.namespace_pid)
                .or(proc.pid)
                .expect("checked running")
        };

        let net_event =
            crate::netlink_route::NetEvent::from_registered_namespace(name, kind, service_pid);
        #[cfg(feature = "advanced-hooks")]
        if self.hooks.has_triggers("net.event") {
            let outcome = self
                .hooks
                .fire("net.event", &net_event.to_hook_fields())
                .await;
            if outcome.is_denied() {
                return Response::err(outcome.deny_reason().unwrap_or("denied by net.event hook"));
            }
        }

        let attach = {
            let mut services = self.services.lock();
            let Some(proc) = services.get_mut(name) else {
                return Response::err(format!("service '{}' not found", name));
            };
            if proc.pid.is_none() {
                return Response::err(format!("service '{}' is not running", name));
            }
            if let Err(resp) = check_impersonation(
                peer_uid,
                peer_gid,
                service_uid(&proc.config),
                proc.config.gid,
                name,
            ) {
                return resp;
            }

            let fd_num = fd.as_raw_fd();
            match kind {
                NamespaceKind::Net => {
                    proc.netns_fd = Some(fd);
                    proc.namespace_pid = target_pid.or(proc.namespace_pid);
                    proc.mesh_tun_attached = false;
                    info!(
                        fd = fd_num,
                        service = %name,
                        peer_uid,
                        "netns_registered"
                    );
                }
                NamespaceKind::User => {
                    proc.userns_fd = Some(fd);
                    proc.namespace_pid = target_pid.or(proc.namespace_pid);
                    proc.mesh_tun_attached = false;
                    info!(
                        fd = fd_num,
                        service = %name,
                        peer_uid,
                        "userns_registered"
                    );
                }
            }

            let current_pid = proc.namespace_pid.or(proc.pid).expect("checked running");
            if proc.config.network.backend == mesh::config::NetworkBackend::MeshTun
                && proc.netns_fd.is_some()
                && !proc.mesh_tun_attached
            {
                let userns_path = proc
                    .userns_fd
                    .as_ref()
                    .map(|_| format!("/proc/{current_pid}/ns/user"));
                Some((
                    proc.config.name.clone(),
                    proc.config.network.clone(),
                    format!("/proc/{current_pid}/ns/net"),
                    userns_path,
                ))
            } else {
                None
            }
        };

        if let Some((service_name, network, netns_path, userns_path)) = attach {
            if let Err(error) = crate::network::attach_mesh_tun(
                &service_name,
                &network,
                &netns_path,
                userns_path.as_deref(),
            ) {
                return Response::err(error.to_string());
            }
            if let Some(proc) = self.services.lock().get_mut(name) {
                proc.mesh_tun_attached = true;
            }
        }

        self.broadcast_net_event(net_event);

        Response::ok_with_data(serde_json::json!({
            "name": name,
            "kind": kind,
            "registered": true
        }))
    }

    async fn handle_start(
        self: &Arc<Self>,
        name: &str,
        extra_args: Vec<String>,
        extra_env: HashMap<String, String>,
        context: Option<ActivationContext>,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        self.start_request_impl(
            name, extra_args, extra_env, context, peer_uid, peer_gid, None,
        )
        .await
    }

    async fn start_request_impl(
        self: &Arc<Self>,
        name: &str,
        extra_args: Vec<String>,
        mut extra_env: HashMap<String, String>,
        context: Option<ActivationContext>,
        peer_uid: u32,
        peer_gid: u32,
        scheduled: Option<(u32, mesh::jobs::scheduler::Run)>,
    ) -> Response {
        // Reject names that could escape the config/cgroup directories.
        if let Err(reason) = crate::config::validate_cgroup_name(name) {
            return Response::err(format!("invalid service name: {reason}"));
        }
        let authorize = |cfg: &AppConfig| {
            if let Some((uid, _)) = &scheduled {
                if *uid != service_uid(cfg)
                    || cfg.tty_activate_on_input
                    || cfg.restart != RestartPolicy::No
                    || !jobs::service_allowed(peer_uid, peer_gid, *uid, cfg.gid)
                {
                    return Err(Response::err("scheduled service identity changed"));
                }
                Ok(())
            } else {
                check_impersonation(peer_uid, peer_gid, service_uid(cfg), cfg.gid, name)
            }
        };
        // Authorization: a non-privileged peer may only start services whose
        // effective uid (config `User`, else the daemon UID for services
        // without one) matches its own. Privileged UIDs may start any service.
        {
            let configs = self.configs.lock();
            if scheduled.is_some() && !configs.contains_key(name) {
                return Response::err("scheduled service removed");
            }
            if let Some(cfg) = configs.get(name) {
                if cfg.activation_mode == crate::config::ServiceActivationMode::Managed {
                    return Response::err("managed templates require start_terminal");
                }
                if let Err(resp) = authorize(cfg) {
                    return resp;
                }
            }
        }
        // Attempt to reload the config from disk before checking state
        let mut config = {
            let mut configs = self.configs.lock();
            // If we have a source path, reload it
            if let Some(cfg) = configs.get(name) {
                if let Some(path) = &cfg.source_path {
                    let source_path = std::path::PathBuf::from(path);
                    let on_demand_candidates = config::on_demand_config_candidates(name);
                    let is_on_demand = on_demand_candidates.contains(&source_path);
                    let reload_path = if is_on_demand {
                        config::select_on_demand_config(name).unwrap_or(source_path)
                    } else {
                        source_path
                    };
                    match config::load_app_config(&reload_path) {
                        Ok(cfg)
                            if cfg.activation_mode == config::ServiceActivationMode::Managed =>
                        {
                            return Response::err("managed templates require start_terminal");
                        }
                        Ok(mut new_cfg) => {
                            let matching_entry = self
                                .config_dirs
                                .lock()
                                .iter()
                                .find(|entry| {
                                    config::dir_matches_source(
                                        &entry.dir,
                                        &reload_path.to_string_lossy(),
                                    )
                                })
                                .cloned();
                            if is_on_demand && unsafe { libc::getuid() } == 0 {
                                match config::resolve_or_create_app_identity(name) {
                                    Ok(identity) => {
                                        new_cfg.uid = Some(identity.uid);
                                        new_cfg.gid = Some(identity.gid);
                                    }
                                    Err(e) => {
                                        return Response::err(format!(
                                            "failed to resolve app identity for '{}': {}",
                                            name, e
                                        ));
                                    }
                                }
                                new_cfg.user = None;
                                new_cfg.group = None;
                                new_cfg.triggers.clear();
                                new_cfg.event_handlers.clear();
                            } else if let Some(entry) = &matching_entry {
                                config::apply_config_dir_policy(&mut new_cfg, entry);
                            }
                            let trusted_dirs = matching_entry.into_iter().collect::<Vec<_>>();
                            config::strip_untrusted_triggers(
                                &mut new_cfg,
                                &trusted_dirs,
                                "cached_reload_untrusted",
                            );
                            debug!(
                                service = %name,
                                path = %reload_path.display(),
                                "config_reloaded"
                            );
                            configs.insert(name.to_string(), new_cfg.clone());
                            new_cfg
                        }
                        Err(e) => {
                            warn!(service = %name, error = %e, "reload_config_failed_using_cached");
                            let mut cached = cfg.clone();
                            let dirs = self.config_dirs.lock().clone();
                            config::strip_untrusted_triggers(
                                &mut cached,
                                &dirs,
                                "cached_fallback_untrusted",
                            );
                            cached
                        }
                    }
                } else {
                    let mut cached = cfg.clone();
                    let dirs = self.config_dirs.lock().clone();
                    config::strip_untrusted_triggers(
                        &mut cached,
                        &dirs,
                        "cached_in_memory_untrusted",
                    );
                    cached
                }
            } else {
                if let Some(service_path) = config::select_on_demand_config(name) {
                    match config::load_app_config(&service_path) {
                        Ok(cfg)
                            if cfg.activation_mode == config::ServiceActivationMode::Managed =>
                        {
                            return Response::err("managed templates require start_terminal");
                        }
                        Ok(mut new_cfg) => {
                            let matching_entry = self
                                .config_dirs
                                .lock()
                                .iter()
                                .find(|entry| {
                                    config::dir_matches_source(
                                        &entry.dir,
                                        &service_path.to_string_lossy(),
                                    )
                                })
                                .cloned();
                            // In root mode, app identity is owned by /home/<service>
                            // and persisted in /home/admin/etc/uidmap when needed.
                            if unsafe { libc::getuid() } == 0 {
                                match config::resolve_or_create_app_identity(name) {
                                    Ok(identity) => {
                                        new_cfg.uid = Some(identity.uid);
                                        new_cfg.gid = Some(identity.gid);
                                    }
                                    Err(e) => {
                                        return Response::err(format!(
                                            "failed to resolve app identity for '{}': {}",
                                            name, e
                                        ));
                                    }
                                }
                                new_cfg.user = None;
                                new_cfg.group = None;
                                new_cfg.triggers.clear();
                                new_cfg.event_handlers.clear();
                            } else if let Some(entry) = &matching_entry {
                                config::apply_config_dir_policy(&mut new_cfg, entry);
                            }
                            let trusted_dirs = matching_entry.into_iter().collect::<Vec<_>>();
                            config::strip_untrusted_triggers(
                                &mut new_cfg,
                                &trusted_dirs,
                                "on_demand_untrusted",
                            );

                            info!(
                                service = %name,
                                path = %service_path.display(),
                                "on_demand_config_loaded"
                            );
                            configs.insert(name.to_string(), new_cfg.clone());
                            new_cfg
                        }
                        Err(e) => {
                            return Response::err(format!(
                                "failed to load user config for '{}': {}",
                                name, e
                            ));
                        }
                    }
                } else {
                    return Response::err(format!("no config found for service '{}'", name));
                }
            }
        };

        // A5: Re-check authorization against the freshly loaded/reloaded config.
        // The config was just reloaded from disk (or loaded for the first time
        // from USER_INIT). Its `uid` may differ from the cached copy used for
        // the initial auth check above. A non-privileged peer must not benefit
        // from a config that resolves to a different UID.
        if let Err(resp) = authorize(&config) {
            return resp;
        }
        if scheduled.is_some()
            && self
                .services
                .lock()
                .get(name)
                .is_some_and(|p| p.state != states::ServiceState::Stopped)
        {
            return Response::err("job service already active");
        }

        // Determine if already running and if config changed
        let mut should_restart = false;
        {
            let services = self.services.lock();
            if let Some(proc) = services.get(name)
                && proc.protocol_state() == ServiceState::Running
            {
                if proc.config != config {
                    info!(service = %name, "config_changed_will_restart");
                    should_restart = true;
                } else {
                    return Response::ok_with_data(
                        serde_json::json!({"pid": proc.pid, "already_running": true}),
                    );
                }
            }
        }

        // If running but config changed, restart it by updating the config in place,
        // sending SIGTERM, and letting the restart loop (or re-armed TTY watcher)
        // bring it back with the new config.
        if should_restart
            && !config.tty_activate_on_input
            && self
                .stop_for_config_restart(name, &config, states::ServiceState::Running)
                .is_some()
        {
            return Response::ok_with_data(serde_json::json!({"restarting": true}));
        }

        // Merge extra args and caller env.
        config.args.extend(extra_args);
        scrub_dangerous_env(&mut extra_env, &config);
        config.env.extend(extra_env);
        apply_activation_context_env(&mut config, context);

        if config.tty_activate_on_input {
            if should_restart {
                self.stop_for_config_restart(name, &config, states::ServiceState::Stopped);
            }
            return match self
                .tty_watchers
                .lock()
                .await
                .arm(self.clone(), config)
                .await
            {
                Ok(already_armed) if should_restart => Response::ok_with_data(serde_json::json!({
                    "armed": true,
                    "restarting": true,
                    "already_armed": already_armed,
                })),
                Ok(already_armed) => Response::ok_with_data(serde_json::json!({
                    "armed": true,
                    "already_armed": already_armed,
                })),
                Err(e) => Response::err(e.to_string()),
            };
        }

        // Phase 1: a frozen or freezing service is woken, never respawned.
        let state_probe = {
            let services = self.services.lock();
            services.get(name).map(|p| p.state)
        };
        if matches!(
            state_probe,
            Some(states::ServiceState::Frozen { .. }) | Some(states::ServiceState::Freezing { .. })
        ) {
            return match self
                .ensure_running_triggered(name, Some(config), None, peer_uid, "control")
                .await
            {
                Ok(outcome) => Response::ok_with_data(serde_json::json!({
                    "pid": ensure_outcome_pid(&outcome),
                    "outcome": ensure_outcome_label(&outcome),
                })),
                Err(e) => Response::err(e.to_string()),
            };
        }

        // Check resource availability
        if let Some(ref rm) = self.resource_manager
            && !rm.can_start(&config)
        {
            return Response::err("insufficient resources to start service");
        }

        match self
            .start_configured(
                config,
                None,
                peer_uid,
                "control",
                None,
                scheduled.map(|(_, run)| run),
            )
            .await
        {
            Ok(pid) => {
                {
                    let mut services = self.services.lock();
                    if let Some(proc) = services.get_mut(name) {
                        proc.consecutive_failures = 0;
                    }
                }
                self.tty_watchers.lock().await.disarm(name).await;
                Response::ok_with_data(serde_json::json!({"pid": pid}))
            }
            Err(e) => Response::err(e.to_string()),
        }
    }

    fn prepare_activation_context(
        &self,
        name: String,
        context: ActivationContext,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        let target = {
            let services = self.services.lock();
            if let Some(proc) = services.get(&name) {
                Some((service_uid(&proc.config), proc.config.gid))
            } else {
                drop(services);
                self.configs
                    .lock()
                    .get(&name)
                    .map(|cfg| (service_uid(cfg), cfg.gid))
            }
        };
        match target {
            Some((svc_uid, svc_gid)) => {
                if let Err(resp) = check_impersonation(peer_uid, peer_gid, svc_uid, svc_gid, &name)
                {
                    return resp;
                }
            }
            None => {
                let current_uid = unsafe { libc::getuid() };
                if !privileged_uids().contains(&peer_uid) && peer_uid != current_uid {
                    return Response::err(format!(
                        "permission denied: peer UID {peer_uid} may not prepare activation for unknown service '{name}'"
                    ));
                }
            }
        }
        let mut pending = self.pending_activation_contexts.lock();
        // Enforce a global cap across all services to prevent unbounded
        // HashMap growth from a peer creating contexts under many distinct
        // service names.
        const MAX_TOTAL_PENDING_CONTEXTS: usize = 1024;
        let total: usize = pending.values().map(|q| q.len()).sum();
        if total >= MAX_TOTAL_PENDING_CONTEXTS {
            warn!(
                service = %name,
                cap = MAX_TOTAL_PENDING_CONTEXTS,
                "activation_context_refused_at_cap"
            );
            return Response::err(format!(
                "pending activation context cap of {MAX_TOTAL_PENDING_CONTEXTS} reached"
            ));
        }
        let queue = pending.entry(name).or_default();
        queue.push_back(context);
        while queue.len() > 32 {
            queue.pop_front();
        }
        Response::ok()
    }

    pub fn take_activation_context(&self, name: &str) -> Option<ActivationContext> {
        let mut pending = self.pending_activation_contexts.lock();
        let context = pending.get_mut(name).and_then(VecDeque::pop_front);
        if pending.get(name).is_some_and(VecDeque::is_empty) {
            pending.remove(name);
        }
        context
    }

    /// Run the prepare-freeze handshake (phase 2c) and freeze on `ready`.
    ///
    /// Returns the freeze epoch when the service is now Frozen{Idle}.
    async fn freeze_for_idle(&self, name: &str) -> Result<Option<u64>> {
        self.freeze_for_idle_with(name, CONFIRM_FREEZE_TIMEOUT)
            .await
    }

    /// Test-tunable variant of [`Self::freeze_for_idle`].
    async fn freeze_for_idle_with(&self, name: &str, timeout: Duration) -> Result<Option<u64>> {
        let epoch_and_config = {
            let mut services = self.services.lock();
            let Some(proc) = services.get_mut(name) else {
                anyhow::bail!("service '{}' not found", name);
            };
            let epoch = states::next_epoch(proc.freeze_ack);
            let effects = states::transition(
                proc,
                states::LifecycleEvent::Freeze {
                    reason: FreezeReason::Idle,
                    epoch,
                },
            );
            if !states::is_freezing(proc) {
                return Err(anyhow::anyhow!(
                    "service '{}' is not freezable in state {:?}",
                    name,
                    proc.protocol_state()
                ));
            }
            let _ = effects;
            (epoch, proc.config.clone())
        };

        let socket = lifecycle_socket(&epoch_and_config.1);
        let handshake = match socket {
            Some(socket) => {
                mesh::lifecycle::notify(
                    &socket,
                    &mesh::lifecycle::LifecycleEvent {
                        action: mesh::lifecycle::LifecycleAction::PrepareFreeze {
                            epoch: epoch_and_config.0,
                        },
                        cause: mesh::lifecycle::LifecycleCause::Idle,
                        observed: false,
                    },
                )
                .await
            }
            None => Err(anyhow::anyhow!("no mesh lifecycle socket")),
        };

        match handshake {
            Ok(reply)
                if reply.success
                    && reply.reply == Some(mesh::lifecycle::FreezeRequestReply::Ready) =>
            {
                let confirmed = {
                    let mut services = self.services.lock();
                    let Some(proc) = services.get_mut(name) else {
                        anyhow::bail!("service '{}' vanished during handshake", name);
                    };
                    let Some(cg) = proc.cgroup_path.clone() else {
                        states::transition(proc, states::LifecycleEvent::FreezeCancelled);
                        return Ok(None);
                    };
                    // Guard: the service is still the one we prepared.
                    if !states::is_freezing(proc) {
                        return Ok(None);
                    }
                    match process::freeze_cgroup_confirmed(&cg, timeout) {
                        Ok(()) => {
                            proc.freeze_ack = Some(epoch_and_config.0);
                            states::transition(proc, states::LifecycleEvent::FrozenConfirmed);
                            true
                        }
                        Err(e) => {
                            states::transition(proc, states::LifecycleEvent::FreezeCancelled);
                            return Err(anyhow::anyhow!("freeze failed: {e}"));
                        }
                    }
                };
                if confirmed {
                    info!(service = %name, epoch = epoch_and_config.0, "service_frozen_idle");
                    Ok(Some(epoch_and_config.0))
                } else {
                    Ok(None)
                }
            }
            Ok(reply) => {
                // busy, or a service without handshake support: cancel.
                debug!(
                    service = %name,
                    reply = ?reply.reply,
                    error = ?reply.error,
                    "idle_freeze_cancelled"
                );
                let mut services = self.services.lock();
                if let Some(proc) = services.get_mut(name) {
                    states::transition(
                        proc,
                        states::LifecycleEvent::Unfreeze {
                            cause: states::UnfreezeCause::Activity,
                        },
                    );
                }
                Ok(None)
            }
            Err(error) => {
                debug!(
                    service = %name,
                    error = %error,
                    "idle_freeze_handshake_failed"
                );
                let mut services = self.services.lock();
                if let Some(proc) = services.get_mut(name) {
                    states::transition(
                        proc,
                        states::LifecycleEvent::Unfreeze {
                            cause: states::UnfreezeCause::Activity,
                        },
                    );
                }
                Ok(None)
            }
        }
    }

    /// Thaw a frozen service and notify it (phase 2c wake path).
    async fn thaw_service(&self, name: &str, cause: states::UnfreezeCause) {
        let mut hook_config = {
            let services = self.services.lock();
            let Some(proc) = services.get(name) else {
                return;
            };
            let explicit = proc.explicit_freeze
                && !matches!(proc.state, states::ServiceState::Stopping { .. });
            let may_thaw = !explicit || cause == states::UnfreezeCause::Requested;
            let is_thawable = matches!(
                proc.state,
                states::ServiceState::Frozen { .. } | states::ServiceState::Freezing { .. }
            ) && may_thaw;
            if !is_thawable {
                return;
            }
            proc.config.clone()
        };
        let trigger = match cause {
            states::UnfreezeCause::Requested => "control",
            states::UnfreezeCause::Activity => "activation",
            states::UnfreezeCause::PressureCleared => "pressure",
        };
        let daemon_uid = unsafe { libc::geteuid() };
        if let Err(reason) = self
            .run_pre_start_hook(&mut hook_config, daemon_uid, trigger)
            .await
        {
            warn!(service = %name, %reason, "thaw_denied_by_pre_start_hook");
            return;
        }
        let (config, cg) = {
            let mut services = self.services.lock();
            let Some(proc) = services.get_mut(name) else {
                return;
            };
            let effects = states::transition(proc, states::LifecycleEvent::Unfreeze { cause });
            if effects.is_empty() {
                return;
            }
            let cg = proc.cgroup_path.clone();
            // Frozen time is not service execution time.
            let now = Instant::now();
            proc.last_watchdog_ping = Some(now);
            proc.last_stderr_at = Some(now);
            proc.idle_since = None;
            (proc.config.clone(), cg)
        };
        if let Some(cg) = cg {
            let _ = process::unfreeze_cgroup(&cg);
        }
        self.wake_scheduler();
        if let Some(socket) = lifecycle_socket(&config) {
            let _ = mesh::lifecycle::notify(
                &socket,
                &mesh::lifecycle::LifecycleEvent {
                    action: mesh::lifecycle::LifecycleAction::Unfreeze,
                    cause: match cause {
                        states::UnfreezeCause::Requested => {
                            mesh::lifecycle::LifecycleCause::Requested
                        }
                        states::UnfreezeCause::Activity => {
                            mesh::lifecycle::LifecycleCause::Activity
                        }
                        states::UnfreezeCause::PressureCleared => {
                            mesh::lifecycle::LifecycleCause::Pressure
                        }
                    },
                    observed: false,
                },
            )
            .await;
        }
        info!(service = %name, "service_unfrozen");
    }

    // Managed slots can be reused while a stop is awaiting its grace period.
    // Only the reaper or the cgroup watcher may publish the final exit.
    async fn stop_managed_scope(
        &self,
        config: &AppConfig,
        started: Option<Instant>,
        signal: i32,
    ) -> Result<()> {
        let mut exits = self.service_exit_tx.subscribe();
        let (wait, scope) = {
            let services = self.services.lock();
            let Some(proc) = services.get(&config.name).filter(|p| {
                p.started_at == started && matches!(p.state, states::ServiceState::Stopping { .. })
            }) else {
                return Ok(());
            };
            if let Some(pid) = proc.pid {
                process::send_signal_pidfd(proc.pidfd.as_ref(), pid, signal)?;
                (signal != libc::SIGKILL, proc.cgroup_path.clone())
            } else {
                (false, None)
            }
        };
        if wait {
            let grace = Duration::from_secs(config.timeout_stop_sec.unwrap_or(1));
            let empty = async {
                if let Some(path) = scope {
                    match crate::cgroup::wait_empty(&path).await {
                        Ok(()) => return,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                        Err(e) => warn!(%path, %e, "stop_scope_watch_failed"),
                    }
                }
                std::future::pending::<()>().await
            };
            // The reaper can remove an empty scope before its final event
            // reaches epoll. It publishes exit only after all descendants exit.
            let exited = async {
                loop {
                    use tokio::sync::broadcast::error::RecvError;
                    match exits.recv().await {
                        Ok(name) if name == config.name => return,
                        Ok(_) | Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => return,
                    }
                }
            };
            tokio::select! {
                _ = empty => return Ok(()),
                _ = exited => return Ok(()),
                _ = tokio::time::sleep(grace) => {}
            }
        }
        let services = self.services.lock();
        if let Some(proc) = services.get(&config.name)
            && proc.started_at == started
            && matches!(proc.state, states::ServiceState::Stopping { .. })
        {
            if let Some(path) = &proc.cgroup_path {
                crate::cgroup::kill_scope(path)?;
            } else if let Some(pid) = proc.pid {
                process::send_signal_pidfd(proc.pidfd.as_ref(), pid, libc::SIGKILL)?;
            }
        }
        Ok(())
    }

    /// Internal stop used by idle and pressure policies (no peer auth).
    async fn stop_service_internal(&self, name: &str, initiator: states::StopInitiator) {
        let (pid, pidfd, config, cg, started) = {
            let mut services = self.services.lock();
            let Some(proc) = services.get_mut(name) else {
                return;
            };
            let frozen = proc.protocol_state() == ServiceState::Frozen;
            let _ = states::transition(proc, states::LifecycleEvent::StopRequested { initiator });
            proc.netns_fd = None;
            proc.userns_fd = None;
            proc.namespace_pid = None;
            proc.mesh_tun_attached = false;
            proc.stopping_since = proc.stopping_deadline();
            let mutate_pid = proc.pid;
            let mutate_pidfd =
                if proc.config.activation_mode == config::ServiceActivationMode::Managed {
                    None
                } else {
                    proc.pidfd.take()
                };
            let cg = if frozen {
                proc.cgroup_path.clone()
            } else {
                None
            };
            (
                mutate_pid,
                mutate_pidfd,
                proc.config.clone(),
                cg,
                proc.started_at,
            )
        };
        // Thaw first when frozen.
        if let Some(cg) = cg {
            let _ = process::unfreeze_cgroup(&cg);
        }
        if let Some(socket) = lifecycle_socket(&config) {
            let _ = mesh::lifecycle::notify(
                &socket,
                &mesh::lifecycle::LifecycleEvent {
                    action: mesh::lifecycle::LifecycleAction::Stop,
                    cause: match initiator {
                        states::StopInitiator::Requested => {
                            mesh::lifecycle::LifecycleCause::Requested
                        }
                        states::StopInitiator::Idle => mesh::lifecycle::LifecycleCause::Idle,
                        states::StopInitiator::Evicted => mesh::lifecycle::LifecycleCause::Pressure,
                    },
                    observed: false,
                },
            )
            .await;
        }
        if config.activation_mode == config::ServiceActivationMode::Managed {
            if let Err(error) = self
                .stop_managed_scope(&config, started, config.kill_signal)
                .await
            {
                warn!(service = %name, %error, "managed_stop_failed");
            }
            return;
        }
        if let Some(pid) = pid {
            let _ = process::stop_process(
                pid,
                pidfd.as_ref(),
                Some(config.kill_signal),
                config.timeout_stop_sec,
                config.send_sigkill,
            )
            .await;
        }
        {
            let mut services = self.services.lock();
            if let Some(proc) = services.get_mut(name) {
                states::transition(proc, states::LifecycleEvent::Exited { intentional: true });
                proc.state = states::ServiceState::Stopped;
                proc.network_pid = None;
            }
        }
        self.notify_service_exit(name);
    }

    async fn check_pre_stop_hook(
        &self,
        name: &str,
        pid: Option<u32>,
        reason: &str,
    ) -> std::result::Result<(), String> {
        if !self.hooks.has_triggers("service.pre_stop") {
            return Ok(());
        }
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("service".into(), serde_json::json!(name));
        fields.insert("pid".into(), serde_json::json!(pid));
        fields.insert("reason".into(), serde_json::json!(reason));
        let outcome = self.hooks.fire("service.pre_stop", &fields).await;
        if outcome.is_denied() {
            Err(outcome
                .deny_reason()
                .unwrap_or("denied by service.pre_stop hook")
                .to_string())
        } else {
            Ok(())
        }
    }

    async fn handle_stop(
        &self,
        name: &str,
        signal: Option<i32>,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        self.handle_stop_inner(name, signal, peer_uid, peer_gid, true)
            .await
    }

    async fn handle_stop_inner(
        &self,
        name: &str,
        signal: Option<i32>,
        peer_uid: u32,
        peer_gid: u32,
        run_pre_stop: bool,
    ) -> Response {
        if let Err(reason) = crate::config::validate_cgroup_name(name) {
            return Response::err(format!("invalid service name: {reason}"));
        }
        if run_pre_stop && self.hooks.has_triggers("service.pre_stop") {
            let tty_active = self.tty_watchers.lock().await.is_armed(name);
            let pre_stop_probe = {
                let services = self.services.lock();
                let configs = self.configs.lock();
                services
                    .get(name)
                    .map(|proc| {
                        (
                            proc.pid,
                            proc.compartment_owner,
                            service_uid(&proc.config),
                            proc.config.gid,
                            tty_active
                                || matches!(
                                    proc.protocol_state(),
                                    ServiceState::Running | ServiceState::Frozen
                                ),
                        )
                    })
                    .or_else(|| {
                        configs
                            .get(name)
                            .map(|cfg| (None, None, service_uid(cfg), cfg.gid, tty_active))
                    })
            };
            if let Some((pid, owner, svc_uid, svc_gid, active)) = pre_stop_probe {
                if owner != Some(peer_uid)
                    && let Err(resp) =
                        check_impersonation(peer_uid, peer_gid, svc_uid, svc_gid, name)
                {
                    return resp;
                }
                if active
                    && let Err(reason) = self.check_pre_stop_hook(name, pid, "requested").await
                {
                    return Response::err(reason);
                }
            }
        }
        let tty_armed = self.tty_watchers.lock().await.is_armed(name);
        if tty_armed {
            let auth_target = {
                let services = self.services.lock();
                let configs = self.configs.lock();
                services
                    .get(name)
                    .map(|p| (service_uid(&p.config), p.config.gid))
                    .or_else(|| configs.get(name).map(|c| (service_uid(c), c.gid)))
            };
            if let Some((svc_uid, svc_gid)) = auth_target
                && let Err(resp) = check_impersonation(peer_uid, peer_gid, svc_uid, svc_gid, name)
            {
                return resp;
            }
            if !self.reloading_services.lock().contains(&name.to_string()) {
                self.tty_watchers.lock().await.disarm(name).await;
            }
            let is_alive = self.services.lock().get(name).is_some_and(|p| {
                matches!(
                    p.protocol_state(),
                    ServiceState::Running | ServiceState::Frozen
                )
            });
            if !is_alive {
                return Response::ok();
            }
        }
        let (pid, network_pid, pidfd, config, started) = {
            let mut services = self.services.lock();
            match services.get_mut(name) {
                Some(proc)
                    if matches!(
                        proc.protocol_state(),
                        ServiceState::Running | ServiceState::Frozen
                    ) =>
                {
                    // Authorization: a non-privileged peer may only stop
                    // services running as its own UID.
                    let svc_uid = service_uid(&proc.config);
                    let svc_gid = proc.config.gid;
                    if proc.compartment_owner != Some(peer_uid)
                        && let Err(resp) =
                            check_impersonation(peer_uid, peer_gid, svc_uid, svc_gid, name)
                    {
                        return resp;
                    }
                    // Thaw first: stopping a frozen cgroup needs a live child.
                    let mut effects = vec![];
                    if matches!(proc.protocol_state(), ServiceState::Frozen) {
                        effects = states::transition(
                            proc,
                            states::LifecycleEvent::Unfreeze {
                                cause: states::UnfreezeCause::Requested,
                            },
                        );
                        for effect in &effects {
                            if matches!(effect, states::Effect::UnfreezeCgroup)
                                && let Some(cg) = proc.cgroup_path.clone()
                            {
                                let _ = process::unfreeze_cgroup(&cg);
                            }
                        }
                    }
                    let _ = states::transition(
                        proc,
                        states::LifecycleEvent::StopRequested {
                            initiator: states::StopInitiator::Requested,
                        },
                    );
                    proc.netns_fd = None;
                    proc.userns_fd = None;
                    proc.namespace_pid = None;
                    proc.mesh_tun_attached = false;
                    proc.stopping_since = proc.stopping_deadline();
                    let pidfd =
                        if proc.config.activation_mode == config::ServiceActivationMode::Managed {
                            None
                        } else {
                            proc.pidfd.take()
                        };
                    (
                        proc.pid,
                        proc.network_pid,
                        pidfd,
                        proc.config.clone(),
                        proc.started_at,
                    )
                }
                Some(_) => return Response::err(format!("service '{}' is not running", name)),
                None => return Response::err(format!("service '{}' not found", name)),
            }
        };

        if let Err(e) = run_service_commands(
            &config,
            &config.exec_stop,
            "ExecStop",
            config.timeout_stop_sec,
        ) {
            error!(service = %name, error = %e, "exec_stop_failed");
            return Response::err(e.to_string());
        }

        if let Some(network_pid) = network_pid {
            let _ = process::send_signal(network_pid, libc::SIGTERM);
        }
        if config.activation_mode == config::ServiceActivationMode::Managed {
            return match self
                .stop_managed_scope(&config, started, signal.unwrap_or(config.kill_signal))
                .await
            {
                Ok(()) => Response::ok(),
                Err(error) => Response::err(error.to_string()),
            };
        }
        if let Some(pid) = pid
            && config.kill_mode != crate::config::KillMode::None
            && let Err(e) = process::stop_process(
                pid,
                pidfd.as_ref(),
                signal.or(Some(config.kill_signal)),
                config.timeout_stop_sec,
                config.send_sigkill,
            )
            .await
        {
            error!(service = %name, error = %e, "stop_service_failed");
            return Response::err(e.to_string());
        }

        // Update state
        {
            let mut services = self.services.lock();
            if let Some(proc) = services.get_mut(name) {
                states::transition(proc, states::LifecycleEvent::Exited { intentional: true });
                proc.state = states::ServiceState::Stopped;
                proc.network_pid = None;
                proc.netns_fd = None;
                proc.userns_fd = None;
                proc.namespace_pid = None;
                proc.mesh_tun_attached = false;
            }
        }
        self.notify_service_exit(name);

        info!(service = %name, "service_stopped");
        Response::ok()
    }

    async fn handle_freeze(
        &self,
        name: &str,
        requested_reason: Option<String>,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        if let Err(reason) = crate::config::validate_cgroup_name(name) {
            return Response::err(format!("invalid service name: {reason}"));
        }
        let config = {
            let services = self.services.lock();
            let proc = match services.get(name) {
                Some(p) if p.protocol_state() == ServiceState::Running => p,
                Some(_) => return Response::err(format!("service '{}' is not running", name)),
                None => return Response::err(format!("service '{}' not found", name)),
            };
            // Authorization: a non-privileged peer may only freeze services
            // running as its own UID.
            let svc_uid = service_uid(&proc.config);
            let svc_gid = proc.config.gid;
            if proc.compartment_owner != Some(peer_uid)
                && let Err(resp) = check_impersonation(peer_uid, peer_gid, svc_uid, svc_gid, name)
            {
                return resp;
            }
            // Phase 1: freezing without a cgroup is refused; there is no
            // SIGSTOP fallback because a stopped process breaks the socket
            // wake-up guarantees the rest of the lifecycle relies on.
            if proc.cgroup_path.is_none() {
                return Response::err(format!(
                    "service '{}' has no cgroup; freeze is refused",
                    name
                ));
            }
            proc.config.clone()
        };

        let epoch = {
            let mut services = self.services.lock();
            let Some(proc) = services.get_mut(name) else {
                return Response::err(format!("service '{}' not found", name));
            };
            let epoch = states::next_epoch(proc.freeze_ack);
            let effects = states::transition(
                proc,
                states::LifecycleEvent::Freeze {
                    reason: freeze_reason(requested_reason),
                    epoch,
                },
            );
            if effects.is_empty() && states::is_freezing(proc) {
                epoch
            } else if proc.protocol_state() == ServiceState::Running {
                // Freeze rejected by the state model.
                0
            } else {
                epoch
            }
        };

        let _ = notify_lifecycle(
            &config,
            mesh::lifecycle::LifecycleEvent {
                action: mesh::lifecycle::LifecycleAction::Freeze,
                cause: mesh::lifecycle::LifecycleCause::Requested,
                observed: false,
            },
        )
        .await;

        let freeze_result: Result<(), String> = {
            let mut services = self.services.lock();
            match services.get_mut(name) {
                Some(proc) if states::is_freezing(proc) && proc.cgroup_path.is_some() => {
                    let cg = proc.cgroup_path.clone().expect("cgroup checked");
                    match process::freeze_cgroup_confirmed(&cg, CONFIRM_FREEZE_TIMEOUT) {
                        Ok(()) => {
                            states::transition(proc, states::LifecycleEvent::FrozenConfirmed);
                            info!(service = %name, "service_frozen");
                            Ok(())
                        }
                        Err(e) => {
                            states::transition(proc, states::LifecycleEvent::FreezeCancelled);
                            Err(e.to_string())
                        }
                    }
                }
                Some(_) => Err(format!("service '{}' is no longer freezing", name)),
                None => Err(format!("service '{}' not found", name)),
            }
        };

        if let Err(e) = freeze_result {
            // The application already prepared for a freeze. Pair that event
            // even when the process exits in the race window or freezing the
            // cgroup fails, so it can undo its preparation.
            let _ = notify_lifecycle(
                &config,
                mesh::lifecycle::LifecycleEvent {
                    action: mesh::lifecycle::LifecycleAction::Unfreeze,
                    cause: mesh::lifecycle::LifecycleCause::Requested,
                    observed: false,
                },
            )
            .await;
            return Response::err(e.to_string());
        }

        let _ = epoch;
        Response::ok()
    }

    async fn handle_unfreeze(&self, name: &str, peer_uid: u32, peer_gid: u32) -> Response {
        if let Err(reason) = crate::config::validate_cgroup_name(name) {
            return Response::err(format!("invalid service name: {reason}"));
        }
        let mut hook_config = {
            let services = self.services.lock();
            let proc = match services.get(name) {
                Some(p) if states::is_freezing(p) || p.protocol_state() == ServiceState::Frozen => {
                    p
                }
                Some(_) => return Response::err(format!("service '{}' is not frozen", name)),
                None => return Response::err(format!("service '{}' not found", name)),
            };
            let svc_uid = service_uid(&proc.config);
            let svc_gid = proc.config.gid;
            if proc.compartment_owner != Some(peer_uid)
                && let Err(resp) = check_impersonation(peer_uid, peer_gid, svc_uid, svc_gid, name)
            {
                return resp;
            }
            proc.config.clone()
        };
        if let Err(reason) = self
            .run_pre_start_hook(&mut hook_config, peer_uid, "unfreeze")
            .await
        {
            return Response::err(reason);
        }
        let config = {
            let mut services = self.services.lock();
            let proc = match services.get_mut(name) {
                // A pending freeze can be cancelled by unfreeze.
                Some(p) if states::is_freezing(p) || p.protocol_state() == ServiceState::Frozen => {
                    if states::is_freezing(p) {
                        states::transition(p, states::LifecycleEvent::FreezeCancelled);
                    }
                    p
                }
                Some(_) => return Response::err(format!("service '{}' is not frozen", name)),
                None => return Response::err(format!("service '{}' not found", name)),
            };
            // Authorization: a non-privileged peer may only unfreeze services
            // running as its own UID.
            let svc_uid = service_uid(&proc.config);
            let svc_gid = proc.config.gid;
            if proc.compartment_owner != Some(peer_uid)
                && let Err(resp) = check_impersonation(peer_uid, peer_gid, svc_uid, svc_gid, name)
            {
                return resp;
            }

            let config = proc.config.clone();
            if proc.pid.is_some() || proc.cgroup_path.is_some() {
                if let Some(cg) = proc.cgroup_path.clone() {
                    if let Err(e) = process::unfreeze_cgroup(&cg) {
                        return Response::err(e.to_string());
                    }
                }
                states::transition(
                    proc,
                    states::LifecycleEvent::Unfreeze {
                        cause: states::UnfreezeCause::Requested,
                    },
                );
                // Frozen time is not service execution time. Give watchdog
                // and idle policies a fresh interval for application resume
                // work instead of immediately expiring an old deadline.
                let now = std::time::Instant::now();
                proc.last_watchdog_ping = Some(now);
                proc.last_stderr_at = Some(now);
                proc.idle_since = None;
                info!(service = %name, "service_unfrozen");
            }
            config
        };
        self.wake_scheduler();

        let _ = notify_lifecycle(
            &config,
            mesh::lifecycle::LifecycleEvent {
                action: mesh::lifecycle::LifecycleAction::Unfreeze,
                cause: mesh::lifecycle::LifecycleCause::Requested,
                observed: false,
            },
        )
        .await;

        Response::ok()
    }

    fn handle_status(&self, name: Option<&str>) -> Response {
        let services = self.services.lock();

        match name {
            Some(name) => match services.get(name) {
                Some(proc) => {
                    let status = proc.status();
                    Response::ok_with_data(serde_json::to_value(status).unwrap_or_default())
                }
                None => Response::err(format!("service '{}' not found", name)),
            },
            None => {
                // All services
                let statuses: Vec<ServiceStatus> = services.values().map(|p| p.status()).collect();
                Response::ok_with_data(serde_json::to_value(statuses).unwrap_or_default())
            }
        }
    }

    fn handle_observer_processes(&self) -> Response {
        let processes = self.observer.get_all_processes(1);
        Response::ok_with_data(serde_json::json!(
            processes.into_values().collect::<Vec<_>>()
        ))
    }

    fn handle_observer_process(&self, pid: u32) -> Response {
        match self.observer.get_process(pid) {
            Some(process) => {
                let cgroup = process
                    .cgroup_path
                    .as_ref()
                    .and_then(|p| observer::read_cgroup_detailed(p));
                let parent_cgroups = process
                    .cgroup_path
                    .as_ref()
                    .map(|p| observer::get_parent_cgroups(p))
                    .unwrap_or_default();
                Response::ok_with_data(serde_json::json!(ProcessDetailedInfo {
                    process,
                    cgroup,
                    parent_cgroups,
                }))
            }
            None => Response::err(format!("process {pid} not found")),
        }
    }

    fn handle_observer_process_only(&self, pid: u32) -> Response {
        match self.observer.get_process(pid) {
            Some(process) => Response::ok_with_data(serde_json::json!(process)),
            None => Response::err(format!("process {pid} not found")),
        }
    }

    fn handle_observer_cgroups(&self) -> Response {
        Response::ok_with_data(serde_json::json!(self.observer.get_all_cgroups()))
    }

    fn handle_observer_cgroup(&self, path: &str) -> Response {
        match observer::read_cgroup_detailed(path) {
            Some(cgroup) => Response::ok_with_data(serde_json::json!(cgroup)),
            None => Response::err(format!("cgroup {path} not found")),
        }
    }

    fn handle_observer_pressure(&self) -> Response {
        Response::ok_with_data(serde_json::json!(self.observer.get_psi_watches()))
    }

    fn handle_observer_cgroup_high(
        &self,
        path: String,
        percentage: f64,
        interval: u64,
        peer_uid: u32,
    ) -> Response {
        if let Err(resp) = require_admin_or_root(peer_uid) {
            return resp;
        }
        match self
            .observer
            .adjust_cgroup_memory_high(path, percentage, interval)
        {
            Ok(()) => Response::ok(),
            Err(e) => Response::err(e.to_string()),
        }
    }

    fn handle_observer_cgroup_procs(&self, path: &str) -> Response {
        Response::ok_with_data(serde_json::json!(
            self.observer.get_processes_in_cgroup(path)
        ))
    }

    fn handle_observer_move_process(
        &self,
        pid: u32,
        cgroup_name: Option<String>,
        peer_uid: u32,
    ) -> Response {
        if let Err(resp) = require_admin_or_root(peer_uid) {
            return resp;
        }
        match self.observer.move_process_to_cgroup(pid, cgroup_name) {
            Ok(()) => Response::ok(),
            Err(e) => Response::err(e.to_string()),
        }
    }

    fn handle_observer_clear_refs(&self, pid: u32, value: &str, peer_uid: u32) -> Response {
        if let Err(resp) = require_admin_or_root(peer_uid) {
            return resp;
        }
        match self.observer.clear_refs(pid, value) {
            Ok(()) => Response::ok_with_data(serde_json::json!({
                "message": format!("cleared refs for process {pid} with value {value}")
            })),
            Err(e) => Response::err(e.to_string()),
        }
    }

    fn handle_observer_freeze_process(&self, pid: u32, freeze: bool, peer_uid: u32) -> Response {
        if let Err(resp) = require_admin_or_root(peer_uid) {
            return resp;
        }
        match self.observer.freeze_process(pid, freeze) {
            Ok(()) => Response::ok(),
            Err(e) => Response::err(e.to_string()),
        }
    }

    fn handle_observer_freeze_cgroup(&self, path: &str, freeze: bool, peer_uid: u32) -> Response {
        if let Err(resp) = require_admin_or_root(peer_uid) {
            return resp;
        }
        match self.observer.freeze_cgroup(path, freeze) {
            Ok(()) => Response::ok(),
            Err(e) => Response::err(e.to_string()),
        }
    }

    async fn handle_shutdown(&self) -> Response {
        info!("shutdown_requested");
        self.shutdown().await;
        // Exit the process since the accept loop has no clean break mechanism
        std::process::exit(0);
    }

    async fn handle_reload(self: &Arc<Self>) -> Response {
        let _reload = self.reload_lock.lock().await;
        info!("reloading_configurations");
        let dirs = self.config_dirs.lock().clone();
        match self.reconcile_config_dirs(&dirs, &dirs, None, true).await {
            Ok(outcome) => Response::ok_with_data(
                serde_json::json!({"reloaded": true, "changed": outcome.changed.len()}),
            ),
            Err(error) => Response::err(error),
        }
    }

    fn normalize_event_payload(
        name: Option<String>,
        source: Option<String>,
        data: Option<serde_json::Value>,
        event: Option<serde_json::Value>,
    ) -> std::result::Result<(String, String, serde_json::Value), Response> {
        let mut resolved_name = name.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let mut resolved_source = source
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let mut resolved_data = data;

        if let Some(env_val) = event {
            match env_val {
                serde_json::Value::String(s) => {
                    if resolved_name.is_none() {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            resolved_name = Some(trimmed.to_owned());
                        }
                    }
                }
                serde_json::Value::Object(mut obj) => {
                    if resolved_name.is_none() {
                        for key in ["name", "type", "kind"] {
                            if let Some(serde_json::Value::String(s)) = obj.remove(key) {
                                let trimmed = s.trim();
                                if !trimmed.is_empty() {
                                    resolved_name = Some(trimmed.to_owned());
                                    break;
                                }
                            }
                        }
                    }
                    if resolved_source.is_none()
                        && let Some(serde_json::Value::String(s)) = obj.remove("source")
                    {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            resolved_source = Some(trimmed.to_owned());
                        }
                    }
                    if resolved_data.is_none() {
                        resolved_data =
                            Some(obj.remove("data").unwrap_or(serde_json::Value::Object(obj)));
                    }
                }
                other => {
                    if resolved_data.is_none() {
                        resolved_data = Some(other);
                    }
                }
            }
        }

        let resolved_name =
            resolved_name.ok_or_else(|| Response::err("event requires a non-empty `name`"))?;
        let resolved_source = resolved_source.unwrap_or_else(|| "external".to_owned());
        let resolved_data = resolved_data.unwrap_or_else(|| serde_json::json!({}));
        Ok((resolved_name, resolved_source, resolved_data))
    }

    async fn handle_event(
        self: &Arc<Self>,
        name: Option<String>,
        source: Option<String>,
        data: Option<serde_json::Value>,
        event: Option<serde_json::Value>,
        peer_uid: u32,
    ) -> Response {
        if let Err(resp) = require_daemon_admin_authorized(peer_uid, "event") {
            return resp;
        }
        let (resolved_name, resolved_source, resolved_data) =
            match Self::normalize_event_payload(name, source, data, event) {
                Ok(parts) => parts,
                Err(resp) => return resp,
            };

        let mut device_dispatched = false;
        let mut net_dispatched = false;
        #[cfg_attr(not(feature = "advanced-hooks"), allow(unused_mut))]
        let mut chains_evaluated = 0usize;
        #[cfg_attr(not(feature = "advanced-hooks"), allow(unused_mut))]
        let mut outputs: Vec<serde_json::Value> = Vec::new();
        #[cfg_attr(not(feature = "advanced-hooks"), allow(unused_mut))]
        let mut mutations: std::collections::BTreeMap<String, serde_json::Value> =
            std::collections::BTreeMap::new();
        #[cfg_attr(not(feature = "advanced-hooks"), allow(unused_mut))]
        let mut verdict = mesh::hooks::HookVerdict::Continue;

        let dev_event = if resolved_name == "device.event" || resolved_name == "uevent" {
            Some(
                match crate::uevent::DeviceEvent::from_injected(&resolved_data, &resolved_source) {
                    Ok(ev) => ev,
                    Err(err) => {
                        return Response::err(format!("invalid device.event payload: {err}"));
                    }
                },
            )
        } else {
            None
        };

        let net_event = if resolved_name == "net.event" {
            Some(
                match crate::netlink_route::NetEvent::from_injected(
                    &resolved_data,
                    &resolved_source,
                ) {
                    Ok(ev) => ev,
                    Err(err) => {
                        return Response::err(format!("invalid net.event payload: {err}"));
                    }
                },
            )
        } else {
            None
        };

        #[cfg(feature = "advanced-hooks")]
        if let Some(ref dev_event) = dev_event
            && self.hooks.has_triggers("device.event")
        {
            let outcome = self
                .hooks
                .fire("device.event", &dev_event.to_hook_fields())
                .await;
            chains_evaluated += outcome.reports.len();
            outputs.extend(outcome.outputs.clone());
            mutations.extend(outcome.mutations.clone());
            verdict = verdict.combine(outcome.verdict.clone());
            if outcome.is_denied() {
                return Response::err(
                    outcome
                        .deny_reason()
                        .unwrap_or("denied by device.event hook"),
                );
            }
        }

        #[cfg(feature = "advanced-hooks")]
        if let Some(ref net_event) = net_event
            && self.hooks.has_triggers("net.event")
        {
            let outcome = self
                .hooks
                .fire("net.event", &net_event.to_hook_fields())
                .await;
            chains_evaluated += outcome.reports.len();
            outputs.extend(outcome.outputs.clone());
            mutations.extend(outcome.mutations.clone());
            verdict = verdict.combine(outcome.verdict.clone());
            if outcome.is_denied() {
                return Response::err(outcome.deny_reason().unwrap_or("denied by net.event hook"));
            }
        }

        #[cfg(feature = "advanced-hooks")]
        if self.hooks.has_triggers("event") {
            let mut fields = std::collections::BTreeMap::new();
            fields.insert("name".into(), serde_json::json!(resolved_name));
            fields.insert("source".into(), serde_json::json!(resolved_source));
            fields.insert("caller_uid".into(), serde_json::json!(peer_uid));
            fields.insert("data".into(), resolved_data.clone());
            let outcome = self.hooks.fire("event", &fields).await;
            chains_evaluated += outcome.reports.len();
            outputs.extend(outcome.outputs.clone());
            mutations.extend(outcome.mutations.clone());
            verdict = verdict.combine(outcome.verdict.clone());
            if outcome.is_denied() {
                return Response::err(outcome.deny_reason().unwrap_or("denied by event hook"));
            }
        }

        if resolved_name == "job.event" {
            let event = match serde_json::from_value(resolved_data.clone()) {
                Ok(event) => event,
                Err(e) => return Response::err(format!("invalid job event: {e}")),
            };
            self.dispatch_jobs(event).await;
        } else if dev_event.is_none() && net_event.is_none() {
            self.dispatch_jobs(mesh::jobs::event::SystemEvent::CustomCondition {
                key: resolved_name.clone(),
                value: true,
            })
            .await;
        }
        if let Some(dev_event) = dev_event {
            self.broadcast_device_event(dev_event);
            device_dispatched = true;
        }
        if let Some(net_event) = net_event {
            self.broadcast_net_event(net_event);
            net_dispatched = true;
        }
        if !device_dispatched && !net_dispatched {
            let mut fields = std::collections::BTreeMap::new();
            fields.insert("name".into(), serde_json::json!(resolved_name));
            fields.insert("source".into(), serde_json::json!(resolved_source));
            fields.insert("caller_uid".into(), serde_json::json!(peer_uid));
            if let Some(obj) = resolved_data.as_object() {
                for (k, v) in obj {
                    fields.entry(k.clone()).or_insert_with(|| v.clone());
                }
            } else {
                fields.insert("data".into(), resolved_data);
            }
            crate::event_handlers::dispatch_event(self, &resolved_name, &fields);
        }

        let verdict_str = match verdict {
            mesh::hooks::HookVerdict::Continue => "continue",
            mesh::hooks::HookVerdict::Accept => "accept",
            mesh::hooks::HookVerdict::Deny { .. } => "deny",
        };
        Response::ok_with_data(serde_json::json!({
            "name": resolved_name,
            "source": resolved_source,
            "verdict": verdict_str,
            "chains_evaluated": chains_evaluated,
            "outputs": outputs,
            "mutations": mutations,
            "device_dispatched": device_dispatched,
            "net_dispatched": net_dispatched,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_handler(
        self: &Arc<Self>,
        action: Option<String>,
        name: Option<String>,
        event: Option<String>,
        filter: Option<std::collections::BTreeMap<String, String>>,
        handler_action: Option<String>,
        service: Option<String>,
        call_method: Option<String>,
        params: Option<std::collections::BTreeMap<String, serde_json::Value>>,
        pass_event: Option<bool>,
        cooldown_ms: Option<u64>,
        once: Option<bool>,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        let op = action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("list")
            .to_ascii_lowercase();
        let is_privileged = privileged_uids().contains(&peer_uid);
        let authorize_service = |target: &str| -> Result<(), Response> {
            let configs = self.configs.lock();
            if let Some(cfg) = configs.get(target) {
                check_impersonation(peer_uid, peer_gid, service_uid(cfg), cfg.gid, target)
            } else if is_privileged {
                Ok(())
            } else {
                Err(Response::err(format!(
                    "permission denied: peer UID {peer_uid} cannot manage handlers for unknown service {target:?}"
                )))
            }
        };

        match op.as_str() {
            "list" => {
                let configs = self.configs.lock();
                let handlers: Vec<_> = self
                    .event_handlers
                    .list()
                    .into_iter()
                    .filter(|desc| {
                        if is_privileged {
                            return true;
                        }
                        desc.service.as_deref().is_some_and(|svc| {
                            configs.get(svc).is_some_and(|cfg| {
                                check_impersonation(
                                    peer_uid,
                                    peer_gid,
                                    service_uid(cfg),
                                    cfg.gid,
                                    svc,
                                )
                                .is_ok()
                            })
                        })
                    })
                    .collect();
                Response::ok_with_data(serde_json::json!({ "handlers": handlers }))
            }
            "register" => {
                let raw_event = event
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(crate::event_handlers::normalize_event_name);
                let Some(ev_name) = raw_event else {
                    return Response::err("handler register requires `event`");
                };
                let target_service = service
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let Some(ref svc) = target_service else {
                    return Response::err("handler register requires `service`");
                };
                if let Err(resp) = authorize_service(svc) {
                    return resp;
                }
                let eff_action = crate::event_handlers::resolve_effective_action(
                    handler_action.as_deref(),
                    call_method.as_deref(),
                );
                if let Err(reason) = crate::event_handlers::validate_handler_spec(
                    &eff_action,
                    Some(svc.as_str()),
                    call_method.as_deref(),
                ) {
                    return Response::err(reason);
                }
                let h_name = name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("rpc:{svc}:{ev_name}"));
                let reg = crate::event_handlers::RegisteredHandler {
                    name: h_name,
                    event: ev_name,
                    filter: filter.unwrap_or_default(),
                    action: eff_action,
                    service: Some(svc.clone()),
                    method: call_method
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned),
                    params: params.unwrap_or_default(),
                    pass_event: pass_event.unwrap_or(false),
                    cooldown_ms: cooldown_ms.unwrap_or(1_000),
                    once: once.unwrap_or(false),
                    source: format!("rpc:uid-{peer_uid}"),
                    armed: true,
                    last_fired: None,
                };
                let desc = self.event_handlers.register_dynamic(reg);
                Response::ok_with_data(serde_json::json!({
                    "registered": true,
                    "name": desc.name,
                    "event": desc.event,
                    "do": desc.action,
                    "service": desc.service,
                }))
            }
            "unregister" => {
                let Some(h_name) = name.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                    return Response::err("handler unregister requires `name`");
                };
                if let Some(svc) = self.event_handlers.get_dynamic_service(h_name) {
                    if let Err(resp) = authorize_service(&svc) {
                        return resp;
                    }
                } else if !is_privileged {
                    return Response::err(format!(
                        "permission denied or dynamic handler {:?} not found",
                        h_name
                    ));
                }
                let removed = self.event_handlers.unregister_dynamic(h_name);
                Response::ok_with_data(serde_json::json!({
                    "unregistered": removed,
                    "name": h_name,
                }))
            }
            other => Response::err(format!(
                "unsupported handler action {:?}; expected register, unregister, or list",
                other
            )),
        }
    }

    async fn handle_config_dir(
        self: &Arc<Self>,
        action: Option<String>,
        dir: Option<String>,
        uid: Option<u32>,
        gid: Option<u32>,
        root_dir: Option<String>,
        workdir: Option<String>,
        peer_uid: u32,
    ) -> Response {
        let action = action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("list")
            .to_ascii_lowercase();
        match action.as_str() {
            "list" => {
                let dirs = self.config_dirs.lock().clone();
                Response::ok_with_data(serde_json::json!({ "dirs": dirs }))
            }
            "add" => {
                if let Err(resp) = require_config_dir_authorized(peer_uid) {
                    return resp;
                }
                let norm_dir = match validate_absolute_dir_arg(dir.as_deref(), "dir") {
                    Ok(dir) => dir,
                    Err(resp) => return resp,
                };
                if !std::path::Path::new(&norm_dir).is_dir() {
                    return Response::err(format!(
                        "config_dir '{norm_dir}' does not exist or is not a directory"
                    ));
                }
                let root_dir = match root_dir {
                    Some(raw) => {
                        let norm_root = match validate_absolute_dir_arg(Some(&raw), "root_dir") {
                            Ok(root) => root,
                            Err(resp) => return resp,
                        };
                        let canonical = match std::fs::canonicalize(&norm_root) {
                            Ok(path) => path,
                            Err(error) => {
                                return Response::err(format!(
                                    "root_dir '{norm_root}' is invalid: {error}"
                                ));
                            }
                        };
                        if canonical == std::path::Path::new("/") || !canonical.is_dir() {
                            return Response::err(
                                "root_dir must be an existing directory other than /",
                            );
                        }
                        Some(norm_root)
                    }
                    None => None,
                };
                let workdir = match workdir {
                    Some(raw) => match validate_absolute_dir_arg(Some(&raw), "workdir") {
                        Ok(wd) => Some(wd),
                        Err(resp) => return resp,
                    },
                    None => None,
                };

                let entry = config::ConfigDirEntry {
                    dir: norm_dir,
                    uid,
                    gid,
                    root_dir,
                    workdir,
                };

                let _reload = self.reload_lock.lock().await;
                let old_dirs = self.config_dirs.lock().clone();
                let mut new_dirs = old_dirs.clone();
                if let Some(existing) = new_dirs
                    .iter_mut()
                    .find(|existing| config::same_dir_path(&existing.dir, &entry.dir))
                {
                    *existing = entry.clone();
                } else {
                    new_dirs.push(entry.clone());
                }

                let outcome = match self
                    .reconcile_config_dirs(&old_dirs, &new_dirs, Some(&entry.dir), false)
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(error) => return Response::err(error),
                };

                let mut services: Vec<String> = self
                    .configs
                    .lock()
                    .values()
                    .filter(|cfg| {
                        cfg.source_path
                            .as_deref()
                            .is_some_and(|src| config::dir_matches_source(&entry.dir, src))
                    })
                    .map(|cfg| cfg.name.clone())
                    .collect();
                services.sort();
                let dirs = self.config_dirs.lock().clone();
                Response::ok_with_data(serde_json::json!({
                    "action": "add",
                    "dir": entry.dir,
                    "changed": outcome.changed.len(),
                    "services": services,
                    "dirs": dirs,
                }))
            }
            "remove" => {
                if let Err(resp) = require_config_dir_authorized(peer_uid) {
                    return resp;
                }
                let raw_dir = match dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(dir) => dir,
                    None => return Response::err("config_dir requires dir"),
                };
                if raw_dir.contains('\0') {
                    return Response::err("dir must not contain NUL bytes");
                }
                let norm_dir = config::normalize_dir_path(raw_dir);

                let _reload = self.reload_lock.lock().await;
                let old_dirs = self.config_dirs.lock().clone();
                let Some(idx) = old_dirs
                    .iter()
                    .position(|existing| config::same_dir_path(&existing.dir, &norm_dir))
                else {
                    return Response::err(format!("config_dir '{norm_dir}' is not registered"));
                };
                let mut new_dirs = old_dirs.clone();
                let removed_entry = new_dirs.remove(idx);

                let outcome = match self
                    .reconcile_config_dirs(&old_dirs, &new_dirs, None, false)
                    .await
                {
                    Ok(outcome) => outcome,
                    Err(error) => return Response::err(error),
                };
                let dirs = self.config_dirs.lock().clone();
                Response::ok_with_data(serde_json::json!({
                    "action": "remove",
                    "dir": removed_entry.dir,
                    "stopped": outcome.stopped,
                    "removed": outcome.removed,
                    "changed": outcome.changed.len(),
                    "dirs": dirs,
                }))
            }
            other => Response::err(format!(
                "unsupported config_dir action '{other}'; use add, remove, or list"
            )),
        }
    }

    async fn reconcile_config_dirs(
        self: &Arc<Self>,
        old_dirs: &[config::ConfigDirEntry],
        new_dirs: &[config::ConfigDirEntry],
        strict_uid_dir: Option<&str>,
        run_exec_reload: bool,
    ) -> std::result::Result<ReconcileOutcome, String> {
        let previous = self.configs.lock().clone();
        // A malformed or unreadable file must not look like a removed service.
        let loaded = config::load_configs_from_entries(new_dirs, strict_uid_dir, Some(&previous))
            .map_err(|e| format!("reload config: {e}"))?;
        let mut replacement = previous.clone();
        let loaded: HashMap<_, _> = loaded.into_iter().map(|c| (c.name.clone(), c)).collect();
        let mut removed: Vec<_> = previous
            .iter()
            .filter(|(name, cfg)| {
                !loaded.contains_key(*name)
                    && cfg.source_path.as_ref().is_some_and(|source| {
                        old_dirs
                            .iter()
                            .chain(new_dirs.iter())
                            .any(|entry| config::dir_matches_source(&entry.dir, source))
                    })
            })
            .map(|(name, _)| name.clone())
            .collect();
        removed.sort();
        let mut changed = removed.clone();
        for (name, cfg) in &loaded {
            if previous.get(name) != Some(cfg) {
                changed.push(name.clone());
                replacement.insert(name.clone(), cfg.clone());
            }
        }
        for name in &removed {
            replacement.remove(name);
        }
        changed.sort();
        // The reload lock excludes managed registration through the commit.
        // Include stopped slots for pruning, without treating them as units
        // to reload, restart or report in the configuration diff.
        let mut affected = changed.clone();
        for (name, proc) in self.services.lock().iter() {
            if proc.config.activation_mode == config::ServiceActivationMode::Managed
                && !previous.contains_key(name)
                && let Some((template, _)) = name.rsplit_once('@')
                && changed.iter().any(|unit| unit == template)
            {
                affected.push(name.clone());
            }
        }
        affected.sort();
        affected.dedup();
        let replacement_triggers = crate::hooks::collect_triggers(&replacement, new_dirs);
        self.hooks
            .validate_configs(&replacement_triggers)
            .map_err(|e| format!("reload triggers: {e}"))?;
        // Validate stop policy (including service.pre_stop hooks) and capture
        // stable process identities before changing any child, handler or configuration.
        // Reload must not stop earlier healthy services or pause watchers when a later
        // service is denied, nor hand a listener to a new owner while an old process
        // can still use its copy.
        let mut stopping = HashMap::new();
        let mut preflighted = HashSet::new();
        loop {
            let mut pending_pre_stop = Vec::new();
            {
                let services = self.services.lock();
                for name in &affected {
                    let Some(proc) = services.get(name) else {
                        continue;
                    };
                    if proc.pid.is_none() && !proc.has_managed_scope() {
                        continue;
                    }
                    if proc.config.kill_mode == crate::config::KillMode::None
                        || !proc.config.send_sigkill
                    {
                        return Err(format!(
                            "reload cannot replace running service '{name}' with KillMode=none or SendSIGKILL=false; stop it first"
                        ));
                    }
                    if !preflighted.contains(name)
                        && !matches!(proc.protocol_state(), ServiceState::Stopping)
                        && self.hooks.has_triggers("service.pre_stop")
                    {
                        pending_pre_stop.push((name.clone(), proc.pid));
                    }
                }
                if pending_pre_stop.is_empty() {
                    for name in &affected {
                        let Some(proc) = services.get(name) else {
                            continue;
                        };
                        let Some(pid) = proc.pid else {
                            continue;
                        };
                        let fd = match proc.pidfd.as_ref() {
                            Some(fd) => fd.try_clone().map_err(|e| e.to_string()),
                            None => process::open_pidfd(pid).map_err(|e| e.to_string()),
                        };
                        match fd {
                            Ok(fd) => {
                                stopping.insert(name.clone(), (pid, fd));
                            }
                            Err(e) => {
                                return Err(format!("reload cannot track process '{name}': {e}"));
                            }
                        }
                    }
                    *self.reloading_services.lock() = affected.clone();
                    break;
                }
            }
            for (name, pid) in pending_pre_stop {
                if let Err(reason) = self.check_pre_stop_hook(&name, pid, "reload").await {
                    return Err(format!("reload stop {name}: {:?}", Some(reason)));
                }
                preflighted.insert(name);
            }
        }
        self.activation_listeners.lock().await.pause(&changed).await;
        let mut preserve_armed = self.tty_watchers.lock().await.pause(&changed).await;

        let mut restart = Vec::new();
        let mut stopped = Vec::new();
        for name in &affected {
            let active = self
                .services
                .lock()
                .get(name)
                .filter(|p| p.pid.is_some() || p.has_managed_scope())
                .map(|p| {
                    (
                        p.protocol_state(),
                        p.cgroup_path.clone().filter(|_| p.has_managed_scope()),
                    )
                });
            if let Some((state, scope)) = active {
                let mut reply = if matches!(state, ServiceState::Stopping) {
                    Response::ok()
                } else {
                    self.handle_stop_inner(name, None, 0, 0, false).await
                };
                if reply.success {
                    if let Some((_, fd)) = stopping.get(name) {
                        let deadline = Instant::now() + Duration::from_secs(1);
                        loop {
                            let mut poll = libc::pollfd {
                                fd: fd.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            // SAFETY: the captured pidfd remains open and refers
                            // to this exact child even if its PID is recycled.
                            let ready = unsafe { libc::poll(&mut poll, 1, 0) };
                            if ready > 0 && poll.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                                break;
                            }
                            if Instant::now() >= deadline {
                                reply = Response::err(
                                    "child has not exited; listener ownership retained",
                                );
                                if let Some((pid, fd)) = stopping.remove(name) {
                                    if let Some(proc) = self.services.lock().get_mut(name) {
                                        proc.pid = Some(pid);
                                        proc.pidfd = Some(fd);
                                        if matches!(
                                            state,
                                            ServiceState::Running | ServiceState::Frozen
                                        ) {
                                            proc.state = states::ServiceState::Running;
                                            proc.target_state = states::ServiceState::Running;
                                        }
                                    }
                                }
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
                if reply.success
                    && matches!(state, ServiceState::Stopping)
                    && let Some(path) = scope.as_deref()
                {
                    // The wrapper may have exited before or during the pidfd
                    // wait. Reload holds the slot until descendants are gone.
                    if let Err(e) = crate::cgroup::kill_scope(path) {
                        reply = Response::err(e.to_string());
                    }
                }
                if reply.success
                    && let Some(path) = scope
                {
                    // A pidfd only confirms the wrapper has exited. Removal
                    // must also release descendants holding the old mount.
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        crate::cgroup::wait_empty(&path),
                    )
                    .await
                    {
                        Ok(Ok(())) => {
                            let _ = crate::cgroup::remove_cgroup(&path);
                        }
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Ok(Err(e)) => reply = Response::err(e.to_string()),
                        Err(_) => reply = Response::err("managed scope has not emptied"),
                    }
                }
                if !reply.success {
                    self.reloading_services.lock().clear();
                    let configs: Vec<_> = previous.values().cloned().collect();
                    self.activation_listeners
                        .lock()
                        .await
                        .reconcile(self.clone(), &configs)
                        .await;
                    self.tty_watchers
                        .lock()
                        .await
                        .reconcile(self.clone(), &configs, &preserve_armed)
                        .await;
                    return Err(format!("reload stop {name}: {:?}", reply.error));
                }
                stopped.push(name.clone());
                if replacement.contains_key(name) {
                    restart.push(name.clone());
                }
            }
        }
        for name in &removed {
            if previous
                .get(name)
                .is_some_and(|cfg| cfg.kill_mode != crate::config::KillMode::None)
                && let Err(error) = crate::cgroup::terminate_stale_service_scope(name)
            {
                warn!(
                    service = %name,
                    error = %error,
                    "removed_service_cgroup_cleanup_failed"
                );
            }
        }
        *self.config_dirs.lock() = new_dirs.to_vec();
        *self.configs.lock() = replacement.clone();
        self.hooks
            .load_configs(&replacement_triggers)
            .map_err(|e| format!("reload triggers: {e}"))?;
        let replacement_handlers =
            crate::event_handlers::collect_event_handlers(&replacement, new_dirs);
        self.event_handlers.load_declarative(replacement_handlers);
        let replacement_jobs = jobs::collect_declarative_jobs(new_dirs, &replacement);
        let (jobs_added, jobs_updated, jobs_removed) =
            self.jobs.reconcile_declarative(replacement_jobs).await;
        if jobs_added + jobs_updated + jobs_removed > 0 {
            info!(
                added = jobs_added,
                updated = jobs_updated,
                removed = jobs_removed,
                "declarative_jobs_reconciled"
            );
            self.wake_scheduler();
        }
        {
            let mut services = self.services.lock();
            for name in &affected {
                if let Some(cfg) = replacement.get(name) {
                    if let Some(proc) = services.get_mut(name) {
                        proc.config = cfg.clone();
                        proc.target_state = states::ServiceState::Stopped;
                        proc.next_restart_at = None;
                    }
                } else {
                    services.remove(name);
                    self.pending_activation_contexts.lock().remove(name);
                }
            }
        }
        for name in &removed {
            crate::activation::discard_service_listener_fds(name);
            let receiver = self.notify_receivers.lock().remove(name);
            if let Some(mut receiver) = receiver {
                receiver.stop();
            }
        }
        self.reloading_services.lock().clear();
        let configs: Vec<_> = replacement.values().cloned().collect();
        let mut errors = self
            .activation_listeners
            .lock()
            .await
            .reconcile(self.clone(), &configs)
            .await;
        preserve_armed.extend(restart.iter().cloned());
        self.tty_watchers
            .lock()
            .await
            .reconcile(self.clone(), &configs, &preserve_armed)
            .await;

        let mut to_start: Vec<AppConfig> = changed
            .iter()
            .filter_map(|name| replacement.get(name).cloned())
            .filter(|cfg| {
                if cfg.name == "default"
                    || cfg.tty_activate_on_input
                    || cfg.activation_mode == config::ServiceActivationMode::Managed
                {
                    return false;
                }
                restart.contains(&cfg.name) || cfg.autostarts()
            })
            .collect();
        to_start.sort_by_key(|cfg| (!cfg.name.starts_with("init-"), cfg.priority));
        for cfg in to_start {
            let name = cfg.name.clone();
            // A service that failed to bind must not start with an incomplete
            // LISTEN_FDS set. A later reload retries the missing binding.
            if !errors
                .iter()
                .any(|error| error.starts_with(&format!("{name}:")))
            {
                let fds = crate::activation::service_listener_fds(&name);
                let activation =
                    (!fds.is_empty()).then_some(crate::process::ActivationFd::Listen(fds));
                let daemon_uid = unsafe { libc::geteuid() };
                if let Err(e) = self
                    .start_service_with_config_triggered(cfg, activation, daemon_uid, "reload")
                    .await
                {
                    errors.push(format!("{name}: start: {e}"));
                }
            }
        }
        if run_exec_reload {
            for (name, cfg) in &loaded {
                if !changed.contains(name)
                    && self
                        .services
                        .lock()
                        .get(name)
                        .is_some_and(|p| p.protocol_state() == ServiceState::Running)
                {
                    if let Err(e) = run_service_commands(
                        cfg,
                        &cfg.exec_reload,
                        "ExecReload",
                        cfg.timeout_start_sec,
                    ) {
                        errors.push(format!("{name}: ExecReload: {e}"));
                    }
                }
            }
        }
        if errors.is_empty() {
            #[cfg(feature = "advanced-hooks")]
            if self.hooks.has_triggers("config.reload") {
                let mut fields = std::collections::BTreeMap::new();
                fields.insert(
                    "services_count".into(),
                    serde_json::json!(replacement.len()),
                );
                fields.insert(
                    "triggers_count".into(),
                    serde_json::json!(replacement_triggers.len()),
                );
                let _ = self.hooks.fire("config.reload", &fields).await;
            }
            Ok(ReconcileOutcome {
                changed,
                removed,
                stopped,
            })
        } else {
            Err(format!("reload incomplete: {}", errors.join("; ")))
        }
    }

    // ========================================================================
    // Internal Helpers
    // ========================================================================

    pub(crate) fn handle_child_exit(&self, pid: u32, exit_code: i32) {
        crate::activation::reclaim_inetd_permit(pid);
        // A service that exits releases its notify channel.
        if let Some(name) = {
            let services = self.services.lock();
            services
                .iter()
                .find(|(_, p)| p.pid == Some(pid))
                .map(|(name, _)| name.clone())
        } {
            self.stop_notify_receiver(&name);
        }
        self.reap_terminal_sessions(pid);

        let mut services = self.services.lock();
        for (name, proc) in services.iter_mut() {
            if proc.network_pid == Some(pid) {
                info!(
                    service = %name,
                    pid,
                    exit_code,
                    "network_sidecar_exited"
                );
                proc.network_pid = None;
                if proc.pid.is_none() && !proc.state.is_alive() {
                    if let Some(ref cg) = proc.cgroup_path.take() {
                        let _ = crate::cgroup::remove_cgroup(cg);
                    }
                }
                return;
            }

            if proc.pid == Some(pid) {
                if proc.config.activation_mode == config::ServiceActivationMode::Managed
                    && let Some(path) = proc.cgroup_path.as_deref()
                    && crate::cgroup::service_scope_populated(path).unwrap_or(true)
                {
                    // The executable may just be a wrapper. Never keep its
                    // recycled PID as a signal target or drop a live scope.
                    proc.pid = None;
                    proc.pidfd = None;
                    if let Some(sidecar) = proc.network_pid {
                        let _ = process::send_signal(sidecar, libc::SIGTERM);
                    }
                    self.watch_descendants(name, path, proc.started_at, pid, exit_code);
                    return;
                }
                let intentionally_stopped = proc.target_state == states::ServiceState::Stopped;
                info!(
                    service = %name,
                    pid,
                    exit_code,
                    intentional = intentionally_stopped,
                    "service_exited"
                );

                states::transition(
                    proc,
                    states::LifecycleEvent::Exited {
                        intentional: intentionally_stopped,
                    },
                );
                proc.pid = None;
                proc.stopping_since = None;
                proc.netns_fd = None;
                proc.userns_fd = None;
                proc.namespace_pid = None;
                proc.mesh_tun_attached = false;
                if let Some(network_pid) = proc.network_pid {
                    let _ = process::send_signal(network_pid, libc::SIGTERM);
                }

                if proc.network_pid.is_none() {
                    if let Some(ref cg) = proc.cgroup_path.take() {
                        let _ = crate::cgroup::remove_cgroup(cg);
                    }
                }

                self.finish_job(proc.job.take(), exit_code != 0);
                self.notify_service_exit(name);

                let uptime_ms = proc
                    .started_at
                    .map(|t| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX));

                let should_restart = if intentionally_stopped {
                    false
                } else if proc.config.oneshot {
                    // For oneshot, only restart if specifically configured to do so
                    should_restart_for_policy(proc.config.restart, exit_code)
                } else {
                    should_restart_for_policy(proc.config.restart, exit_code)
                };

                let next_restart_count = if should_restart {
                    let running_duration = proc.started_at.map(|t| t.elapsed()).unwrap_or_default();
                    if running_duration >= std::time::Duration::from_secs(10) {
                        1
                    } else {
                        proc.consecutive_failures.saturating_add(1)
                    }
                } else {
                    proc.consecutive_failures
                };
                self.spawn_service_exit_hook(name, pid, exit_code, uptime_ms, next_restart_count);

                if should_restart {
                    // crashed or was killed for restart!
                    let running_duration = proc.started_at.map(|t| t.elapsed()).unwrap_or_default();
                    if running_duration >= std::time::Duration::from_secs(10) {
                        proc.consecutive_failures = 1;
                    } else {
                        proc.consecutive_failures += 1;
                    }

                    if let Some(max_retries) = proc.config.backoff.max_retries {
                        if proc.consecutive_failures > max_retries {
                            warn!(
                                service = %name,
                                crashes = proc.consecutive_failures,
                                max_retries,
                                "service_crash_limit_reached"
                            );
                            proc.target_state = states::ServiceState::Stopped;
                            proc.stop_reason = Some(states::StopReason::CrashLimit);
                            if let Some(ref cg) = proc.cgroup_path.take() {
                                let _ = crate::cgroup::remove_cgroup(cg);
                            }
                            return;
                        }
                    }

                    let backoff_secs = calculate_backoff(&proc.config, proc.consecutive_failures);
                    let restart_delay_secs =
                        restart_delay_with_jitter(name, backoff_secs.max(proc.config.restart_sec));

                    info!(
                        service = %name,
                        crashes = proc.consecutive_failures,
                        delay_secs = restart_delay_secs,
                        "service_crash_scheduled_restart"
                    );

                    proc.next_restart_at = Some(
                        std::time::Instant::now()
                            + std::time::Duration::from_secs(restart_delay_secs),
                    );
                } else {
                    proc.target_state = states::ServiceState::Stopped;
                }

                return;
            }
        }
        if services
            .values()
            .any(|proc| proc.state == states::ServiceState::Starting && proc.pid.is_none())
        {
            let mut early = self.early_exits.lock();
            if early.len() < 64 {
                early.insert(pid, exit_code);
            }
            debug!(pid, exit_code, "deferred_early_child_exit");
            return;
        }
        debug!(pid, exit_code, "unmanaged_child_exited");
    }

    fn watch_descendants(
        &self,
        name: &str,
        path: &str,
        started: Option<Instant>,
        leader: u32,
        exit_code: i32,
    ) {
        let weak = self.weak_self.clone();
        let name = name.to_owned();
        let path = path.to_owned();
        tokio::spawn(async move {
            if let Err(error) = crate::cgroup::wait_empty(&path).await {
                // Keep accounting when epoll registration fails (e.g. EMFILE).
                warn!(service = %name, %error, "scope_watch_failed");
                while std::path::Path::new(&path).exists()
                    && crate::cgroup::service_scope_populated(&path).unwrap_or(true)
                {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            let Some(daemon) = weak.upgrade() else { return };
            let mut services = daemon.services.lock();
            let Some(proc) = services.get_mut(&name) else {
                return;
            };
            if proc.started_at != started
                || proc.pid.is_some()
                || proc.cgroup_path.as_deref() != Some(&path)
            {
                return;
            }
            let intentional = proc.target_state == states::ServiceState::Stopped;
            states::transition(proc, states::LifecycleEvent::Exited { intentional });
            proc.target_state = states::ServiceState::Stopped;
            proc.cgroup_path = None;
            proc.stopping_since = None;
            proc.netns_fd = None;
            proc.userns_fd = None;
            proc.namespace_pid = None;
            proc.mesh_tun_attached = false;
            let _ = crate::cgroup::remove_cgroup(&path);
            daemon.finish_job(proc.job.take(), exit_code != 0);
            daemon.notify_service_exit(&name);
            daemon.spawn_service_exit_hook(
                &name,
                leader,
                exit_code,
                started.map(|t| t.elapsed().as_millis() as u64),
                proc.consecutive_failures,
            );
            daemon.wake_scheduler();
        });
    }

    fn next_service_deadline(&self) -> Option<std::time::Instant> {
        let now = std::time::Instant::now();
        let services = self.services.lock();
        services
            .values()
            .filter_map(|proc| {
                if proc.state == states::ServiceState::Stopped
                    && proc.target_state == states::ServiceState::Running
                    && proc.pid.is_none()
                {
                    return Some(proc.next_restart_at.unwrap_or(now));
                }
                if let states::ServiceState::Stopping { .. } = proc.state {
                    if proc.pid.is_none() && !proc.has_managed_scope() {
                        return None;
                    }
                    // A Stopping service must not be parked forever if its
                    // signal did not take effect; wake up for the SIGKILL
                    // escalation.
                    return proc.stop_escalation_deadline(stop_grace(proc));
                }
                if let states::ServiceState::Frozen { .. } = proc.state {
                    // Frozen idle services: wake the policy at the next wake
                    // timer or the stop deadline, whichever comes first.
                    let wake = proc
                        .wake_at
                        .and_then(crate::process::instant_from_monotonic_us);
                    let stop = proc
                        .frozen_since()
                        .zip(proc.config.idle_termination_sec)
                        .map(|(since, secs)| since + std::time::Duration::from_secs(secs));
                    return wake.into_iter().chain(stop).min();
                }
                if proc.protocol_state() != ServiceState::Running {
                    return None;
                }

                // Idle freeze deadline for running services with a window.
                let freeze_deadline = proc
                    .config
                    .idle_freeze_sec
                    .filter(|_| proc.config.idle_action == crate::config::IdleAction::Freeze)
                    .and_then(|window| {
                        proc.idle_since
                            .map(|idle_since| idle_since + std::time::Duration::from_secs(window))
                    });

                let watchdog_deadline = proc.config.watchdog_sec.and_then(|watchdog_sec| {
                    if proc.config.ready_match.is_some() && !proc.ready {
                        return None;
                    }
                    proc.last_watchdog_ping
                        .or(proc.started_at)
                        .map(|last_ping| last_ping + std::time::Duration::from_secs(watchdog_sec))
                });

                let idle_deadline = proc.config.idle_termination_sec.and_then(|idle_sec| {
                    let metrics_idle =
                        proc.last_active == Some(0) && proc.last_sess.unwrap_or(0) == 0;
                    if !metrics_idle {
                        return None;
                    }
                    let duration = std::time::Duration::from_secs(idle_sec);
                    proc.idle_since
                        .map(|idle_since| idle_since + duration)
                        .or_else(|| {
                            proc.last_stderr_at
                                .map(|last_stderr| last_stderr + duration)
                        })
                });

                freeze_deadline
                    .into_iter()
                    .chain(watchdog_deadline)
                    .chain(idle_deadline)
                    .min()
            })
            .min()
    }

    async fn check_restarts(&self) {
        if *self.draining.read().await {
            return;
        }
        let now = std::time::Instant::now();
        let mut to_restart = Vec::new();

        {
            let mut services = self.services.lock();
            for (name, proc) in services.iter_mut() {
                if proc.stop_escalation_due(now, stop_grace(proc)) {
                    warn!(service = %name, pid = proc.pid, "stopping_escalation_sigkill");
                    if proc.has_managed_scope()
                        && let Some(path) = &proc.cgroup_path
                    {
                        if let Err(error) = crate::cgroup::kill_scope(path) {
                            warn!(%path, %error, "managed_stop_escalation_failed");
                        }
                        // A slow exit must not leave a past-due timer spinning.
                        proc.state = states::ServiceState::Stopping { since: now };
                        proc.stopping_since = Some(now);
                    } else if let Some(pid) = proc.pid {
                        let _ = process::send_signal(pid, libc::SIGKILL);
                    }
                }
            }
            for (_name, proc) in services.iter_mut() {
                if proc.state == states::ServiceState::Stopped
                    && proc.target_state == states::ServiceState::Running
                    && proc.pid.is_none()
                {
                    if let Some(next_at) = proc.next_restart_at {
                        if now >= next_at {
                            to_restart.push(proc.config.clone());
                            proc.next_restart_at = None;
                        }
                    } else {
                        // Immediate restart (should only occur if just loaded without backoff)
                        to_restart.push(proc.config.clone());
                    }
                }
            }

            for (name, proc) in services.iter_mut() {
                if proc.protocol_state() == ServiceState::Running {
                    // --- Watchdog Check ---
                    if let Some(watchdog_sec) = proc.config.watchdog_sec {
                        let mut check_watchdog = true;
                        // Grace period: don't check watchdog until started_at + watchdog_sec has passed
                        if let Some(started) = proc.started_at {
                            if now.duration_since(started)
                                < std::time::Duration::from_secs(watchdog_sec)
                            {
                                check_watchdog = false;
                            }
                        }
                        // Skip watchdog if ReadyMatch is configured but the service isn't ready yet
                        if proc.config.ready_match.is_some() && !proc.ready {
                            check_watchdog = false;
                        }

                        if check_watchdog {
                            let last_ping = proc
                                .last_watchdog_ping
                                .unwrap_or(proc.started_at.unwrap_or(now));
                            if now.duration_since(last_ping)
                                >= std::time::Duration::from_secs(watchdog_sec)
                            {
                                warn!(
                                    service = %name,
                                    timeout_sec = watchdog_sec,
                                    pattern = %proc.config.watchdog_match.as_deref().unwrap_or("active"),
                                    "watchdog_timeout"
                                );
                                let _ = states::transition(
                                    proc,
                                    states::LifecycleEvent::StopRequested {
                                        initiator: states::StopInitiator::Requested,
                                    },
                                );
                                if let Some(pid) = proc.pid {
                                    let _ = process::send_signal(pid, libc::SIGKILL);
                                }
                            }
                        }
                    }

                    // --- Idle Termination Check ---
                    if let Some(idle_sec) = proc.config.idle_termination_sec {
                        let metrics_idle =
                            proc.last_active == Some(0) && proc.last_sess.unwrap_or(0) == 0;
                        let stderr_idle = proc
                            .last_stderr_at
                            .map(|t| {
                                now.duration_since(t) >= std::time::Duration::from_secs(idle_sec)
                            })
                            .unwrap_or(false);

                        if metrics_idle && stderr_idle {
                            if proc.idle_since.is_none() {
                                proc.idle_since = Some(now);
                            }
                            if let Some(idle_start) = proc.idle_since {
                                if now.duration_since(idle_start)
                                    >= std::time::Duration::from_secs(idle_sec)
                                {
                                    info!(
                                        service = %name,
                                        idle_sec,
                                        "idle_termination_triggered"
                                    );
                                    let _ = states::transition(
                                        proc,
                                        states::LifecycleEvent::StopRequested {
                                            initiator: states::StopInitiator::Idle,
                                        },
                                    );
                                    if let Some(pid) = proc.pid {
                                        let _ = process::send_signal(pid, proc.config.kill_signal);
                                    }
                                }
                            }
                        } else {
                            proc.idle_since = None;
                        }
                    }
                }
            }
        }

        for config in to_restart {
            info!(service = %config.name, "restarting_service");
            if let Some(ref rm) = self.resource_manager
                && !rm.can_start(&config)
            {
                warn!(service = %config.name, "insufficient_resources_for_restart");
                let mut s = self.services.lock();
                if let Some(proc) = s.get_mut(&config.name) {
                    proc.state = states::ServiceState::Stopped;
                    proc.next_restart_at = Some(now + std::time::Duration::from_secs(10));
                }
                continue;
            }

            let daemon_uid = unsafe { libc::geteuid() };
            match self
                .start_service_with_config_triggered(config.clone(), None, daemon_uid, "restart")
                .await
            {
                Ok(_) => {
                    let mut s = self.services.lock();
                    if let Some(proc) = s.get_mut(&config.name) {
                        proc.restarts += 1;
                    }
                }
                Err(e) => {
                    error!(service = %config.name, error = %e, "restart_service_failed");
                    let mut s = self.services.lock();
                    if let Some(proc) = s.get_mut(&config.name) {
                        proc.state = states::ServiceState::Stopped;
                        // Increase failure count
                        proc.consecutive_failures += 1;
                        let backoff_secs =
                            calculate_backoff(&proc.config, proc.consecutive_failures);
                        let restart_delay_secs =
                            restart_delay_with_jitter(&config.name, backoff_secs);
                        proc.next_restart_at = Some(
                            std::time::Instant::now()
                                + std::time::Duration::from_secs(restart_delay_secs),
                        );
                    }
                }
            }
        }
    }

    /// Thaw children that should be running after mesh-init itself resumes.

    ///
    /// A cgroup-v2 freezer has no provenance: systemd, a user, and mesh-init
    /// all leave the same `frozen 1` state.  The daemon's lifecycle state is
    /// therefore authoritative.  Services explicitly frozen through
    /// mesh-init are `Frozen` and are intentionally left alone; only a child
    /// still recorded as both current and desired `Running` is repaired.
    /// Apply the idle lifecycle policy (phases 1 and 2c): freeze idle
    /// services after their window, wake frozen services at `X_MESH_WAKE_AT`
    /// timers, and stop frozen idle services after IdleTerminationSec.
    ///
    /// Steps stay ordered so a service never freeze-races a stop. Called by
    /// the scheduler after `check_restarts`.
    async fn apply_idle_policy(self: Arc<Self>) {
        enum IdleStep {
            Freeze(String),
            Wake(String, states::UnfreezeCause),
            Stop(String, states::StopInitiator),
        }

        loop {
            let now = Instant::now();
            let step = {
                let mut steps: Vec<IdleStep> = Vec::new();
                let services = self.services.lock();
                for (name, proc) in services.iter() {
                    match proc.state {
                        states::ServiceState::Frozen { .. } => {
                            let wake_due = proc
                                .wake_at
                                .and_then(crate::process::instant_from_monotonic_us)
                                .is_some_and(|deadline| deadline <= now);
                            let thawable = proc.freeze_reason == Some(FreezeReason::Idle)
                                || proc.freeze_reason == Some(FreezeReason::Pressure);
                            if wake_due && thawable {
                                steps.push(IdleStep::Wake(
                                    name.clone(),
                                    states::UnfreezeCause::Activity,
                                ));
                            }
                            let stop_due = proc
                                .frozen_since()
                                .zip(proc.config.idle_termination_sec)
                                .map(|(since, secs)| since + std::time::Duration::from_secs(secs))
                                .is_some_and(|deadline| deadline <= now);
                            if stop_due {
                                steps.push(IdleStep::Stop(
                                    name.clone(),
                                    states::StopInitiator::Idle,
                                ));
                            }
                        }
                        states::ServiceState::Running => {
                            let freeze_window = proc.config.idle_freeze_sec.unwrap_or(0);
                            let wants_freeze = proc.config.idle_action
                                == crate::config::IdleAction::Freeze
                                && freeze_window > 0
                                && proc.idle_since.is_some_and(|idle_since| {
                                    now.duration_since(idle_since)
                                        >= std::time::Duration::from_secs(freeze_window)
                                });
                            let metrics_idle =
                                proc.last_active == Some(0) && proc.last_sess.unwrap_or(0) == 0;
                            let stderr_idle = proc
                                .last_stderr_at
                                .map(|t| {
                                    now.duration_since(t)
                                        >= std::time::Duration::from_secs(freeze_window)
                                })
                                .unwrap_or(false);
                            // A service with no self-report yet counts idle
                            // only via the legacy stderr metrics.
                            let idle_ok = wants_freeze
                                && (proc.notify_activity.is_some()
                                    || (metrics_idle && stderr_idle));
                            if idle_ok {
                                steps.push(IdleStep::Freeze(name.clone()));
                            }
                        }
                        states::ServiceState::Freezing { .. }
                        | states::ServiceState::Stopping { .. }
                        | states::ServiceState::Starting
                        | states::ServiceState::Stopped => {}
                    }
                }
                steps
            };
            let Some(step) = step.into_iter().next() else {
                return;
            };
            match step {
                IdleStep::Wake(name, cause) => self.thaw_service(&name, cause).await,
                IdleStep::Stop(name, initiator) => {
                    self.stop_service_internal(&name, initiator).await
                }
                IdleStep::Freeze(name) => {
                    let _ = self.freeze_for_idle(&name).await;
                }
            }
        }
    }

    /// Spawn the event-driven pressure policy task (phase 3).
    ///
    /// On each pass the pure `plan` function produces at most one action;
    /// the executor applies it, then sleeps for a cooldown window before
    /// re-evaluating, so an action's effect is observable.
    fn spawn_pressure_policy_task(daemon: Arc<Daemon>) {
        tokio::spawn(async move {
            let policy = crate::pressure::PressurePolicy::default().from_env();
            let mut history = crate::pressure::PressureHistory::default();
            info!("pressure_policy_started");
            loop {
                let now = Instant::now();
                let snapshot = daemon.pressure_snapshot(&policy);
                daemon
                    .run_pressure_policy_pass(&policy, &mut history, &snapshot, now)
                    .await;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }

    /// Execute one pass of the pressure policy and update hysteresis state.
    pub(crate) async fn run_pressure_policy_pass(
        &self,
        policy: &crate::pressure::PressurePolicy,
        history: &mut crate::pressure::PressureHistory,
        snapshot: &crate::pressure::PressureSnapshot,
        now: Instant,
    ) {
        #[cfg(feature = "advanced-hooks")]
        let prev_level_before = history.previous_level;
        let current_level = crate::pressure::classify(snapshot, policy);
        let actions = crate::pressure::plan(snapshot, policy, history, now);
        match actions.into_iter().next() {
            Some(crate::pressure::Action::Noop) => {
                if snapshot.cpu_avg10 >= policy.cpu_freeze_avg10 {
                    if let Some(name) = self.next_cpu_pressure_freeze_candidate()
                        && self.freeze_for_pressure(&name).await.is_ok()
                    {
                        history.last_action = Some("cpu_freeze");
                        history.last_action_at = Some(now);
                        history.level_since = Some(now);
                    }
                } else if let Some(name) = self.next_pressure_thaw_candidate(policy) {
                    // Pressure cleared: thaw pressure-frozen services in
                    // priority order, one per cooldown.
                    self.thaw_service(&name, states::UnfreezeCause::PressureCleared)
                        .await;
                    history.last_action = Some("thaw_pressure");
                    history.last_action_at = Some(now);
                    if self.next_pressure_thaw_candidate(policy).is_none()
                        && history.previous_level != crate::pressure::PressureLevel::None
                    {
                        history.previous_level = crate::pressure::PressureLevel::None;
                        history.level_since = Some(now);
                    }
                } else if history.previous_level != crate::pressure::PressureLevel::None {
                    history.previous_level = crate::pressure::PressureLevel::None;
                    history.level_since = Some(now);
                }
            }
            Some(action) => {
                self.execute_pressure_action(&action).await;
                history.last_action = Some(action.name());
                history.last_action_at = Some(now);
            }
            None => {
                // No memory action this pass; CPU pressure is
                // handled on its own branch (memory not involved).
                if !history.in_cooldown(now, policy) {
                    if snapshot.cpu_avg10 >= policy.cpu_freeze_avg10 {
                        if let Some(name) = self.next_cpu_pressure_freeze_candidate()
                            && self.freeze_for_pressure(&name).await.is_ok()
                        {
                            history.last_action = Some("cpu_freeze");
                            history.last_action_at = Some(now);
                            if history.previous_level == crate::pressure::PressureLevel::None {
                                history.previous_level = crate::pressure::PressureLevel::High;
                                history.level_since = Some(now);
                            }
                        }
                    } else if current_level == crate::pressure::PressureLevel::None
                        && history.level_since.is_none_or(|since| {
                            now.duration_since(since) >= Duration::from_secs(policy.hold_secs)
                        })
                        && let Some(name) = self.next_pressure_thaw_candidate(policy)
                    {
                        self.thaw_service(&name, states::UnfreezeCause::PressureCleared)
                            .await;
                        history.last_action = Some("thaw_pressure");
                        history.last_action_at = Some(now);
                    }
                }
            }
        }
        // Track active level entry for hysteresis; clearing back to None is
        // handled by the Noop branch once all pressure-frozen services thaw.
        if current_level != crate::pressure::PressureLevel::None
            && history.previous_level != current_level
        {
            history.level_since = Some(now);
            history.previous_level = current_level;
        }
        #[cfg(feature = "advanced-hooks")]
        if history.previous_level != prev_level_before
            && self.hooks.has_triggers("pressure.changed")
        {
            let level_label = |lvl: crate::pressure::PressureLevel| match lvl {
                crate::pressure::PressureLevel::None => "none",
                crate::pressure::PressureLevel::Low => "low",
                crate::pressure::PressureLevel::Medium => "medium",
                crate::pressure::PressureLevel::High => "high",
                crate::pressure::PressureLevel::Critical => "critical",
            };
            let mem_avail_mb = snapshot.mem_available / (1024 * 1024);
            let mut fields = std::collections::BTreeMap::new();
            fields.insert(
                "level".into(),
                serde_json::json!(level_label(history.previous_level)),
            );
            fields.insert(
                "previous_level".into(),
                serde_json::json!(level_label(prev_level_before)),
            );
            fields.insert(
                "memory_available_mb".into(),
                serde_json::json!(mem_avail_mb),
            );
            fields.insert(
                "running_services".into(),
                serde_json::json!(snapshot.services.len()),
            );
            fields.insert(
                "cpu_avg10".into(),
                serde_json::json!(snapshot.cpu_avg10.round().clamp(0.0, 100.0) as u32),
            );
            fields.insert(
                "memory_avg10".into(),
                serde_json::json!(snapshot.memory_avg10.round().clamp(0.0, 100.0) as u32),
            );
            let _ = self.hooks.fire("pressure.changed", &fields).await;
        }
    }

    /// Build one full snapshot from cgroup state and PSI files.
    fn pressure_snapshot(
        &self,
        _policy: &crate::pressure::PressurePolicy,
    ) -> crate::pressure::PressureSnapshot {
        let memory = crate::resource::read_memory_pressure();
        let cpu = crate::resource::read_cpu_pressure();
        let mem_total = crate::resource::read_mem_total().unwrap_or(0);
        let mem_available = crate::resource::read_available_memory().unwrap_or(0);

        let services = {
            let locked = self.services.lock();
            locked
                .values()
                .filter(|proc| {
                    matches!(
                        proc.protocol_state(),
                        ServiceState::Running | ServiceState::Frozen
                    )
                })
                .map(|proc| {
                    let idle = proc.notify_activity.is_some_and(|counts| counts.is_idle())
                        || proc.idle_since.is_some();
                    crate::pressure::ServicePressure {
                        name: proc.config.name.clone(),
                        state: proc.state,
                        priority: proc.config.priority,
                        idle,
                        self_reports: proc.notify_activity.is_some(),
                        freeze_reason: proc.freeze_reason,
                        cgroup_path: proc.cgroup_path.clone().unwrap_or_default(),
                        memory_current: proc.cgroup_memory_current().unwrap_or(0),
                        memory_low: proc.config.resources.memory_low.unwrap_or(0),
                        protected: proc.config.evictable == Some(false),
                        freezable: proc.cgroup_path.is_some(),
                    }
                })
                .collect()
        };
        crate::pressure::PressureSnapshot {
            memory_avg10: memory.as_ref().map(|p| p.some_avg10).unwrap_or(0.0),
            memory_avg60: memory.as_ref().map(|p| p.some_avg60).unwrap_or(0.0),
            cpu_avg10: cpu.as_ref().map(|p| p.some_avg10).unwrap_or(0.0),
            mem_total,
            mem_available,
            swap_exists: crate::resource::swap_exists(),
            services,
        }
    }

    /// Priority-ordered candidate to thaw once pressure clears.
    fn next_pressure_thaw_candidate(
        &self,
        _policy: &crate::pressure::PressurePolicy,
    ) -> Option<String> {
        let locked = self.services.lock();
        let mut frozen: Vec<(u32, String)> = locked
            .values()
            .filter(|proc| {
                matches!(proc.state, states::ServiceState::Frozen { .. })
                    && (proc.freeze_reason == Some(FreezeReason::Pressure)
                        || (proc.freeze_reason == Some(FreezeReason::Idle)
                            && proc.config.idle_action != crate::config::IdleAction::Freeze))
            })
            .map(|proc| (proc.config.priority, proc.config.name.clone()))
            .collect();
        frozen.sort_by_key(|(priority, _)| *priority);
        frozen.first().map(|(_, name)| name.clone())
    }

    /// Busy background services that should give up CPU: lowest priority
    /// first, protected services skipped.
    fn next_cpu_pressure_freeze_candidate(&self) -> Option<String> {
        let locked = self.services.lock();
        let mut candidates: Vec<(u32, String)> = locked
            .values()
            .filter(|proc| {
                proc.protocol_state() == ServiceState::Running
                    && proc.freeze_reason.is_none()
                    && proc.config.evictable != Some(false)
                    && proc.cgroup_path.is_some()
            })
            .map(|proc| (proc.config.priority, proc.config.name.clone()))
            .collect();
        candidates.sort_by_key(|(priority, _)| std::cmp::Reverse(*priority));
        candidates.first().map(|(_, name)| name.clone())
    }

    /// Freeze a busy service under CPU pressure without a handshake.
    async fn freeze_for_pressure(&self, name: &str) -> Result<u64> {
        let epoch = {
            let mut services = self.services.lock();
            let Some(proc) = services.get_mut(name) else {
                anyhow::bail!("service '{}' not found", name);
            };
            let epoch = states::next_epoch(proc.freeze_ack);
            states::transition(
                proc,
                states::LifecycleEvent::Freeze {
                    reason: FreezeReason::Pressure,
                    epoch,
                },
            );
            epoch
        };
        let frozen = {
            let mut services = self.services.lock();
            let Some(proc) = services.get_mut(name) else {
                anyhow::bail!("service '{}' not found", name);
            };
            let Some(cg) = proc.cgroup_path.clone() else {
                return Err(anyhow::anyhow!("service '{}' has no cgroup", name));
            };
            match process::freeze_cgroup_confirmed(&cg, CONFIRM_FREEZE_TIMEOUT) {
                Ok(()) => {
                    proc.freeze_ack = Some(epoch);
                    states::transition(proc, states::LifecycleEvent::FrozenConfirmed);
                    true
                }
                Err(_) => {
                    states::transition(proc, states::LifecycleEvent::FreezeCancelled);
                    false
                }
            }
        };
        if frozen {
            info!(service = %name, "service_frozen_pressure");
            Ok(epoch)
        } else {
            Err(anyhow::anyhow!("freeze of {} did not confirm", name))
        }
    }

    /// Phase 3 executor: exactly one action per pass.
    async fn execute_pressure_action(&self, action: &crate::pressure::Action) {
        use crate::pressure::Action as A;
        match action {
            A::Trim { level } => {
                self.trim_services(Self::map_trim_round(*level)).await;
            }
            A::Reclaim { path } => {
                if let Err(error) = crate::cgroup::reclaim_memory(path, 128 << 20) {
                    warn!(path, error = %error, "memory_reclaim_failed");
                }
            }
            A::Freeze { name } => {
                let has_socket = {
                    let services = self.services.lock();
                    services
                        .get(name)
                        .and_then(|proc| lifecycle_socket(&proc.config))
                        .is_some_and(|path| path.exists())
                };
                if has_socket {
                    if let Ok(Some(_)) = self.freeze_for_idle(name).await {
                        let mut services = self.services.lock();
                        if let Some(proc) = services.get_mut(name) {
                            proc.freeze_reason = Some(FreezeReason::Pressure);
                            if let states::ServiceState::Frozen { since, .. } = proc.state {
                                proc.state = states::ServiceState::Frozen {
                                    reason: FreezeReason::Pressure,
                                    since,
                                };
                            }
                        }
                    }
                } else {
                    let _ = self.freeze_for_pressure(name).await;
                }
            }
            A::StopEvict { name } => {
                info!(service = %name, "pressure_stop_evict");
                self.stop_service_internal(name, states::StopInitiator::Evicted)
                    .await;
            }
            A::CgroupKill { path } => {
                if let Err(error) = crate::cgroup::kill_scope(path) {
                    warn!(path, error = %error, "cgroup_kill_failed");
                }
            }
            A::Noop => {}
        }
    }

    /// Map a policy trim round onto the wire protocol level.
    fn map_trim_round(round: crate::pressure::TrimRound) -> mesh::lifecycle::TrimLevel {
        match round {
            crate::pressure::TrimRound::Background => mesh::lifecycle::TrimLevel::Background,
            crate::pressure::TrimRound::Ui => mesh::lifecycle::TrimLevel::Ui,
            crate::pressure::TrimRound::Complete => mesh::lifecycle::TrimLevel::Complete,
        }
    }

    /// `mesh.lifecycle trim {level}` to all running services that expose a
    /// mesh socket; best-effort and fire-and-forget.
    async fn trim_services(&self, level: mesh::lifecycle::TrimLevel) {
        let targets: Vec<AppConfig> = {
            let locked = self.services.lock();
            locked
                .values()
                .filter(|proc| proc.protocol_state() == ServiceState::Running)
                .map(|proc| proc.config.clone())
                .collect()
        };
        let mut tasks = tokio::task::JoinSet::new();
        for config in targets {
            if let Some(socket) = lifecycle_socket(&config) {
                tasks.spawn(async move {
                    mesh::lifecycle::notify(
                        &socket,
                        &mesh::lifecycle::LifecycleEvent {
                            action: mesh::lifecycle::LifecycleAction::Trim { level },
                            cause: mesh::lifecycle::LifecycleCause::Pressure,
                            observed: false,
                        },
                    )
                    .await
                    .is_ok()
                });
            }
        }
        while let Some(result) = tasks.join_next().await {
            match result {
                Ok(_) => {}
                Err(error) => warn!(error = %error, "trim_notification_task_failed"),
            }
        }
    }

    async fn reconcile_unexpected_frozen_services(&self) -> (usize, usize, usize) {
        let candidates: Vec<(String, Option<String>, AppConfig)> = {
            let services = self.services.lock();
            services
                .iter()
                .filter_map(|(name, proc)| {
                    (proc.protocol_state() == ServiceState::Running
                        && proc.target_state == states::ServiceState::Running)
                        .then(|| (name.clone(), proc.cgroup_path.clone(), proc.config.clone()))
                })
                .collect()
        };

        let checked = candidates.len();
        let mut reconciled = 0;
        let mut failed = 0;
        let mut notifications = tokio::task::JoinSet::new();
        for (name, cgroup_path, config) in candidates {
            match cgroup_path
                .as_deref()
                .map(crate::cgroup::cgroup_is_frozen)
                .transpose()
            {
                Ok(Some(true)) => match crate::cgroup::freeze_cgroup(
                    cgroup_path.as_deref().expect("checked cgroup path"),
                    false,
                ) {
                    Ok(()) => {
                        reconciled += 1;
                        info!(
                            service = %name,
                            path = %cgroup_path.as_deref().unwrap_or_default(),
                            "unexpected_frozen_service_reconciled"
                        );
                    }
                    Err(error) => {
                        failed += 1;
                        warn!(
                            service = %name,
                            path = %cgroup_path.as_deref().unwrap_or_default(),
                            error = %error,
                            "unexpected_frozen_service_unfreeze_failed"
                        );
                    }
                },
                Ok(Some(false) | None) => {}
                Err(error) => {
                    failed += 1;
                    debug!(
                        service = %name,
                        path = %cgroup_path.as_deref().unwrap_or_default(),
                        error = %error,
                        "service_cgroup_freeze_state_unavailable"
                    );
                }
            }
            // A reconcile request is also the platform-neutral resume event.
            // Notify every service that should be running, including services
            // whose cgroup was already thawed correctly by the host.
            notifications.spawn(async move {
                // Preserve event order per service while allowing different
                // services to be notified concurrently.
                let mut notification_failures = 0;
                if !notify_lifecycle(
                    &config,
                    mesh::lifecycle::LifecycleEvent {
                        action: mesh::lifecycle::LifecycleAction::Freeze,
                        cause: mesh::lifecycle::LifecycleCause::External,
                        observed: true,
                    },
                )
                .await
                {
                    notification_failures += 1;
                }
                if !notify_lifecycle(
                    &config,
                    mesh::lifecycle::LifecycleEvent {
                        action: mesh::lifecycle::LifecycleAction::Unfreeze,
                        cause: mesh::lifecycle::LifecycleCause::External,
                        observed: false,
                    },
                )
                .await
                {
                    notification_failures += 1;
                }
                notification_failures
            });
        }
        while let Some(result) = notifications.join_next().await {
            match result {
                Ok(notification_failures) => failed += notification_failures,
                Err(error) => {
                    // A task represents both ordered notifications.
                    failed += 2;
                    warn!(error = %error, "service_lifecycle_notification_task_failed");
                }
            }
        }
        (checked, reconciled, failed)
    }

    async fn handle_reconcile(&self, peer_uid: u32) -> Response {
        if let Err(response) = require_admin_or_root(peer_uid) {
            return response;
        }
        let (checked, reconciled, failed) = self.reconcile_unexpected_frozen_services().await;
        Response::ok_with_data(serde_json::json!({
            "checked": checked,
            "reconciled": reconciled,
            "failed": failed,
        }))
    }

    /// Start a service by name using the pre-loaded config.
    async fn start_service_internal(&self, name: &str, trigger: &str) -> Result<u32> {
        let config = self
            .configs
            .lock()
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no config for '{}'", name))?;

        let daemon_uid = unsafe { libc::geteuid() };
        self.start_service_with_config_triggered(config, None, daemon_uid, trigger)
            .await
    }

    /// The single entry point for making a service run (phase 1).
    ///
    /// Used by activation, hybrid forwarding, start requests and ssh-mesh
    /// on-demand starts. Semantics per lifecycle state:
    ///
    /// - `Stopped` → spawn a new child, taking `config` when provided.
    /// - `Frozen` → thaw; the live child keeps serving.
    /// - `Freezing` → cancel the pending freeze; the freeze never happened.
    /// - `Stopping` → report queued; the restart loop spawns after exit.
    /// - `Starting`/`Running` → no-op; return the current pid.
    ///
    /// `passed_fd` is only consumed when a fresh spawn actually happens.
    pub async fn ensure_running(
        &self,
        name: &str,
        config: Option<AppConfig>,
        passed_fd: Option<crate::process::ActivationFd>,
    ) -> Result<EnsureRunningOutcome> {
        let daemon_uid = unsafe { libc::geteuid() };
        self.ensure_running_triggered(name, config, passed_fd, daemon_uid, "activation")
            .await
    }

    pub(crate) async fn ensure_running_triggered(
        &self,
        name: &str,
        config: Option<AppConfig>,
        passed_fd: Option<crate::process::ActivationFd>,
        fallback_uid: u32,
        trigger: &str,
    ) -> Result<EnsureRunningOutcome> {
        loop {
            let (state, pid) = {
                let services = self.services.lock();
                match services.get(name) {
                    Some(proc) => (Some(proc.state), proc.pid),
                    None => (None, None),
                }
            };
            match state {
                None | Some(states::ServiceState::Stopped) => {
                    let config = match config.clone() {
                        Some(config) => config,
                        None => self
                            .configs
                            .lock()
                            .get(name)
                            .cloned()
                            .ok_or_else(|| anyhow::anyhow!("no config for '{}'", name))?,
                    };
                    return self
                        .start_service_with_config_triggered(
                            config,
                            passed_fd,
                            fallback_uid,
                            trigger,
                        )
                        .await
                        .map(EnsureRunningOutcome::Started);
                }
                Some(states::ServiceState::Frozen { .. }) => {
                    let mut hook_config = {
                        let services = self.services.lock();
                        let Some(proc) = services.get(name) else {
                            continue;
                        };
                        if !matches!(proc.state, states::ServiceState::Frozen { .. }) {
                            continue;
                        }
                        if proc.explicit_freeze {
                            return Ok(EnsureRunningOutcome::ThawedRefused);
                        }
                        proc.config.clone()
                    };
                    self.run_pre_start_hook(&mut hook_config, fallback_uid, trigger)
                        .await
                        .map_err(|reason| anyhow::anyhow!("{reason}"))?;

                    let mut services = self.services.lock();
                    let Some(proc) = services.get_mut(name) else {
                        continue;
                    };
                    if !matches!(proc.state, states::ServiceState::Frozen { .. }) {
                        continue;
                    }
                    let effects = states::transition(
                        proc,
                        states::LifecycleEvent::Unfreeze {
                            cause: states::UnfreezeCause::Activity,
                        },
                    );
                    if let Some(cg) = proc.cgroup_path.clone() {
                        for effect in &effects {
                            if matches!(effect, states::Effect::UnfreezeCgroup) {
                                process::unfreeze_cgroup(&cg)?;
                            }
                        }
                    }
                    if !effects.is_empty() {
                        self.wake_scheduler();
                        return Ok(EnsureRunningOutcome::Thawed { pid: proc.pid });
                    }
                    // An explicit user freeze keeps it frozen; report it.
                    return Ok(EnsureRunningOutcome::ThawedRefused);
                }
                Some(states::ServiceState::Freezing { .. }) => {
                    let mut hook_config = {
                        let services = self.services.lock();
                        let Some(proc) = services.get(name) else {
                            continue;
                        };
                        if !matches!(proc.state, states::ServiceState::Freezing { .. }) {
                            continue;
                        }
                        proc.config.clone()
                    };
                    self.run_pre_start_hook(&mut hook_config, fallback_uid, trigger)
                        .await
                        .map_err(|reason| anyhow::anyhow!("{reason}"))?;

                    let mut services = self.services.lock();
                    let Some(proc) = services.get_mut(name) else {
                        continue;
                    };
                    if !matches!(proc.state, states::ServiceState::Freezing { .. }) {
                        continue;
                    }
                    states::transition(proc, states::LifecycleEvent::FreezeCancelled);
                    self.wake_scheduler();
                    return Ok(EnsureRunningOutcome::FreezeCancelled);
                }
                Some(states::ServiceState::Stopping { .. }) => {
                    return Ok(EnsureRunningOutcome::QueuedWhileStopping);
                }
                Some(states::ServiceState::Starting) | Some(states::ServiceState::Running) => {
                    if pid.is_some() {
                        return Ok(EnsureRunningOutcome::AlreadyRunning { pid });
                    }
                    // Starting without a pid: spawn registration is midway;
                    // wait briefly for it to resolve.
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    continue;
                }
            }
        }
    }

    /// Start a service from a config, enforcing `service.pre_start` hooks.
    pub async fn start_service_with_config(
        &self,
        config: AppConfig,
        passed_fd: Option<crate::process::ActivationFd>,
    ) -> Result<u32> {
        let daemon_uid = unsafe { libc::geteuid() };
        self.start_service_with_config_triggered(config, passed_fd, daemon_uid, "internal")
            .await
    }

    pub(crate) async fn start_service_with_config_triggered(
        &self,
        config: AppConfig,
        passed_fd: Option<crate::process::ActivationFd>,
        fallback_uid: u32,
        trigger: &str,
    ) -> Result<u32> {
        self.start_configured(config, passed_fd, fallback_uid, trigger, None, None)
            .await
    }

    pub(crate) async fn start_configured(
        &self,
        mut config: AppConfig,
        passed_fd: Option<crate::process::ActivationFd>,
        fallback_uid: u32,
        trigger: &str,
        source: Option<crate::activation::ManagedSource<'_>>,
        mut job: Option<mesh::jobs::scheduler::Run>,
    ) -> Result<u32> {
        if let Some(run) = &mut job {
            config.env.insert(
                "MESH_JOB_WORK_ITEMS".into(),
                run.work
                    .iter()
                    .map(|i| i.id.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
            );
            config.env.insert(
                "MESH_JOB_WORK_JSON".into(),
                serde_json::to_string(&run.work)?,
            );
            run.work.clear();
        }
        if (config.activation_mode == config::ServiceActivationMode::Managed) != source.is_some() {
            anyhow::bail!("managed templates require start_terminal");
        }
        if *self.draining.read().await {
            anyhow::bail!("supervisor is shutting down");
        }
        if self
            .reloading_services
            .lock()
            .iter()
            .any(|name| name == &config.name || source.is_some_and(|s| name == &s.config().name))
        {
            anyhow::bail!("service '{}' is being reloaded", config.name);
        }

        let name = config.name.clone();
        {
            let services = self.services.lock();
            if let Some(proc) = services.get(&name) {
                if (source.is_some() || job.is_some())
                    && proc.state != states::ServiceState::Stopped
                {
                    anyhow::bail!("managed instance '{name}' already active");
                }
                if proc.state == states::ServiceState::Starting && proc.pid.is_none() {
                    return Err(anyhow::anyhow!(
                        "service '{}' is already starting (double-spawn prevented)",
                        name
                    ));
                }
                if proc.protocol_state() == ServiceState::Running
                    && let Some(pid) = proc.pid
                {
                    return Ok(pid);
                }
            }
        }

        if let Err(reason) = self
            .run_pre_start_hook(&mut config, fallback_uid, trigger)
            .await
        {
            anyhow::bail!("{reason}");
        }

        // Finish registering any in-flight child before shutdown snapshots
        // the service list. Hooks may call back into the daemon; keep them outside.
        let draining = self.draining.read().await;
        if *draining {
            anyhow::bail!("supervisor is shutting down");
        }

        // Hooks may call back into mesh-init. Only serialize the final
        // admission through registration, never the hooks themselves.
        let registration = if let Some(source) = source {
            let admission = self.managed_registration.lock().await;
            let reload = self
                .reload_lock
                .try_lock()
                .map_err(|_| anyhow::anyhow!("configuration reload in progress"))?;
            {
                let configs = self.configs.lock();
                let template = source.config();
                let current = match source {
                    crate::activation::ManagedSource::Job(_) => {
                        !configs.contains_key(&template.name)
                            && config.uid == template.uid
                            && config.gid == template.gid
                            && config.env.get("HOME") == template.env.get("HOME")
                    }
                    crate::activation::ManagedSource::Template(_) => {
                        configs.get(&template.name) == Some(template)
                    }
                    crate::activation::ManagedSource::Compartment(_, _) => {
                        !configs.contains_key(&template.name)
                            && !configs
                                .values()
                                .any(|c| crate::compartment::uses_id(c, config.uid.unwrap()))
                            && config.env.get("HOME") == template.env.get("HOME")
                    }
                };
                if !current || configs.contains_key(&name) {
                    anyhow::bail!("managed template changed during activation");
                }
            }
            if self
                .resource_manager
                .as_ref()
                .is_some_and(|rm| !rm.can_start(&config))
            {
                return Err(MemoryPressure.into());
            }
            if let crate::activation::ManagedSource::Compartment(template, _) = source {
                crate::compartment::commit(template)?;
            }
            Some((admission, reload))
        } else {
            None
        };

        // Keep socket-activated Accept=false services working on manual starts,
        // crash restarts, and internal restarts by attaching their registered
        // listener FDs whenever the caller did not supply an activation FD set.
        let passed_fd = passed_fd.or_else(|| {
            let fds = crate::activation::service_listener_fds(&name);
            (!fds.is_empty()).then_some(crate::process::ActivationFd::Listen(fds))
        });

        // Phase 2b: bind the per-service notify channel and publish
        // NOTIFY_SOCKET into the child environment. A "none" value disables
        // the channel deliberately.
        let notify_env = config.env.get("NOTIFY_SOCKET").cloned();
        if notify_env.as_deref() != Some("none") {
            if let Err(error) = self.start_notify_receiver(&name) {
                warn!(
                    service = %name,
                    error = %error,
                    "notify_receiver_bind_failed"
                );
            } else {
                crate::notify::apply_notify_env(&name, &mut config.env);
            }
        } else {
            // Explicitly disabled; keep whatever the caller asked for.
            config
                .env
                .insert("NOTIFY_SOCKET".to_string(), "none".to_string());
        }

        run_service_commands(
            &config,
            &config.exec_start_pre,
            "ExecStartPre",
            config.timeout_start_sec,
        )?;

        // Root-managed activations must not silently run outside their limits.
        let require_scope = config.activation_mode == crate::config::ServiceActivationMode::Managed
            && unsafe { libc::geteuid() } == 0;
        // Create cgroup
        let scope = if require_scope {
            crate::cgroup::create_exclusive_scope(&name).map(Some)
        } else if source.is_some() {
            // An unprivileged supervisor never touches the host's mesh.slice.
            Ok(None)
        } else {
            crate::cgroup::create_cgroup(&name).map(Some)
        };
        let cgroup_path = match scope {
            Ok(None) => None,
            Ok(Some(path)) => {
                // Set limits
                if let Err(e) = crate::cgroup::set_limits(&path, &config.resources) {
                    if require_scope {
                        let _ = crate::cgroup::remove_cgroup(&path);
                        return Err(e.into());
                    }
                    warn!(service = %name, error = %e, "set_cgroup_limits_failed");
                }
                Some(path)
            }
            Err(e) if require_scope => return Err(e.into()),
            Err(e) => {
                warn!(
                    service = %name,
                    error = %e,
                    "create_cgroup_failed"
                );
                None
            }
        };

        let cg = cgroup_path.as_deref().unwrap_or("/sys/fs/cgroup");

        // B9: Guard against double-spawn. If another caller (e.g. check_restarts)
        // already transitioned this service to `Starting`, refuse to spawn again
        // to avoid two processes for the same service.
        {
            let mut services = self.services.lock();
            if let Some(proc) = services.get(&name) {
                if job.is_some() && proc.state != states::ServiceState::Stopped {
                    anyhow::bail!("job service already active");
                }
                if proc.state == states::ServiceState::Starting && proc.pid.is_none() {
                    return Err(anyhow::anyhow!(
                        "service '{}' is already starting (double-spawn prevented)",
                        name
                    ));
                }
                if proc.protocol_state() == ServiceState::Running && proc.pid.is_some() {
                    // Already running; let the caller decide via handle_start's
                    // restart logic. Return the existing pid.
                    if let Some(pid) = proc.pid {
                        return Ok(pid);
                    }
                }
            }
            // B5: Register the service in `Starting` state BEFORE spawning, so
            // that the SIGCHLD reaper can match a fast-exiting child's PID. If the
            // child exits before we insert, the exit event is lost and the daemon
            // believes a dead service is Running.
            if let Some(proc) = services.get_mut(&name) {
                states::transition(proc, states::LifecycleEvent::StartRequested);
                proc.target_state = states::ServiceState::Running;
                proc.pid = None;
                proc.network_pid = None;
                proc.netns_fd = None;
                proc.userns_fd = None;
                proc.namespace_pid = None;
                proc.mesh_tun_attached = false;
            } else {
                let mut proc = ManagedProcess::new(config.clone());
                states::transition(&mut proc, states::LifecycleEvent::StartRequested);
                proc.target_state = states::ServiceState::Running;
                services.insert(name.clone(), proc);
            }
        }

        // Spawn process
        let (pid, stderr) = match process::spawn_process(&config, cg, passed_fd) {
            Ok(pair) => pair,
            Err(e) => {
                // Spawn failed: mark the service Stopped so it can be restarted.
                if require_scope {
                    let _ = crate::cgroup::remove_cgroup(cg);
                }
                let mut services = self.services.lock();
                if let Some(proc) = services.get_mut(&name) {
                    states::transition(proc, states::LifecycleEvent::SpawnFailed);
                    proc.pid = None;
                    if !should_restart_for_policy(proc.config.restart, -1) {
                        proc.target_state = states::ServiceState::Stopped;
                    }
                }
                return Err(e.into());
            }
        };

        let network_sidecar = match crate::network::start_network_sidecar(&config, pid, cg) {
            Ok(sidecar) => sidecar,
            Err(error) => {
                let _ = process::send_signal(pid, libc::SIGTERM);
                let mut services = self.services.lock();
                if let Some(proc) = services.get_mut(&name) {
                    states::transition(proc, states::LifecycleEvent::SpawnFailed);
                    proc.pid = None;
                    proc.network_pid = None;
                    proc.netns_fd = None;
                    proc.userns_fd = None;
                    proc.namespace_pid = None;
                    proc.mesh_tun_attached = false;
                    if !should_restart_for_policy(proc.config.restart, -1) {
                        proc.target_state = states::ServiceState::Stopped;
                    }
                }
                return Err(error);
            }
        };

        // Update service state to Running before registering with the reaper so a
        // fast-exiting child cannot slip past `services` before `proc.pid` is visible.
        let early_exit = {
            let mut services = self.services.lock();
            if let Some(proc) = services.get_mut(&name) {
                states::transition(proc, states::LifecycleEvent::Spawned);
                proc.target_state = states::ServiceState::Running;
                proc.pid = Some(pid);
                proc.job = job;
                proc.network_pid = network_sidecar.as_ref().map(|sidecar| sidecar.pid);
                proc.started_at = Some(std::time::Instant::now());
                proc.cgroup_path = cgroup_path;
                proc.compartment_owner = match source {
                    Some(crate::activation::ManagedSource::Compartment(_, peer)) => Some(peer),
                    _ => None,
                };
                proc.config = config.clone();
                proc.ready = config.ready_match.is_none();
                proc.last_watchdog_ping = None;
                proc.last_stderr_at = None;
                proc.last_active = None;
                proc.last_sess = None;
                proc.notify_activity = None;
                proc.idle_since = None;
                // A10: open a pidfd for PID-safe signaling. On failure
                // (extremely unlikely after spawn succeeded), leave pidfd
                // None; send_signal_pidfd will fall back to kill(2).
                match process::open_pidfd(pid) {
                    Ok(fd) => proc.pidfd = Some(fd),
                    Err(e) => warn!(
                        pid,
                        error = %e,
                        "open_pidfd_failed_using_kill"
                    ),
                }
            }
            let early = self.early_exits.lock().remove(&pid);
            let any_starting = services
                .values()
                .any(|p| p.state == states::ServiceState::Starting && p.pid.is_none());
            if !any_starting {
                self.early_exits.lock().clear();
            }
            early
        };
        if let Some(exit_code) = early_exit {
            if let Some(sidecar) = &network_sidecar
                && let Some(ref tracked) = *self.tracked_child_pids.lock()
            {
                tracked.lock().insert(sidecar.pid);
            }
            self.handle_child_exit(pid, exit_code);
        } else if let Some(ref tracked) = *self.tracked_child_pids.lock() {
            {
                let mut guard = tracked.lock();
                guard.insert(pid);
                if let Some(sidecar) = &network_sidecar {
                    guard.insert(sidecar.pid);
                }
            }
            if !process::is_reap_all() {
                let mut status = 0;
                let reaped =
                    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
                if reaped == pid as libc::pid_t {
                    tracked.lock().remove(&pid);
                    self.handle_child_exit(pid, process::exit_code_from_status(status));
                }
            }
        }
        drop(registration);
        drop(draining);
        info!(service = %name, pid, "service_started");
        self.wake_scheduler();

        if let Some(stderr_pipe) = stderr {
            let services_clone = self.services.clone();
            spawn_stderr_reader(
                name.clone(),
                stderr_pipe,
                services_clone,
                self.scheduler_tx.clone(),
            );
        }

        if let Err(error) = run_service_commands(
            &config,
            &config.exec_start_post,
            "ExecStartPost",
            config.timeout_start_sec,
        ) {
            let _ = process::send_signal(pid, config.kill_signal);
            return Err(error);
        }

        self.fire_post_start_hook(&name, pid, trigger).await;

        Ok(pid)
    }

    /// Configure whether this daemon is running as VM PID 1 without `pivot` support.
    pub fn set_vm_mode(&self, enabled: bool) {
        self.vm_mode
            .store(enabled, std::sync::atomic::Ordering::Release);
    }

    /// Return whether this daemon is running in VM PID 1 mode.
    pub fn is_vm_mode(&self) -> bool {
        self.vm_mode.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Set the original invocation argv used as the default for self re-exec.
    pub fn set_self_argv(&self, argv: Vec<String>) {
        *self.self_argv.lock() = argv;
    }

    /// Return whether an in-place `execve` has been scheduled.
    pub fn has_exec_target(&self) -> bool {
        self.exec_target.lock().is_some()
    }

    /// Take the scheduled in-place `execve` plan, if any.
    pub fn take_exec_target(&self) -> Option<crate::exec::ExecPlan> {
        self.exec_target.lock().take()
    }

    /// Validate and schedule an in-place `execve` (and optional root switch).
    pub fn schedule_exec(
        &self,
        req: crate::exec::ExecRequest,
        peer_uid: u32,
    ) -> Result<(Response, bool), Response> {
        require_exec_authorized(peer_uid)?;
        if self.is_vm_mode() {
            return Err(Response::err("pivot is not supported in VM mode"));
        }
        if *self.shutdown_tx.borrow() || self.exec_target.lock().is_some() {
            return Err(Response::err("daemon is already shutting down or pivoting"));
        }
        let self_argv = self.self_argv.lock().clone();
        let plan = crate::exec::build_exec_plan(req, &self_argv)
            .map_err(|err| Response::err(format!("pivot invalid: {err:#}")))?;

        let mut data = serde_json::json!({
            "command": plan.command,
            "args": plan.args,
            "pid": std::process::id(),
            "stop_services": plan.stop_services,
        });
        if let Some(root) = &plan.root
            && let Some(obj) = data.as_object_mut()
        {
            obj.insert(
                "root".to_string(),
                serde_json::Value::String(root.new_root.to_string_lossy().into_owned()),
            );
            obj.insert(
                "root_mode".to_string(),
                serde_json::Value::String(root.mode.as_str().to_string()),
            );
            obj.insert(
                "move_mounts".to_string(),
                serde_json::Value::Bool(root.move_mounts),
            );
            if let Some(old_root) = &root.old_root_rel {
                obj.insert(
                    "old_root".to_string(),
                    serde_json::Value::String(old_root.clone()),
                );
            }
        }
        let stop_services = plan.stop_services;

        {
            let mut slot = self.exec_target.lock();
            if *self.shutdown_tx.borrow() || slot.is_some() {
                return Err(Response::err("daemon is already shutting down or pivoting"));
            }
            *slot = Some(plan);
        }

        info!(stop_services, "pivot_scheduled");
        Ok((Response::ok_with_data(data), stop_services))
    }

    /// Gracefully shut down all services.
    pub async fn shutdown(&self) {
        self.shutdown_internal(true).await;
    }

    /// Tear down the control plane and optionally stop managed services before `execve`.
    pub async fn prepare_for_exec(&self, stop_services: bool) {
        self.shutdown_internal(stop_services).await;
    }

    async fn shutdown_internal(&self, stop_services: bool) {
        *self.draining.write().await = true;
        info!(stop_services, "shutting_down_daemon");
        self.tty_watchers.lock().await.shutdown().await;
        if stop_services {
            let names: Vec<_> = self.configs.lock().keys().cloned().collect();
            self.activation_listeners.lock().await.pause(&names).await;

            // The reaper and scheduler remain live throughout the stop timeouts.
            // A Restart=always child must not be respawned by the old supervisor.
            let names: Vec<String> = {
                let mut services = self.services.lock();
                for service in services.values_mut() {
                    service.target_state = states::ServiceState::Stopped;
                    service.next_restart_at = None;
                }
                services.keys().cloned().collect()
            };

            for name in names {
                let (
                    pid,
                    network_pid,
                    cgroup_path,
                    kill_signal,
                    timeout_stop,
                    send_sigkill,
                    pidfd,
                    was_frozen,
                ) = {
                    let mut services = self.services.lock();
                    match services.get_mut(&name) {
                        Some(p) => {
                            let was_frozen = matches!(
                                p.state,
                                states::ServiceState::Frozen { .. }
                                    | states::ServiceState::Freezing { .. }
                            );
                            let live_pid = if p.state.is_alive() { p.pid } else { None };
                            (
                                live_pid,
                                p.network_pid,
                                p.cgroup_path.clone(),
                                p.config.kill_signal,
                                p.config.timeout_stop_sec,
                                p.config.send_sigkill,
                                p.pidfd.take(),
                                was_frozen,
                            )
                        }
                        None => continue,
                    }
                };

                if was_frozen && let Some(ref cg) = cgroup_path {
                    let _ = process::unfreeze_cgroup(cg);
                }

                if let Some(pid) = pid {
                    debug!(service = %name, pid, "stopping_service");
                    let _ = process::stop_process(
                        pid,
                        pidfd.as_ref(),
                        Some(kill_signal),
                        timeout_stop,
                        send_sigkill,
                    )
                    .await;
                }
                if send_sigkill && let Some(ref cg) = cgroup_path {
                    let _ = crate::cgroup::kill_scope(cg);
                }

                if let Some(pid) = network_pid {
                    debug!(service = %name, pid, "stopping_network_sidecar");
                    let _ = process::send_signal(pid, libc::SIGTERM);
                }

                // Clean up cgroup
                if let Some(ref cg) = cgroup_path {
                    let _ = crate::cgroup::remove_cgroup(cg);
                }
            }

            let _ = crate::cgroup::remove_cgroup("/sys/fs/cgroup/mesh.slice");
        }

        self.activation_listeners
            .lock()
            .await
            .close_all(stop_services)
            .await;

        let receivers: Vec<_> = self
            .notify_receivers
            .lock()
            .drain()
            .map(|(_, handle)| handle)
            .collect();
        for mut handle in receivers {
            handle.stop();
        }

        let _ = self.observer.stop();

        // Clean up control socket
        let _ = std::fs::remove_file(crate::server::seqpacket_socket_path(
            &self.config.socket_path,
        ));
        let _ = self.shutdown_tx.send(true);
        info!("daemon_shutdown_complete");
    }
}

fn lifecycle_socket(config: &AppConfig) -> Option<std::path::PathBuf> {
    match config
        .mesh
        .as_ref()
        .and_then(|mesh| mesh.address.as_deref())
    {
        Some(address) if address.starts_with("unix://") => {
            Some(std::path::PathBuf::from(&address[7..]))
        }
        Some(address) if address.starts_with('/') => Some(std::path::PathBuf::from(address)),
        Some(address) => {
            debug!(
                service = %config.name,
                address,
                "lifecycle_notification_non_unix_endpoint_unsupported"
            );
            None
        }
        None => Some(
            mesh::paths::AppPaths::for_app(&config.name)
                .mesh_socket()
                .clone(),
        ),
    }
}

async fn notify_lifecycle(config: &AppConfig, event: mesh::lifecycle::LifecycleEvent) -> bool {
    let Some(socket) = lifecycle_socket(config) else {
        return false;
    };
    if let Err(error) = mesh::lifecycle::notify(&socket, &event).await {
        debug!(
            service = %config.name,
            path = %socket.display(),
            action = ?event.action,
            cause = ?event.cause,
            error = %error,
            "service_lifecycle_notification_failed"
        );
        return false;
    }
    true
}

fn restart_delay_with_jitter(service_name: &str, base_secs: u64) -> u64 {
    if base_secs <= 1 {
        return base_secs;
    }

    let jitter_window = (base_secs / 10).clamp(1, 30);
    let mut hasher = DefaultHasher::new();
    service_name.hash(&mut hasher);
    base_secs.saturating_add(hasher.finish() % (jitter_window + 1))
}

fn calculate_backoff(config: &AppConfig, consecutive_failures: u32) -> u64 {
    if consecutive_failures == 0 {
        return 0;
    }
    let initial = config.backoff.initial_secs.max(config.restart_sec);
    let mut backoff_secs = match config.backoff.policy {
        crate::config::BackoffPolicy::Linear => initial.saturating_mul(consecutive_failures as u64),
        crate::config::BackoffPolicy::Exponential => {
            let multiplier = 1_u64
                .checked_shl(consecutive_failures - 1)
                .unwrap_or(u64::MAX);
            initial.saturating_mul(multiplier)
        }
    };

    if config.backoff.max_retries.is_none() {
        backoff_secs = backoff_secs.min(24 * 3600);
    }
    backoff_secs
}

fn spawn_stderr_reader(
    name: String,
    stderr: std::process::ChildStderr,
    services: Arc<Mutex<HashMap<String, ManagedProcess>>>,
    scheduler_tx: tokio::sync::watch::Sender<u64>,
) {
    std::thread::spawn(move || {
        use std::io::BufRead;
        let reader = std::io::BufReader::new(stderr);
        for line_result in reader.lines() {
            let line = match line_result {
                Ok(l) => l,
                Err(_) => break,
            };

            // 1. Forward the line to mesh-init's own stderr
            eprintln!("{}: {}", name, line);

            if line.trim().is_empty() {
                continue;
            }

            let now = std::time::Instant::now();
            let mut services_guard = services.lock();
            let Some(proc) = services_guard.get_mut(&name) else {
                break;
            };

            proc.last_stderr_at = Some(now);

            // Only wake the scheduler for state that moves a deadline earlier
            // or creates one. `last_stderr_at` alone pushes idle deadlines
            // later, which the scheduler reconciles on its next scheduled
            // wake, so chatty output does not spin the scheduler per line.
            let mut wake = false;

            // 3. Detect format
            let is_json = line.trim_start().starts_with('{');

            // 4. Check ReadyMatch
            if let Some(ref ready_match) = proc.config.ready_match {
                if !proc.ready && line.contains(ready_match) {
                    proc.ready = true;
                    wake = true;
                    info!(service = %name, pattern = %ready_match, "service_ready");
                }
            }

            // 5. Check WatchdogMatch
            if let Some(ref watchdog_match) = proc.config.watchdog_match {
                if line.contains(watchdog_match) {
                    proc.last_watchdog_ping = Some(now);
                    wake = true;
                }
            }

            // 6. Extract metrics
            let mut active = None;
            let mut sess = None;
            if is_json {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    if let Some(obj) = v.as_object() {
                        if let Some(a) = obj.get("active").and_then(|a| a.as_u64()) {
                            active = Some(a);
                        }
                        if let Some(s) = obj.get("sess").and_then(|s| s.as_u64()) {
                            sess = Some(s);
                        }
                    }
                }
            } else {
                // logfmt-like token scanning (active=N sess=N)
                // Find active=N
                if let Some(pos) = line.find("active=") {
                    let s = &line[pos + 7..];
                    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if !digits.is_empty() {
                        if let Ok(val) = digits.parse::<u64>() {
                            active = Some(val);
                        }
                    }
                }
                // Find sess=N
                if let Some(pos) = line.find("sess=") {
                    let s = &line[pos + 5..];
                    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if !digits.is_empty() {
                        if let Ok(val) = digits.parse::<u64>() {
                            sess = Some(val);
                        }
                    }
                }
            }

            if active.is_some() {
                wake |= proc.last_active != active;
                proc.last_active = active;
            }
            if sess.is_some() {
                wake |= proc.last_sess != sess;
                proc.last_sess = sess;
            }
            drop(services_guard);
            if wake {
                scheduler_tx.send_modify(|revision| {
                    *revision = revision.wrapping_add(1);
                });
            }
        }
    });
}

// ============================================================================
// Tests
// ============================================================================

/// Serializes the unit tests that bind loopback TCP ports. `port()`
/// reserves an ephemeral port by binding and immediately dropping the
/// listener, so while one test's daemon rebinds that port a concurrently
/// running test can claim the same number and satisfy (or defeat) its
/// connect assertions. Cross-test-binary races do not apply because
/// `cargo test` runs one test binary at a time.
#[cfg(test)]
static NETWORK_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;

    fn env_lock() -> &'static std::sync::Mutex<()> {
        crate::env_lock()
    }

    /// Create a fake cgroup tree that flips to `frozen 1` one millisecond
    /// after `cgroup.freeze=1` is written, like the kernel would.
    fn fake_cgroup(root: &std::path::Path, name: &str) -> String {
        let cg = root.join(format!("{name}.scope"));
        std::fs::create_dir_all(&cg).unwrap();
        std::fs::write(cg.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        std::fs::write(cg.join("cgroup.freeze"), "0").unwrap();
        let freeze_file = cg.join("cgroup.freeze");
        let events_file = cg.join("cgroup.events");
        std::thread::spawn(move || {
            let mut last = String::new();
            loop {
                let current = std::fs::read_to_string(&freeze_file).unwrap_or_default();
                if current.trim() == "1" && last != "1" {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    std::fs::write(&events_file, "populated 1\nfrozen 1\n").unwrap();
                    return;
                }
                last = current;
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        cg.display().to_string()
    }

    fn idle_service(
        name: &str,
        cgroup_path: String,
        socket: Option<std::path::PathBuf>,
    ) -> ManagedProcess {
        let mut proc = ManagedProcess::new(AppConfig {
            name: name.to_string(),
            command: "/bin/true".to_string(),
            mesh: socket.map(|path| mesh::config::MeshSection {
                address: Some(format!("unix://{}", path.display())),
                ..Default::default()
            }),
            ..Default::default()
        });
        proc.state = states::ServiceState::Running;
        proc.target_state = states::ServiceState::Running;
        proc.pid = Some(12345);
        proc.cgroup_path = Some(cgroup_path);
        proc
    }

    #[tokio::test]
    async fn stopping_managed_descendants_keep_an_escalation_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "unused".into(),
        });
        let kill = dir.path().join("cgroup.kill");
        std::fs::write(&kill, "0").unwrap();
        let mut proc = idle_service("worker@1", dir.path().display().to_string(), None);
        proc.config.activation_mode = config::ServiceActivationMode::Managed;
        proc.pid = None;
        proc.state = states::ServiceState::Stopping {
            since: Instant::now() - Duration::from_secs(10),
        };
        proc.target_state = states::ServiceState::Stopped;
        daemon.services.lock().insert("worker@1".into(), proc);
        assert!(daemon.next_service_deadline().unwrap() <= Instant::now());
        daemon.check_restarts().await;
        assert_eq!(std::fs::read_to_string(kill).unwrap(), "1");
        assert!(daemon.next_service_deadline().unwrap() > Instant::now());
    }

    #[tokio::test]
    async fn managed_descendants_remain_accounted_and_controllable() {
        let dir = tempfile::tempdir().unwrap();
        let name = "worker@1";
        let cg = fake_cgroup(dir.path(), name);
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "unused".into(),
        });
        let mut proc = idle_service(name, cg.clone(), None);
        proc.config.activation_mode = config::ServiceActivationMode::Managed;
        proc.config.resources.memory_low = Some(1024);
        proc.started_at = Some(Instant::now());
        std::fs::write(format!("{cg}/memory.current"), "4096").unwrap();
        std::fs::write(format!("{cg}/cgroup.kill"), "0").unwrap();
        let mut exits = daemon.service_exit_tx.subscribe();
        daemon.services.lock().insert(name.into(), proc);
        daemon.handle_child_exit(12345, 0);
        let status = daemon.services.lock()[name].status();
        assert_eq!(status.pid, None);
        assert_eq!(status.state, ServiceState::Running);
        assert_eq!(status.memory_bytes, Some(4096));
        assert_eq!(
            daemon
                .resource_manager
                .as_ref()
                .unwrap()
                .committed_memory_low(),
            1024
        );
        let snap = daemon.pressure_snapshot(&crate::pressure::PressurePolicy::default());
        assert_eq!(snap.services[0].cgroup_path, cg);
        assert!(daemon.handle_freeze(name, None, 0, 0).await.success);
        assert!(daemon.handle_unfreeze(name, 0, 0).await.success);
        assert_eq!(
            daemon.services.lock()[name].protocol_state(),
            ServiceState::Running
        );
        assert!(daemon.handle_stop(name, None, 0, 0).await.success);
        assert_eq!(
            std::fs::read_to_string(format!("{cg}/cgroup.kill")).unwrap(),
            "1"
        );
        assert!(exits.try_recv().is_err());
        std::fs::write(format!("{cg}/cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), exits.recv())
                .await
                .unwrap()
                .unwrap(),
            name
        );
        assert_eq!(
            daemon.services.lock()[name].protocol_state(),
            ServiceState::Stopped
        );
        assert_eq!(
            daemon
                .resource_manager
                .as_ref()
                .unwrap()
                .committed_memory_low(),
            0
        );
    }

    #[tokio::test]
    async fn idle_freeze_handshake_freezes_on_ready_reply() {
        let dir = tempfile::tempdir().unwrap();
        let cg_path = fake_cgroup(dir.path(), "echo");
        let socket_path = dir.path().join("echo.mesh.sock.fval");

        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&socket_path).unwrap();
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (request, _) = stream.recv_fval_record().await.unwrap().unwrap();
            assert_eq!(
                request.component,
                mesh::tagged::NameOrTag::Tag(mesh::generated_api_ids::COMPONENT_MESH)
            );
            assert_eq!(
                request.method,
                mesh::tagged::NameOrTag::Tag(mesh::generated_api_ids::METHOD_MESH_LIFECYCLE)
            );
            assert_eq!(
                request
                    .env
                    .get(&mesh::tagged::NameOrTag::Tag(
                        mesh::generated_api_ids::FIELD_MESH_LIFECYCLE_ACTION
                    )),
                Some(&serde_json::json!("prepare_freeze"))
            );
            assert_eq!(
                request
                    .env
                    .get(&mesh::tagged::NameOrTag::Tag(
                        mesh::generated_api_ids::FIELD_MESH_LIFECYCLE_EPOCH
                    )),
                Some(&serde_json::json!(1))
            );
            let reply = mesh::wire::response_ok(
                request.id.unwrap(),
                serde_json::json!({"freeze": "ready", "epoch": 1}),
            );
            stream.send_fval_record(&reply, &[]).await.unwrap();
        });

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-handshake-ready.sock".to_string(),
        });
        daemon.services.lock().insert(
            "echo".to_string(),
            idle_service("echo", cg_path, Some(dir.path().join("echo.mesh.sock"))),
        );

        let outcome = daemon
            .freeze_for_idle_with("echo", Duration::from_secs(2))
            .await;
        server_task.await.unwrap();
        assert!(matches!(outcome, Ok(Some(1))), "{outcome:?}");
        let services = daemon.services.lock();
        let proc = services.get("echo").unwrap();
        assert!(matches!(proc.state, states::ServiceState::Frozen { .. }));
        assert_eq!(proc.freeze_reason, Some(states::FreezeReason::Idle));
        assert_eq!(proc.freeze_ack, Some(1));
    }

    #[tokio::test]
    async fn idle_freeze_handshake_cancels_on_busy_reply() {
        let dir = tempfile::tempdir().unwrap();
        let cg_path = fake_cgroup(dir.path(), "echo");
        let socket_path = dir.path().join("echo.mesh.sock.fval");

        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&socket_path).unwrap();
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (request, _) = stream.recv_fval_record().await.unwrap().unwrap();
            assert_eq!(
                request
                    .env
                    .get(&mesh::tagged::NameOrTag::Tag(
                        mesh::generated_api_ids::FIELD_MESH_LIFECYCLE_ACTION
                    )),
                Some(&serde_json::json!("prepare_freeze"))
            );
            assert_eq!(
                request
                    .env
                    .get(&mesh::tagged::NameOrTag::Tag(
                        mesh::generated_api_ids::FIELD_MESH_LIFECYCLE_EPOCH
                    )),
                Some(&serde_json::json!(1))
            );
            let reply = mesh::wire::response_ok(
                request.id.unwrap(),
                serde_json::json!({"freeze": "busy", "epoch": 1}),
            );
            stream.send_fval_record(&reply, &[]).await.unwrap();
        });

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-handshake-busy.sock".to_string(),
        });
        daemon.services.lock().insert(
            "echo".to_string(),
            idle_service("echo", cg_path, Some(dir.path().join("echo.mesh.sock"))),
        );

        let outcome = daemon
            .freeze_for_idle_with("echo", Duration::from_millis(300))
            .await;
        server_task.await.unwrap();
        assert!(matches!(outcome, Ok(None)), "busy cancels: {outcome:?}");
        assert_eq!(
            daemon.services.lock().get("echo").unwrap().protocol_state(),
            ServiceState::Running
        );
    }

    #[tokio::test]
    async fn idle_freeze_handshake_cancels_without_service_socket() {
        let dir = tempfile::tempdir().unwrap();
        let cg_path = fake_cgroup(dir.path(), "echo");

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-handshake-missing.sock".to_string(),
        });
        daemon
            .services
            .lock()
            .insert("echo".to_string(), idle_service("echo", cg_path, None));

        // No mesh socket: the handshake times out at the notify layer and
        // the freeze cancels in-state.
        let outcome = daemon
            .freeze_for_idle_with("echo", Duration::from_millis(100))
            .await;
        assert!(matches!(outcome, Ok(None)), "{outcome:?}");
        assert_eq!(
            daemon.services.lock().get("echo").unwrap().protocol_state(),
            ServiceState::Running
        );
    }

    #[tokio::test]
    async fn pressure_policy_freezes_and_unfreezes_when_pressure_clears() {
        let dir = tempfile::tempdir().unwrap();
        let cg_path = fake_cgroup(dir.path(), "worker");
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-pressure-thaw.sock".to_string(),
        });
        let mut proc = idle_service("worker", cg_path.clone(), None);
        proc.config.priority = 600;
        proc.idle_since = Some(Instant::now() - Duration::from_secs(30));
        daemon.services.lock().insert("worker".to_string(), proc);

        let policy = crate::pressure::PressurePolicy::default();
        let mut history = crate::pressure::PressureHistory::default();
        let t0 = Instant::now();

        // 1. High memory pressure freezes the idle worker.
        let mut high_snap = daemon.pressure_snapshot(&policy);
        high_snap.memory_avg10 = 45.0;
        high_snap.memory_avg60 = 45.0;
        daemon
            .run_pressure_policy_pass(&policy, &mut history, &high_snap, t0)
            .await;

        {
            let services = daemon.services.lock();
            let worker = services.get("worker").unwrap();
            assert_eq!(worker.protocol_state(), ServiceState::Frozen);
            assert_eq!(worker.freeze_reason, Some(states::FreezeReason::Pressure));
        }
        assert_eq!(
            std::fs::read_to_string(format!("{cg_path}/cgroup.freeze"))
                .unwrap()
                .trim(),
            "1"
        );

        // 2. avg10 drops to None right away, while avg60 is still decaying:
        // previous_level must be preserved so hysteresis can exit later.
        let mut decaying_snap = daemon.pressure_snapshot(&policy);
        decaying_snap.memory_avg10 = 0.5;
        decaying_snap.memory_avg60 = 15.0;
        daemon
            .run_pressure_policy_pass(
                &policy,
                &mut history,
                &decaying_snap,
                t0 + Duration::from_secs(15),
            )
            .await;
        assert_eq!(
            history.previous_level,
            crate::pressure::PressureLevel::High,
            "previous_level must not be cleared before thaw completes"
        );
        assert_eq!(
            daemon
                .services
                .lock()
                .get("worker")
                .unwrap()
                .protocol_state(),
            ServiceState::Frozen
        );

        // 3. Once hold_secs elapses and pressure is low, the service is unfrozen.
        let mut clear_snap = daemon.pressure_snapshot(&policy);
        clear_snap.memory_avg10 = 0.0;
        clear_snap.memory_avg60 = 0.5;
        daemon
            .run_pressure_policy_pass(
                &policy,
                &mut history,
                &clear_snap,
                t0 + Duration::from_secs(70),
            )
            .await;

        {
            let services = daemon.services.lock();
            let worker = services.get("worker").unwrap();
            assert_eq!(worker.protocol_state(), ServiceState::Running);
            assert_eq!(worker.freeze_reason, None);
        }
        assert_eq!(
            std::fs::read_to_string(format!("{cg_path}/cgroup.freeze"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(history.previous_level, crate::pressure::PressureLevel::None);
    }

    #[tokio::test]
    async fn cpu_pressure_freezes_with_cooldown_and_unfreezes_when_lower() {
        let dir = tempfile::tempdir().unwrap();
        let cg_low = fake_cgroup(dir.path(), "low");
        let cg_mid = fake_cgroup(dir.path(), "mid");
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-cpu-pressure-thaw.sock".to_string(),
        });
        let mut low = idle_service("low", cg_low.clone(), None);
        low.config.priority = 800;
        let mut mid = idle_service("mid", cg_mid.clone(), None);
        mid.config.priority = 300;
        {
            let mut services = daemon.services.lock();
            services.insert("low".to_string(), low);
            services.insert("mid".to_string(), mid);
        }

        let policy = crate::pressure::PressurePolicy::default();
        let mut history = crate::pressure::PressureHistory::default();
        let t0 = Instant::now();

        // Pass 1 under high CPU pressure freezes lowest importance ("low").
        let mut cpu_high = daemon.pressure_snapshot(&policy);
        cpu_high.cpu_avg10 = 60.0;
        daemon
            .run_pressure_policy_pass(&policy, &mut history, &cpu_high, t0)
            .await;
        assert_eq!(
            daemon.services.lock().get("low").unwrap().protocol_state(),
            ServiceState::Frozen
        );
        assert_eq!(
            daemon.services.lock().get("mid").unwrap().protocol_state(),
            ServiceState::Running
        );

        // Pass 2 within cooldown (+2s) does not freeze "mid".
        let mut cpu_high = daemon.pressure_snapshot(&policy);
        cpu_high.cpu_avg10 = 60.0;
        daemon
            .run_pressure_policy_pass(
                &policy,
                &mut history,
                &cpu_high,
                t0 + Duration::from_secs(2),
            )
            .await;
        assert_eq!(
            daemon.services.lock().get("mid").unwrap().protocol_state(),
            ServiceState::Running
        );

        // Pass 3 after cooldown (+11s) freezes "mid".
        let mut cpu_high = daemon.pressure_snapshot(&policy);
        cpu_high.cpu_avg10 = 60.0;
        daemon
            .run_pressure_policy_pass(
                &policy,
                &mut history,
                &cpu_high,
                t0 + Duration::from_secs(11),
            )
            .await;
        assert_eq!(
            daemon.services.lock().get("mid").unwrap().protocol_state(),
            ServiceState::Frozen
        );

        // Once CPU pressure drops and hold_secs elapses, services thaw in
        // priority order ("mid" first, then "low" after cooldown).
        let mut cpu_low = daemon.pressure_snapshot(&policy);
        cpu_low.cpu_avg10 = 5.0;
        daemon
            .run_pressure_policy_pass(
                &policy,
                &mut history,
                &cpu_low,
                t0 + Duration::from_secs(75),
            )
            .await;
        assert_eq!(
            daemon.services.lock().get("mid").unwrap().protocol_state(),
            ServiceState::Running
        );
        assert_eq!(
            daemon.services.lock().get("low").unwrap().protocol_state(),
            ServiceState::Frozen
        );

        let mut cpu_low = daemon.pressure_snapshot(&policy);
        cpu_low.cpu_avg10 = 5.0;
        daemon
            .run_pressure_policy_pass(
                &policy,
                &mut history,
                &cpu_low,
                t0 + Duration::from_secs(86),
            )
            .await;
        assert_eq!(
            daemon.services.lock().get("low").unwrap().protocol_state(),
            ServiceState::Running
        );
        assert_eq!(history.previous_level, crate::pressure::PressureLevel::None);
    }

    #[tokio::test]
    async fn resume_reconciliation_thaws_running_service_only() {
        let root = std::env::temp_dir().join(format!(
            "mesh-init-reconcile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();

        for name in ["running", "intentional"] {
            let path = root.join(name);
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
            std::fs::write(path.join("cgroup.freeze"), "1").unwrap();
        }

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-reconcile.sock".to_string(),
        });
        let mut running = ManagedProcess::new(AppConfig::default());
        running.state = states::ServiceState::Running;
        running.target_state = states::ServiceState::Running;
        running.cgroup_path = Some(root.join("running").display().to_string());

        let mut intentional = ManagedProcess::new(AppConfig::default());
        intentional.state = states::ServiceState::Frozen {
            reason: states::FreezeReason::User,
            since: std::time::Instant::now(),
        };
        intentional.explicit_freeze = true;
        intentional.target_state = states::ServiceState::Running;
        intentional.cgroup_path = Some(root.join("intentional").display().to_string());

        {
            let mut services = daemon.services.lock();
            services.insert("running".to_string(), running);
            services.insert("intentional".to_string(), intentional);
        }

        let counts = daemon.reconcile_unexpected_frozen_services().await;
        // No mesh sockets are listening, so both ordered lifecycle
        // notifications are reported as delivery failures.
        assert_eq!(counts, (1, 1, 2));

        assert_eq!(
            std::fs::read_to_string(root.join("running/cgroup.freeze")).unwrap(),
            "0"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("intentional/cgroup.freeze")).unwrap(),
            "1"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn reconcile_rejects_unprivileged_peer() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-reconcile-auth.sock".to_string(),
        });
        let response = daemon.handle_reconcile(424_242).await;
        assert!(!response.success);
        assert!(
            response
                .error
                .is_some_and(|error| error.contains("permission denied"))
        );
    }

    #[test]
    fn test_dangerous_env_filter_drops_default_blocked_names() {
        let _guard = env_lock().lock().unwrap();
        unsafe { std::env::remove_var("MESH_DANGEROUS_ENV") };
        let config = AppConfig::default();
        let mut env = HashMap::from([
            ("APP_MODE".to_string(), "prod".to_string()),
            ("PATH".to_string(), "/tmp/bin".to_string()),
            ("LD_PRELOAD".to_string(), "/tmp/libhack.so".to_string()),
            ("BASH_FUNC_demo%%".to_string(), "() { :; }".to_string()),
        ]);

        scrub_dangerous_env(&mut env, &config);

        assert_eq!(env.get("APP_MODE").map(String::as_str), Some("prod"));
        assert!(!env.contains_key("PATH"));
        assert!(!env.contains_key("LD_PRELOAD"));
        assert!(!env.contains_key("BASH_FUNC_demo%%"));
    }

    #[test]
    fn test_dangerous_env_filter_honors_service_allowlist() {
        let _guard = env_lock().lock().unwrap();
        unsafe { std::env::remove_var("MESH_DANGEROUS_ENV") };
        let config = AppConfig {
            allow_dangerous_env: vec!["PATH".to_string(), "BASH_FUNC_*".to_string()],
            ..Default::default()
        };
        let mut env = HashMap::from([
            ("PATH".to_string(), "/opt/app/bin".to_string()),
            ("LD_PRELOAD".to_string(), "/tmp/libhack.so".to_string()),
            ("BASH_FUNC_demo%%".to_string(), "() { :; }".to_string()),
        ]);

        scrub_dangerous_env(&mut env, &config);

        assert!(env.contains_key("PATH"));
        assert!(env.contains_key("BASH_FUNC_demo%%"));
        assert!(!env.contains_key("LD_PRELOAD"));
    }

    #[test]
    fn test_dangerous_env_filter_uses_global_override() {
        let _guard = env_lock().lock().unwrap();
        unsafe { std::env::set_var("MESH_DANGEROUS_ENV", "SECRET_*,APP_MODE") };
        let config = AppConfig::default();
        let mut env = HashMap::from([
            ("PATH".to_string(), "/tmp/bin".to_string()),
            ("APP_MODE".to_string(), "prod".to_string()),
            ("SECRET_TOKEN".to_string(), "s3cr3t".to_string()),
        ]);

        scrub_dangerous_env(&mut env, &config);

        unsafe { std::env::remove_var("MESH_DANGEROUS_ENV") };
        assert!(env.contains_key("PATH"));
        assert!(!env.contains_key("APP_MODE"));
        assert!(!env.contains_key("SECRET_TOKEN"));
    }

    #[test]
    fn test_activation_context_overrides_caller_metadata_env() {
        let _guard = env_lock().lock().unwrap();
        unsafe { std::env::remove_var("MESH_DANGEROUS_ENV") };
        let mut config = AppConfig {
            env: HashMap::from([("SSH_MESH_ROUTE_USER".to_string(), "spoofed".to_string())]),
            ..Default::default()
        };
        let context = ActivationContext {
            kind: "ssh".to_string(),
            user: "alice".to_string(),
            command: None,
            certificate_user: None,
            peer_key_sha: None,
            client_id: None,
            env: HashMap::new(),
        };

        apply_activation_context_env(&mut config, Some(context));

        assert_eq!(
            config.env.get("SSH_MESH_ROUTE_USER").map(String::as_str),
            Some("alice")
        );
    }

    #[test]
    fn test_daemon_config_loading() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("sleep.toml");
        std::fs::write(
            &config_path,
            r#"
[Service]
ExecStart = "/bin/sleep 10"
OOMScoreAdjust = -700
"#,
        )
        .unwrap();

        let configs = config::load_system_configs(&[dir.path().to_str().unwrap()]);
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].name, "sleep");
        assert_eq!(configs[0].priority, 300);
        assert_eq!(configs[0].command, "/bin/sleep");
    }

    #[test]
    fn test_daemon_creation() {
        let cfg = DaemonConfig {
            config_dirs: vec!["/nonexistent".to_string()],
            socket_path: "/tmp/mesh-init-test.sock".to_string(),
        };
        let daemon = Daemon::new(cfg);
        assert!(daemon.services.lock().is_empty());
    }

    #[tokio::test]
    async fn test_register_namespace_stores_netns_fd() {
        let cfg = DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test.sock".to_string(),
        };
        let daemon = Daemon::new(cfg);
        let current_uid = unsafe { libc::getuid() };
        let mut proc = ManagedProcess::new(AppConfig {
            name: "net-svc".to_string(),
            command: "/bin/sleep".to_string(),
            args: vec!["60".to_string()],
            uid: Some(current_uid),
            ..Default::default()
        });
        proc.state = states::ServiceState::Running;
        proc.target_state = states::ServiceState::Running;
        proc.pid = Some(1234);
        daemon.services.lock().insert("net-svc".to_string(), proc);

        let (child_end, _parent_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let response = daemon
            .handle_request_with_fd(
                Request::RegisterNamespace {
                    name: "net-svc".to_string(),
                    kind: NamespaceKind::Net,
                    target_pid: None,
                },
                OwnedFd::from(child_end),
                current_uid,
                unsafe { libc::getgid() },
            )
            .await;

        assert!(response.success, "{:?}", response.error);
        let status = daemon
            .services
            .lock()
            .get("net-svc")
            .expect("service")
            .status();
        assert!(status.netns_registered);
    }

    #[tokio::test]
    async fn test_register_namespace_rejects_unknown_service() {
        let cfg = DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test.sock".to_string(),
        };
        let daemon = Daemon::new(cfg);
        let current_uid = unsafe { libc::getuid() };
        let (child_end, _parent_end) = std::os::unix::net::UnixStream::pair().unwrap();

        let response = daemon
            .handle_request_with_fd(
                Request::RegisterNamespace {
                    name: "missing".to_string(),
                    kind: NamespaceKind::Net,
                    target_pid: None,
                },
                OwnedFd::from(child_end),
                current_uid,
                unsafe { libc::getgid() },
            )
            .await;

        assert!(!response.success);
        assert!(
            response
                .error
                .as_deref()
                .is_some_and(|e| e.contains("not found")),
            "expected not-found error, got: {:?}",
            response.error
        );
    }

    #[test]
    fn kernel_floor_requires_close_range_cloexec() {
        for release in ["5.3.0", "5.9.16", "5.10.210", "unknown", "6.invalid"] {
            assert!(!kernel_supported(release), "{release}");
        }
        for release in ["5.11.0", "5.11-custom", "6.0.0\n"] {
            assert!(kernel_supported(release), "{release}");
        }
    }

    #[tokio::test]
    async fn test_privileged_uids_default_includes_root_admin_and_mesh() {
        let _guard = ENV_MUTEX.lock();
        // Ensure no override env var leaks from another test.
        unsafe { std::env::remove_var("MESH_INIT_PRIVILEGED_UIDS") };
        let uids = privileged_uids();
        assert!(uids.contains(&0), "root must be privileged");
        assert_eq!(uids, [0, mesh::auth::ADMIN_UID, 150]);
        assert!(
            uids.contains(&150),
            "default ssh-mesh uid (150) must be privileged"
        );
        assert!(
            !uids.contains(&mesh::auth::DEFAULT_SYSTEM_UID),
            "system/UI uid must not be privileged"
        );
        assert!(
            !uids.contains(&mesh::auth::DEFAULT_SHELL_UID),
            "shell uid must not be privileged"
        );
    }

    static ENV_MUTEX: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    #[tokio::test]
    async fn test_privileged_uids_env_override() {
        let _guard = ENV_MUTEX.lock();
        unsafe { std::env::set_var("MESH_INIT_PRIVILEGED_UIDS", "0,42") };
        let uids = privileged_uids();
        unsafe { std::env::remove_var("MESH_INIT_PRIVILEGED_UIDS") };
        assert_eq!(uids, vec![0, 42]);
    }

    #[tokio::test]
    async fn test_check_impersonation_allows_privileged_for_any_target() {
        let _guard = ENV_MUTEX.lock();
        assert!(check_impersonation(150, 150, 0, None, "svc").is_ok());
        assert!(
            check_impersonation(mesh::auth::ADMIN_UID, mesh::auth::ADMIN_UID, 0, None, "svc")
                .is_ok()
        );
        assert!(
            check_impersonation(
                mesh::auth::ADMIN_UID,
                mesh::auth::ADMIN_UID,
                3101,
                Some(3101),
                "svc",
            )
            .is_ok()
        );
        for uid in [1000, 2000] {
            assert!(check_impersonation(uid, uid, 0, None, "svc").is_err());
        }
    }

    #[tokio::test]
    async fn test_check_impersonation_rejects_unprivileged_mismatch() {
        // A non-privileged UID may only target itself.
        assert!(check_impersonation(2000, 2000, 1000, Some(1000), "system").is_err());
        assert!(check_impersonation(2000, 2000, 10000, None, "app").is_err());
        assert!(check_impersonation(5000, 5000, 5000, None, "svc").is_ok());
        assert!(check_impersonation(5000, 5000, 0, None, "svc").is_err());
        assert!(check_impersonation(5000, 5000, 5000, Some(6000), "svc").is_err());
        assert!(check_impersonation(5000, 6000, 5000, Some(6000), "svc").is_ok());
    }

    #[test]
    fn service_uid_falls_back_to_daemon_not_peer() {
        let _guard = ENV_MUTEX.lock();
        let cfg = AppConfig::default();
        // Root daemon: an unowned service belongs to root, so an
        // unprivileged peer may not start/stop it.
        assert_eq!(service_uid_with(&cfg, 0), 0);
        assert!(check_impersonation(1005, 1005, service_uid_with(&cfg, 0), None, "svc").is_err());
        // Unprivileged daemon: the unowned service belongs to the daemon
        // user, and to nobody else.
        assert_eq!(service_uid_with(&cfg, 1005), 1005);
        assert!(check_impersonation(1005, 1005, service_uid_with(&cfg, 1005), None, "svc").is_ok());
        assert!(
            check_impersonation(2000, 2000, service_uid_with(&cfg, 1005), None, "svc").is_err()
        );
    }

    #[test]
    fn service_uid_prefers_explicit_config_uid() {
        let _guard = ENV_MUTEX.lock();
        let mut cfg = AppConfig::default();
        cfg.uid = Some(1005);
        assert_eq!(service_uid_with(&cfg, 0), 1005);
        assert!(check_impersonation(1005, 1005, service_uid_with(&cfg, 0), None, "svc").is_ok());
        assert!(check_impersonation(0, 0, service_uid_with(&cfg, 0), None, "svc").is_ok());
        assert!(check_impersonation(2000, 2000, service_uid_with(&cfg, 0), None, "svc").is_err());
    }

    #[test]
    fn restart_delay_jitter_keeps_one_second_delay_exact() {
        assert_eq!(restart_delay_with_jitter("svc-a", 1), 1);
    }

    #[test]
    fn restart_delay_jitter_is_bounded_and_deterministic() {
        let first = restart_delay_with_jitter("svc-a", 100);
        let second = restart_delay_with_jitter("svc-a", 100);
        assert_eq!(first, second);
        assert!((100..=110).contains(&first));
    }

    #[test]
    fn scheduler_selects_the_nearest_service_deadline() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-scheduler-deadline.sock".to_string(),
        });
        let now = std::time::Instant::now();

        let mut restart = ManagedProcess::new(AppConfig::default());
        restart.state = states::ServiceState::Stopped;
        restart.target_state = states::ServiceState::Running;
        restart.next_restart_at = Some(now + std::time::Duration::from_secs(30));

        let watchdog_config = AppConfig {
            watchdog_sec: Some(5),
            ..AppConfig::default()
        };
        let mut watchdog = ManagedProcess::new(watchdog_config);
        watchdog.state = states::ServiceState::Running;
        watchdog.target_state = states::ServiceState::Running;
        watchdog.started_at = Some(now);

        daemon.services.lock().extend([
            ("restart".to_string(), restart),
            ("watchdog".to_string(), watchdog),
        ]);

        assert_eq!(
            daemon.next_service_deadline(),
            Some(now + std::time::Duration::from_secs(5))
        );
    }

    #[test]
    fn scheduler_waits_for_ready_match_before_arming_watchdog() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-scheduler-ready.sock".to_string(),
        });
        let config = AppConfig {
            watchdog_sec: Some(5),
            ready_match: Some("ready".to_string()),
            ..AppConfig::default()
        };
        let mut proc = ManagedProcess::new(config);
        proc.state = states::ServiceState::Running;
        proc.target_state = states::ServiceState::Running;
        proc.started_at = Some(std::time::Instant::now());
        proc.ready = false;
        daemon.services.lock().insert("service".to_string(), proc);

        assert_eq!(daemon.next_service_deadline(), None);
    }

    #[tokio::test]
    async fn test_oneshot_restart_behavior() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-oneshot.sock".to_string(),
        });

        let mut config = AppConfig::default();
        config.name = "oneshot-svc".to_string();
        config.oneshot = true;
        config.restart = RestartPolicy::No;

        // 1. Exit with 0, Restart=No
        {
            let mut proc = ManagedProcess::new(config.clone());
            proc.state = states::ServiceState::Running;
            proc.target_state = states::ServiceState::Running;
            proc.pid = Some(9999);
            daemon
                .services
                .lock()
                .insert("oneshot-svc".to_string(), proc);
            daemon
                .configs
                .lock()
                .insert("oneshot-svc".to_string(), config.clone());

            daemon.handle_child_exit(9999, 0);

            let services = daemon.services.lock();
            let proc = services.get("oneshot-svc").unwrap();
            assert_eq!(proc.target_state, states::ServiceState::Stopped);
            assert_eq!(proc.state, states::ServiceState::Stopped);
            assert!(proc.pid.is_none());
        }

        // 2. Exit with 1, Restart=No
        {
            let mut proc = ManagedProcess::new(config.clone());
            proc.state = states::ServiceState::Running;
            proc.target_state = states::ServiceState::Running;
            proc.pid = Some(9998);
            daemon
                .services
                .lock()
                .insert("oneshot-svc".to_string(), proc);

            daemon.handle_child_exit(9998, 1);

            let services = daemon.services.lock();
            let proc = services.get("oneshot-svc").unwrap();
            assert_eq!(proc.target_state, states::ServiceState::Stopped);
        }

        // 3. Exit with 1, Restart=OnFailure
        {
            let mut config_fail = config.clone();
            config_fail.restart = RestartPolicy::OnFailure;
            let mut proc = ManagedProcess::new(config_fail.clone());
            proc.state = states::ServiceState::Running;
            proc.target_state = states::ServiceState::Running;
            proc.pid = Some(9997);
            daemon
                .services
                .lock()
                .insert("oneshot-svc".to_string(), proc);
            daemon
                .configs
                .lock()
                .insert("oneshot-svc".to_string(), config_fail);

            daemon.handle_child_exit(9997, 1);

            let services = daemon.services.lock();
            let proc = services.get("oneshot-svc").unwrap();
            // Should restart! So target_state is still Running
            assert_eq!(proc.target_state, states::ServiceState::Running);
        }
    }

    #[tokio::test]
    async fn test_restart_sec_backoff_behavior() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-restart-sec.sock".to_string(),
        });

        let mut config = AppConfig::default();
        config.name = "restart-sec-svc".to_string();
        config.restart = RestartPolicy::Always;
        config.restart_sec = 5; // 5 seconds restart delay

        // consecutive_failures should accumulate and use exponential backoff starting at 5s
        let mut proc = ManagedProcess::new(config.clone());
        proc.state = states::ServiceState::Running;
        proc.target_state = states::ServiceState::Running;
        proc.pid = Some(9999);
        daemon
            .services
            .lock()
            .insert("restart-sec-svc".to_string(), proc);
        daemon
            .configs
            .lock()
            .insert("restart-sec-svc".to_string(), config.clone());

        // First crash (ran for < 10s)
        daemon.handle_child_exit(9999, 1);
        {
            let services = daemon.services.lock();
            let proc = services.get("restart-sec-svc").unwrap();
            assert_eq!(proc.consecutive_failures, 1);
            let delay_dur = proc
                .next_restart_at
                .unwrap()
                .duration_since(std::time::Instant::now());
            assert!(
                delay_dur >= std::time::Duration::from_millis(4500)
                    && delay_dur <= std::time::Duration::from_millis(6500)
            );
        }

        // Simulate restarting (updating state/pid, keep consecutive_failures=1)
        {
            let mut services = daemon.services.lock();
            let proc = services.get_mut("restart-sec-svc").unwrap();
            proc.state = states::ServiceState::Running;
            proc.pid = Some(9998);
            proc.started_at = Some(std::time::Instant::now());
        }

        // Second crash (ran for < 10s)
        daemon.handle_child_exit(9998, 1);
        {
            let services = daemon.services.lock();
            let proc = services.get("restart-sec-svc").unwrap();
            assert_eq!(proc.consecutive_failures, 2);
            let delay_dur = proc
                .next_restart_at
                .unwrap()
                .duration_since(std::time::Instant::now());
            assert!(
                delay_dur >= std::time::Duration::from_millis(9500)
                    && delay_dur <= std::time::Duration::from_millis(11500)
            );
        }

        // Simulate restarting, running for > 10s (successful run)
        {
            let mut services = daemon.services.lock();
            let proc = services.get_mut("restart-sec-svc").unwrap();
            proc.state = states::ServiceState::Running;
            proc.pid = Some(9997);
            proc.started_at = Some(std::time::Instant::now() - std::time::Duration::from_secs(12));
        }

        // Third crash (after running successfully for > 10s)
        daemon.handle_child_exit(9997, 1);
        {
            let services = daemon.services.lock();
            let proc = services.get("restart-sec-svc").unwrap();
            // consecutive_failures should be reset to 1
            assert_eq!(proc.consecutive_failures, 1);
            let delay_dur = proc
                .next_restart_at
                .unwrap()
                .duration_since(std::time::Instant::now());
            assert!(
                delay_dur >= std::time::Duration::from_millis(4500)
                    && delay_dur <= std::time::Duration::from_millis(6500)
            );
        }
    }

    #[tokio::test]
    async fn test_watchdog_timeout_behavior() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-watchdog.sock".to_string(),
        });

        let mut config = AppConfig::default();
        config.name = "watchdog-svc".to_string();
        config.watchdog_sec = Some(2); // 2 seconds watchdog
        config.watchdog_match = Some("active".to_string());

        let mut proc = ManagedProcess::new(config.clone());
        proc.state = states::ServiceState::Running;
        proc.target_state = states::ServiceState::Running;
        proc.pid = Some(9999);
        proc.started_at = Some(std::time::Instant::now() - std::time::Duration::from_secs(3)); // already past startup grace period
        proc.last_watchdog_ping =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(3)); // watchdog expired!

        daemon
            .services
            .lock()
            .insert("watchdog-svc".to_string(), proc);

        // Run check_restarts. This should detect the watchdog timeout and kill the process.
        daemon.check_restarts().await;

        // In check_restarts, we kill via process::send_signal. Since PID 9999 doesn't exist, it won't crash the test.
        // Let's verify that last_watchdog_ping hasn't changed, but let's check that if we update last_watchdog_ping, check_restarts doesn't kill it.
        {
            let mut services = daemon.services.lock();
            let proc = services.get_mut("watchdog-svc").unwrap();
            proc.last_watchdog_ping = Some(std::time::Instant::now());
        }
        // This time it shouldn't trigger watchdog (last_watchdog_ping is recent).
        daemon.check_restarts().await;
    }

    #[tokio::test]
    async fn test_idle_termination_behavior() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test-idle.sock".to_string(),
        });

        let mut config = AppConfig::default();
        config.name = "idle-svc".to_string();
        config.idle_termination_sec = Some(2);

        let mut proc = ManagedProcess::new(config.clone());
        proc.state = states::ServiceState::Running;
        proc.target_state = states::ServiceState::Running;
        proc.pid = Some(9999);
        proc.last_active = Some(0);
        proc.last_sess = Some(0);
        proc.last_stderr_at = Some(std::time::Instant::now() - std::time::Duration::from_secs(3)); // no stderr for 3 seconds

        daemon.services.lock().insert("idle-svc".to_string(), proc);

        // First check_restarts tick: sets idle_since
        daemon.check_restarts().await;

        {
            let services = daemon.services.lock();
            let proc = services.get("idle-svc").unwrap();
            assert!(proc.idle_since.is_some());
        }

        // Simulate time passing (move idle_since back in time)
        {
            let mut services = daemon.services.lock();
            let proc = services.get_mut("idle-svc").unwrap();
            proc.idle_since = Some(std::time::Instant::now() - std::time::Duration::from_secs(3));
        }

        // Second check_restarts tick: triggers idle termination
        daemon.check_restarts().await;

        {
            let services = daemon.services.lock();
            let proc = services.get("idle-svc").unwrap();
            assert_eq!(proc.target_state, states::ServiceState::Stopped);
        }
    }

    #[tokio::test]
    async fn check_restarts_enforces_service_pre_start_hook() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("restarted_ran");
        std::fs::write(
            dir.path().join("policy.toml"),
            r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "deny_restart"
trigger = "service.pre_start"
rules = [
  { when = 'service == "restart-guarded" && trigger == "restart"', verdict = "deny", reason = "restart denied" }
]
"#,
        )
        .unwrap();
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![dir.path().to_string_lossy().into_owned()],
            socket_path: dir.path().join("mesh.sock").display().to_string(),
        });
        assert!(daemon.handle_reload().await.success);

        let mut cfg = AppConfig {
            name: "restart-guarded".to_string(),
            command: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                format!("printf ok > {}", marker.display()),
            ],
            restart: crate::config::RestartPolicy::Always,
            ..Default::default()
        };
        cfg.env
            .insert("NOTIFY_SOCKET".to_string(), "none".to_string());
        let mut proc = ManagedProcess::new(cfg);
        proc.state = states::ServiceState::Stopped;
        proc.target_state = states::ServiceState::Running;
        proc.pid = None;
        proc.next_restart_at = None;
        daemon
            .services
            .lock()
            .insert("restart-guarded".to_string(), proc);

        daemon.check_restarts().await;
        assert!(!marker.exists());
        let services = daemon.services.lock();
        let proc = services.get("restart-guarded").unwrap();
        assert_eq!(proc.pid, None);
        assert_eq!(proc.consecutive_failures, 1);
    }
}

#[cfg(test)]
mod reload_tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    #[tokio::test]
    async fn reload_switches_whole_units_between_fallback_and_operator() {
        let fallback = tempfile::tempdir().unwrap();
        let operator = tempfile::tempdir().unwrap();
        write_service(fallback.path(), "layered", &[]);
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![
                fallback.path().display().to_string(),
                operator.path().display().to_string(),
            ],
            socket_path: operator.path().join("control.sock").display().to_string(),
        });
        assert!(daemon.handle_reload().await.success);
        let packaged = daemon.configs.lock().get("layered").unwrap().clone();
        std::fs::write(
            operator.path().join("layered.toml"),
            "[Service]\nExecStart = '/bin/true'\n",
        )
        .unwrap();
        assert!(daemon.handle_reload().await.success);
        let local = daemon.configs.lock().get("layered").unwrap().clone();
        assert_eq!(local.command, "/bin/true");
        assert!(!local.env.contains_key("HOME"));
        std::fs::write(operator.path().join("layered.toml"), "[Service\n").unwrap();
        assert!(daemon.handle_reload().await.success);
        assert_eq!(daemon.configs.lock().get("layered"), Some(&local));
        std::fs::remove_file(operator.path().join("layered.toml")).unwrap();
        assert!(daemon.handle_reload().await.success);
        assert_eq!(daemon.configs.lock().get("layered"), Some(&packaged));
        close(&daemon).await;
    }

    fn daemon(dir: &Path) -> Arc<Daemon> {
        Daemon::new(DaemonConfig {
            config_dirs: vec![dir.display().to_string()],
            socket_path: dir.join("control.sock").display().to_string(),
        })
    }

    #[tokio::test]
    async fn start_rechecks_managed_mode_after_disk_reload() {
        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("worker.toml");
        let daemon = daemon(dir.path());
        std::fs::write(&unit, "[Service]\nExecStart='/bin/true'\n").unwrap();
        assert!(daemon.handle_reload().await.success);
        std::fs::write(
            &unit,
            "[Service]\nExecStart='/bin/true'\nMeshActivationMode='managed'\n[[Peer]]\nuid=1000\n",
        )
        .unwrap();
        let reply = daemon
            .handle_start("worker", vec![], HashMap::new(), None, 0, 0)
            .await;
        assert_eq!(
            reply.error.as_deref(),
            Some("managed templates require start_terminal")
        );
        assert!(daemon.services.lock().is_empty());
        assert!(daemon.notify_receivers.lock().is_empty());
    }

    #[tokio::test]
    async fn managed_admission_reload_and_config_dir_removal() {
        let uid = unsafe { libc::getuid() };
        if uid == 0 {
            return;
        } // Exercise a user supervisor without host cgroup delegation.
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        daemon.start_child_manager();
        let unit = dir.path().join("worker.toml");
        let write = |seconds| {
            std::fs::write(&unit, format!(
            "[Service]\nExecStart='/bin/sleep {seconds}'\nWorkingDirectory={:?}\nMeshActivationMode='managed'\nTimeoutStopSec='0'\n[[Peer]]\nuid={uid}\n",
            dir.path()
        )).unwrap()
        };
        write(60);
        assert!(daemon.handle_reload().await.success);
        let launch = || {
            let template = daemon.configs.lock()["worker"].clone();
            let (fd, _other) = std::os::unix::net::UnixStream::pair().unwrap();
            crate::activation::start_managed(&daemon, template, fd.into(), uid)
        };

        // Park two starts after their hooks, then let both compete for a
        // budget sufficient for only one. Neither should need a host scope.
        let available = crate::resource::read_available_memory().unwrap();
        daemon
            .configs
            .lock()
            .get_mut("worker")
            .unwrap()
            .resources
            .memory_low = Some(available / 4 * 3);
        let gate = daemon.managed_registration.lock().await;
        let release = async {
            assert_eq!(daemon.pending_instances.lock().len(), 2);
            drop(gate);
        };
        let (first, second, ()) = tokio::join!(biased; launch(), launch(), release);
        assert!(first.success, "{first:?}");
        assert_eq!(second.data.unwrap()["reason"], "memory_pressure");
        let slot = "worker@1";
        {
            let services = daemon.services.lock();
            let worker = &services[slot];
            assert_eq!(worker.config.env["HOME"], dir.path().to_string_lossy());
            assert!(worker.cgroup_path.is_none());
            assert!(!worker.status().autostart);
        }

        // A pending request must not launch the old configuration after
        // the replacement has committed.
        let gate = daemon.managed_registration.lock().await;
        let reload = async {
            write(61);
            let reply = daemon.handle_reload().await;
            assert!(reply.success, "{reply:?}");
            drop(gate);
        };
        let (stale, ()) = tokio::join!(biased; launch(), reload);
        assert!(stale.error.unwrap().contains("template changed"));
        assert!(!daemon.services.lock().contains_key(slot));
        assert!(daemon.pending_instances.lock().is_empty());

        assert!(launch().await.success);
        let reply = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("remove".into()),
                    dir: Some(dir.path().display().to_string()),
                    uid: None,
                    gid: None,
                    root_dir: None,
                    workdir: None,
                },
                uid,
                unsafe { libc::getgid() },
            )
            .await;
        assert!(reply.success, "{reply:?}");
        assert_eq!(reply.data.unwrap()["stopped"], serde_json::json!([slot]));
        assert!(daemon.services.lock().is_empty());
        assert!(!daemon.configs.lock().contains_key("worker"));
    }

    fn port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn write_service(dir: &Path, name: &str, sockets: &[(u16, &str)]) {
        let mut text = format!(
            "[Service]\nExecStart = \"/bin/sleep 60\"\n[Environment]\nHOME = {:?}\n",
            dir.display().to_string()
        );
        for (port, name) in sockets {
            text.push_str(&format!("[[Socket.Listen]]\nType = \"stream\"\nAddress = \"127.0.0.1:{port}\"\nName = {name:?}\n"));
        }
        std::fs::write(dir.join(format!("{name}.toml")), text).unwrap();
    }

    fn fd_identity(fd: &OwnedFd) -> (u64, u64) {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) }, 0);
        let stat = unsafe { stat.assume_init() };
        (stat.st_dev as u64, stat.st_ino as u64)
    }

    async fn close(daemon: &Arc<Daemon>) {
        let errors = daemon
            .activation_listeners
            .lock()
            .await
            .reconcile(daemon.clone(), &[])
            .await;
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    #[ignore = "subprocess helper for reload activation test"]
    fn reload_activation_child() {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        assert_eq!(
            std::env::var("MESH_INIT_TEST_FD_REPLY").as_deref(),
            Ok("yes")
        );
        // Only run in the explicitly selected subprocess with LISTEN_FDS=1.
        assert_eq!(
            std::env::var("LISTEN_FDS").unwrap(),
            std::env::var("MESH_INIT_TEST_LISTEN_FDS").unwrap_or_else(|_| "1".to_string())
        );
        let listener = unsafe { std::net::TcpListener::from_raw_fd(3) };
        listener.set_nonblocking(false).unwrap();
        let (mut connection, _) = listener.accept().unwrap();
        connection.write_all(b"activated").unwrap();
    }

    #[tokio::test]
    async fn reload_added_listener_activates_new_and_stopped_service() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        use tokio::io::AsyncReadExt;
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let p = port();
        write_service(dir.path(), "reload-activate", &[(p, "http")]);
        let path = dir.path().join("reload-activate.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace(
                "/bin/sleep 60",
                &format!(
                    "{} --ignored --exact daemon::reload_tests::reload_activation_child",
                    std::env::current_exe().unwrap().display()
                ),
            )
            .replace(
                "[Environment]",
                "[Environment]\nMESH_INIT_TEST_FD_REPLY = \"yes\"",
            );
        std::fs::write(path, text).unwrap();
        let reply = daemon.handle_reload().await;
        assert!(reply.success, "{reply:?}");
        for _ in 0..2 {
            let mut connection = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, p))
                .await
                .unwrap();
            let mut reply = [0; 9];
            tokio::time::timeout(Duration::from_secs(5), connection.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&reply, b"activated");
            let pid = daemon
                .services
                .lock()
                .get("reload-activate")
                .unwrap()
                .pid
                .unwrap();
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                pid as libc::pid_t
            );
            assert_eq!(status, 0);
            daemon.handle_child_exit(pid, 0);
            assert_eq!(
                daemon
                    .services
                    .lock()
                    .get("reload-activate")
                    .unwrap()
                    .protocol_state(),
                ServiceState::Stopped
            );
        }
        close(&daemon).await;
    }

    #[tokio::test]
    async fn reload_transfers_queued_socket_and_retires_removed_service() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let p = port();
        write_service(dir.path(), "reload-old", &[(p, "before")]);
        assert!(daemon.handle_reload().await.success);
        let old = crate::activation::service_listener_fds("reload-old").remove(0);
        let identity = fd_identity(&old.fd);
        drop(old);
        // Keep a connection queued across ownership transfer. The async handler
        // has not run yet on this current-thread runtime.
        let connection = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, p)).unwrap();
        std::fs::remove_file(dir.path().join("reload-old.toml")).unwrap();
        write_service(dir.path(), "reload-new", &[(p, "after")]);
        let reply = daemon.handle_reload().await;
        assert!(reply.success, "{reply:?}");
        assert!(!daemon.configs.lock().contains_key("reload-old"));
        assert!(crate::activation::service_listener_fds("reload-old").is_empty());
        let new = crate::activation::service_listener_fds("reload-new").remove(0);
        assert_eq!(fd_identity(&new.fd), identity);
        assert_eq!(new.name.as_deref(), Some("after"));
        assert!(crate::activation::has_pending_connection(
            new.fd.as_raw_fd()
        ));
        drop(new);
        drop(connection);
        std::fs::remove_file(dir.path().join("reload-new.toml")).unwrap();
        assert!(daemon.handle_reload().await.success);
        assert!(crate::activation::service_listener_fds("reload-new").is_empty());
        assert!(
            std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, p)),
                Duration::from_millis(100),
            )
            .is_err()
        );
        close(&daemon).await;
    }

    #[tokio::test]
    async fn reload_preserves_descriptors_when_names_and_order_change() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let (a, b) = (port(), port());
        write_service(dir.path(), "reload-order", &[(a, "a"), (b, "b")]);
        assert!(daemon.handle_reload().await.success);
        let original = crate::activation::service_listener_fds("reload-order");
        let identities: Vec<_> = original.iter().map(|f| fd_identity(&f.fd)).collect();
        drop(original);
        write_service(dir.path(), "reload-order", &[(b, "second"), (a, "first")]);
        assert!(daemon.handle_reload().await.success);
        let updated = crate::activation::service_listener_fds("reload-order");
        assert_eq!(fd_identity(&updated[0].fd), identities[1]);
        assert_eq!(fd_identity(&updated[1].fd), identities[0]);
        assert_eq!(updated[0].name.as_deref(), Some("second"));
        assert_eq!(updated[1].name.as_deref(), Some("first"));
        drop(updated);
        close(&daemon).await;
    }

    #[tokio::test]
    async fn reload_keeps_malformed_unit_and_applies_other_changes() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        write_service(dir.path(), "reload-malformed", &[(port(), "http")]);
        assert!(daemon.handle_reload().await.success);
        let before = daemon
            .configs
            .lock()
            .get("reload-malformed")
            .unwrap()
            .clone();
        let original = crate::activation::service_listener_fds("reload-malformed");
        let identity = fd_identity(&original[0].fd);
        drop(original);
        std::fs::write(dir.path().join("reload-malformed.toml"), "[Service\n").unwrap();
        write_service(dir.path(), "reload-other", &[(port(), "other")]);
        assert!(daemon.handle_reload().await.success);
        assert!(daemon.configs.lock().contains_key("reload-other"));
        assert_eq!(
            crate::activation::service_listener_fds("reload-other").len(),
            1
        );
        assert_eq!(daemon.configs.lock().get("reload-malformed"), Some(&before));
        let after = crate::activation::service_listener_fds("reload-malformed");
        assert_eq!(fd_identity(&after[0].fd), identity);
        drop(after);
        close(&daemon).await;
    }

    #[tokio::test]
    async fn reload_transfers_unix_path_and_does_not_unlink_replacement() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let path = dir.path().join("service.sock");
        let socket = format!(
            "[[Socket.Listen]]\nType = \"stream\"\nAddress = {:?}\nName = \"jsonl\"\n",
            path.display().to_string()
        );
        write_service(dir.path(), "reload-unix-old", &[]);
        let old = dir.path().join("reload-unix-old.toml");
        let text = std::fs::read_to_string(&old).unwrap() + &socket;
        std::fs::write(&old, &text).unwrap();
        assert!(daemon.handle_reload().await.success);
        let inode = std::fs::metadata(&path).unwrap().ino();
        std::fs::remove_file(&old).unwrap();
        let new = dir.path().join("reload-unix-new.toml");
        std::fs::write(&new, text).unwrap();
        assert!(daemon.handle_reload().await.success);
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        assert!(crate::activation::service_listener_fds("reload-unix-old").is_empty());
        assert_eq!(
            crate::activation::service_listener_fds("reload-unix-new").len(),
            1
        );
        // Another owner replaces the pathname after our bind. Retiring our old
        // descriptor must not unlink that new socket.
        std::fs::remove_file(&path).unwrap();
        let replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::fs::remove_file(new).unwrap();
        assert!(daemon.handle_reload().await.success);
        assert!(path.exists());
        drop(replacement);
        close(&daemon).await;
    }

    #[tokio::test]
    async fn reload_bind_failure_keeps_partial_service_inactive_until_retry() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        use tokio::io::AsyncReadExt;
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let available = port();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let blocked = occupied.local_addr().unwrap().port();
        write_service(
            dir.path(),
            "reload-partial",
            &[(available, "one"), (blocked, "two")],
        );
        let path = dir.path().join("reload-partial.toml");
        let text = std::fs::read_to_string(&path).unwrap()
            .replace("/bin/sleep 60", &format!("{} --ignored --exact daemon::reload_tests::reload_activation_child", std::env::current_exe().unwrap().display()))
            .replace("[Environment]", "[Environment]\nMESH_INIT_TEST_FD_REPLY = \"yes\"\nMESH_INIT_TEST_LISTEN_FDS = \"2\"");
        std::fs::write(path, text).unwrap();
        assert!(!daemon.handle_reload().await.success);
        let mut connection =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, available))
                .await
                .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!daemon.services.lock().contains_key("reload-partial"));
        drop(occupied);
        assert!(daemon.handle_reload().await.success);
        let mut reply = [0; 9];
        tokio::time::timeout(Duration::from_secs(5), connection.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"activated");
        let pid = daemon
            .services
            .lock()
            .get("reload-partial")
            .unwrap()
            .pid
            .unwrap();
        let mut status = 0;
        assert_eq!(
            unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
            pid as libc::pid_t
        );
        assert_eq!(status, 0);
        daemon.handle_child_exit(pid, 0);
        close(&daemon).await;
    }

    #[tokio::test]
    async fn reload_reports_bind_failure_and_retries_unchanged_config() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = occupied.local_addr().unwrap().port();
        write_service(dir.path(), "reload-bind", &[(p, "http")]);
        let reply = daemon.handle_reload().await;
        assert!(!reply.success);
        assert!(reply.error.unwrap().contains("reload-bind"));
        assert!(crate::activation::service_listener_fds("reload-bind").is_empty());
        drop(occupied);
        let reply = daemon.handle_reload().await;
        assert!(reply.success, "{reply:?}");
        assert_eq!(
            crate::activation::service_listener_fds("reload-bind").len(),
            1
        );
        close(&daemon).await;
    }

    #[tokio::test]
    async fn reload_refuses_transfer_when_old_child_stop_policy_cannot_guarantee_exit() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        for (index, policy) in ["KillMode = \"none\"", "SendSIGKILL = false"]
            .iter()
            .enumerate()
        {
            let dir = tempfile::tempdir().unwrap();
            let daemon = daemon(dir.path());
            let name = format!("reload-stop-proof-{index}");
            let replacement = format!("reload-stop-new-{index}");
            let p = port();
            write_service(dir.path(), &name, &[(p, "old")]);
            let path = dir.path().join(format!("{name}.toml"));
            let text = std::fs::read_to_string(&path)
                .unwrap()
                .replace("[Service]", &format!("[Service]\n{policy}"));
            std::fs::write(&path, text).unwrap();
            assert!(daemon.handle_reload().await.success);
            let cfg = daemon.configs.lock().get(&name).unwrap().clone();
            let fds = crate::activation::service_listener_fds(&name);
            let identity = fd_identity(&fds[0].fd);
            let pid = daemon
                .start_service_with_config(
                    cfg.clone(),
                    Some(crate::process::ActivationFd::Listen(fds)),
                )
                .await
                .unwrap();
            let pidfd = process::open_pidfd(pid).unwrap();
            std::fs::remove_file(path).unwrap();
            write_service(dir.path(), &replacement, &[(p, "new")]);
            let reply = daemon.handle_reload().await;
            assert!(!reply.success);
            assert!(reply.error.unwrap().contains("stop it first"));
            assert_eq!(daemon.configs.lock().get(&name), Some(&cfg));
            assert!(!daemon.configs.lock().contains_key(&replacement));
            assert!(crate::activation::service_listener_fds(&replacement).is_empty());
            let old = crate::activation::service_listener_fds(&name);
            assert_eq!(fd_identity(&old[0].fd), identity);
            drop(old);
            let mut poll = libc::pollfd {
                fd: pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            assert_eq!(
                unsafe { libc::poll(&mut poll, 1, 0) },
                0,
                "old child must still be alive"
            );
            process::send_signal_pidfd(Some(&pidfd), pid, libc::SIGKILL).unwrap();
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                pid as libc::pid_t
            );
            daemon.handle_child_exit(pid, -libc::SIGKILL);
            close(&daemon).await;
        }
    }

    #[tokio::test]
    async fn reload_stops_removed_child_before_releasing_its_listener() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let daemon = daemon(dir.path());
        let p = port();
        write_service(dir.path(), "reload-running", &[(p, "http")]);
        assert!(daemon.handle_reload().await.success);
        let cfg = daemon.configs.lock().get("reload-running").unwrap().clone();
        let fds = crate::activation::service_listener_fds("reload-running");
        let pid = daemon
            .start_service_with_config(cfg, Some(crate::process::ActivationFd::Listen(fds)))
            .await
            .unwrap();
        std::fs::remove_file(dir.path().join("reload-running.toml")).unwrap();
        let reply = daemon.handle_reload().await;
        assert!(reply.success, "{reply:?}");
        assert!(!daemon.services.lock().contains_key("reload-running"));
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        assert!(std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, p)).is_ok());
        close(&daemon).await;
    }

    #[test]
    fn require_exec_authorized_enforces_uid_policy() {
        let current_uid = unsafe { libc::getuid() };
        assert!(require_exec_authorized(0).is_ok());
        assert!(require_exec_authorized(current_uid).is_ok());
        if current_uid != 0 {
            assert!(require_exec_authorized(current_uid.saturating_add(1)).is_err());
        } else {
            assert!(require_exec_authorized(1000).is_err());
            assert!(require_exec_authorized(mesh::auth::ADMIN_UID).is_err());
            assert!(require_exec_authorized(150).is_err());
            assert!(require_exec_authorized(65534).is_err());
        }
    }

    #[test]
    fn schedule_exec_validates_builds_response_and_rejects_second_request() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("new-init");
        std::fs::write(&target, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: dir.path().join("control.sock").display().to_string(),
        });
        let current_uid = unsafe { libc::getuid() };

        // Unauthorized peer is rejected before scheduling anything.
        if current_uid != 0 {
            let denied = daemon.schedule_exec(
                crate::exec::ExecRequest {
                    command: Some(target.display().to_string()),
                    ..Default::default()
                },
                current_uid.saturating_add(1),
            );
            assert!(denied.is_err());
            assert!(!daemon.has_exec_target());
        }

        let (resp, stop_services) = daemon
            .schedule_exec(
                crate::exec::ExecRequest {
                    command: Some(target.display().to_string()),
                    args: Some(vec!["--unit=multi-user.target".to_string()]),
                    stop_services: Some(false),
                    ..Default::default()
                },
                current_uid,
            )
            .unwrap();
        assert!(resp.success);
        assert!(!stop_services);
        let data = resp.data.unwrap();
        assert_eq!(data["command"], target.display().to_string());
        assert_eq!(
            data["args"],
            serde_json::json!(["--unit=multi-user.target"])
        );
        assert_eq!(data["pid"], std::process::id());
        assert_eq!(data["stop_services"], false);
        assert!(daemon.has_exec_target());

        // Second exec request while one is already scheduled is rejected.
        let second = daemon.schedule_exec(
            crate::exec::ExecRequest {
                command: Some(target.display().to_string()),
                ..Default::default()
            },
            current_uid,
        );
        assert!(second.is_err());
        assert!(daemon.take_exec_target().is_some());
    }

    #[test]
    fn schedule_exec_rejects_pivot_in_vm_mode() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: dir.path().join("control.sock").display().to_string(),
        });
        daemon.set_vm_mode(true);
        let current_uid = unsafe { libc::getuid() };
        let denied = daemon
            .schedule_exec(crate::exec::ExecRequest::default(), current_uid)
            .unwrap_err();
        assert!(!denied.success);
        assert!(
            denied
                .error
                .as_deref()
                .is_some_and(|e| e.contains("VM mode")),
            "{denied:?}"
        );
        assert!(!daemon.has_exec_target());
        assert!(!*daemon.shutdown_tx.borrow());
    }

    #[tokio::test]
    async fn config_dir_add_list_reload_and_remove_stops_running_services() {
        let _net = NETWORK_TEST_LOCK.lock().await;
        let tmp = tempfile::tempdir().unwrap();
        let core_dir = tmp.path().join("core");
        let extra_dir = tmp.path().join("extra");
        std::fs::create_dir_all(&core_dir).unwrap();
        std::fs::create_dir_all(&extra_dir).unwrap();
        std::fs::write(
            core_dir.join("core-svc.toml"),
            "[Service]\nExecStart = \"/bin/true\"\n",
        )
        .unwrap();

        let daemon = daemon(&core_dir);
        assert!(daemon.handle_reload().await.success);

        let p = port();
        std::fs::write(
            extra_dir.join("dyn-runner.toml"),
            format!(
                "[Service]\nType = \"exec\"\nExecStart = \"/bin/sleep 60\"\n[Environment]\nHOME = {:?}\n",
                extra_dir.display().to_string()
            ),
        )
        .unwrap();
        write_service(&extra_dir, "dyn-sock", &[(p, "http")]);

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let add_resp = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("add".into()),
                    dir: Some(extra_dir.display().to_string()),
                    uid: None,
                    gid: None,
                    root_dir: None,
                    workdir: None,
                },
                uid,
                gid,
            )
            .await;
        assert!(add_resp.success, "{add_resp:?}");
        let add_data = add_resp.data.unwrap();
        assert_eq!(add_data["action"], "add");
        assert_eq!(
            add_data["services"],
            serde_json::json!(["dyn-runner", "dyn-sock"])
        );

        let pid = daemon
            .services
            .lock()
            .get("dyn-runner")
            .and_then(|proc| proc.pid)
            .expect("dyn-runner should autostart with a live PID");
        assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());
        assert!(
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, p)).is_err(),
            "dyn-sock listener port should be bound"
        );

        let list_resp = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("list".into()),
                    dir: None,
                    uid: None,
                    gid: None,
                    root_dir: None,
                    workdir: None,
                },
                uid,
                gid,
            )
            .await;
        assert!(list_resp.success, "{list_resp:?}");
        let listed_dirs: Vec<String> = list_resp.data.unwrap()["dirs"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["dir"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(
            listed_dirs,
            vec![
                core_dir.display().to_string(),
                extra_dir.display().to_string()
            ]
        );

        std::fs::write(
            extra_dir.join("dyn-added.toml"),
            "[Service]\nExecStart = \"/bin/true\"\n",
        )
        .unwrap();
        assert!(daemon.handle_reload().await.success);
        assert!(daemon.configs.lock().contains_key("dyn-added"));

        let remove_resp = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("remove".into()),
                    dir: Some(extra_dir.display().to_string()),
                    uid: None,
                    gid: None,
                    root_dir: None,
                    workdir: None,
                },
                uid,
                gid,
            )
            .await;
        assert!(remove_resp.success, "{remove_resp:?}");
        let remove_data = remove_resp.data.unwrap();
        assert_eq!(remove_data["action"], "remove");
        assert_eq!(remove_data["stopped"], serde_json::json!(["dyn-runner"]));
        assert_eq!(
            remove_data["removed"],
            serde_json::json!(["dyn-added", "dyn-runner", "dyn-sock"])
        );
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        assert!(std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, p)).is_ok());
        assert!(!daemon.configs.lock().contains_key("dyn-runner"));
        assert!(!daemon.services.lock().contains_key("dyn-runner"));
        assert!(daemon.configs.lock().contains_key("core-svc"));

        close(&daemon).await;
    }

    #[tokio::test]
    async fn config_dir_applies_uid_gid_root_dir_and_workdir_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let dir1 = tmp.path().join("restricted");
        let dir2 = tmp.path().join("local-wd");
        let root_dir = tmp.path().join("rootfs");
        let work_dir = tmp.path().join("workdir");
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        std::fs::write(
            dir1.join("unit-default.toml"),
            r#"
[Service]
ExecStart = "/bin/true"
User = "0"
Group = "0"
SupplementaryGroups = ["0"]
AmbientCapabilities = ["CAP_NET_BIND_SERVICE"]
"#,
        )
        .unwrap();
        std::fs::write(
            dir1.join("unit-custom.toml"),
            r#"
[Service]
ExecStart = "/bin/true"
WorkingDirectory = "/explicit"
"#,
        )
        .unwrap();

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: tmp.path().join("control.sock").display().to_string(),
        });
        let current_uid = unsafe { libc::getuid() };
        let current_gid = unsafe { libc::getgid() };

        let add1 = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("add".into()),
                    dir: Some(dir1.display().to_string()),
                    uid: Some(2345),
                    gid: None,
                    root_dir: Some(root_dir.display().to_string()),
                    workdir: Some("/app".into()),
                },
                current_uid,
                current_gid,
            )
            .await;
        assert!(add1.success, "{add1:?}");

        {
            let configs = daemon.configs.lock();
            let u1 = configs.get("unit-default").unwrap();
            assert_eq!(u1.uid, Some(2345));
            assert_eq!(
                u1.gid,
                Some(config::resolve_primary_gid(2345).unwrap_or(2345))
            );
            assert!(u1.user.is_none());
            assert!(u1.group.is_none());
            assert!(u1.supplementary_groups.is_empty());
            assert!(u1.ambient_capabilities.is_empty());
            assert_eq!(
                u1.root_directory.as_deref(),
                Some(root_dir.to_string_lossy().as_ref())
            );
            assert_eq!(u1.working_directory.as_deref(), Some("/app"));

            let u2 = configs.get("unit-custom").unwrap();
            assert_eq!(u2.uid, Some(2345));
            assert_eq!(
                u2.root_directory.as_deref(),
                Some(root_dir.to_string_lossy().as_ref())
            );
            assert_eq!(u2.working_directory.as_deref(), Some("/explicit"));
        }

        // Re-adding the same directory updates options in place.
        let update1 = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("add".into()),
                    dir: Some(dir1.display().to_string()),
                    uid: Some(2345),
                    gid: Some(3456),
                    root_dir: Some(root_dir.display().to_string()),
                    workdir: Some("/app".into()),
                },
                current_uid,
                current_gid,
            )
            .await;
        assert!(update1.success, "{update1:?}");
        assert_eq!(daemon.config_dirs.lock().len(), 1);
        assert_eq!(
            daemon.configs.lock().get("unit-default").unwrap().gid,
            Some(3456)
        );

        // Verify handle_start preserves directory policy when reloading source_path.
        std::fs::write(
            dir2.join("start-svc.toml"),
            format!(
                "[Service]\nExecStart = \"/bin/true\"\n[Environment]\nHOME = {:?}\n",
                tmp.path().display().to_string()
            ),
        )
        .unwrap();
        let add2 = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("add".into()),
                    dir: Some(dir2.display().to_string()),
                    uid: Some(current_uid),
                    gid: Some(current_gid),
                    root_dir: None,
                    workdir: Some(work_dir.display().to_string()),
                },
                current_uid,
                current_gid,
            )
            .await;
        assert!(add2.success, "{add2:?}");

        std::fs::write(
            dir2.join("start-svc.toml"),
            format!(
                "[Service]\nExecStart = \"/bin/sh -c 'pwd > started.txt'\"\n[Environment]\nHOME = {:?}\n",
                tmp.path().display().to_string()
            ),
        )
        .unwrap();
        let start_resp = daemon
            .handle_request(
                Request::Start {
                    name: "start-svc".into(),
                    args: vec![],
                    env: HashMap::new(),
                    context: None,
                },
                current_uid,
                current_gid,
            )
            .await;
        assert!(start_resp.success, "{start_resp:?}");
        {
            let configs = daemon.configs.lock();
            let reloaded = configs.get("start-svc").unwrap();
            assert_eq!(reloaded.uid, Some(current_uid));
            assert_eq!(reloaded.gid, Some(current_gid));
            assert_eq!(
                reloaded.working_directory.as_deref(),
                Some(work_dir.to_string_lossy().as_ref())
            );
        }
        let out_file = work_dir.join("started.txt");
        for _ in 0..80 {
            if std::fs::read_to_string(&out_file).is_ok_and(|s| !s.trim().is_empty()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let recorded = std::fs::read_to_string(&out_file).unwrap();
        assert_eq!(
            std::fs::canonicalize(recorded.trim()).unwrap(),
            std::fs::canonicalize(&work_dir).unwrap()
        );

        close(&daemon).await;
    }

    #[tokio::test]
    async fn config_dir_uid_scoped_cannot_hijack_core_or_other_uid_services() {
        let tmp = tempfile::tempdir().unwrap();
        let core_dir = tmp.path().join("core");
        let uid_dir_1 = tmp.path().join("uid1");
        let uid_dir_2 = tmp.path().join("uid2");
        std::fs::create_dir_all(&core_dir).unwrap();
        std::fs::create_dir_all(&uid_dir_1).unwrap();
        std::fs::create_dir_all(&uid_dir_2).unwrap();

        std::fs::write(
            core_dir.join("core-svc.toml"),
            "[Service]\nExecStart = \"/bin/true\"\n",
        )
        .unwrap();

        let daemon = daemon(&core_dir);
        assert!(daemon.handle_reload().await.success);

        std::fs::write(
            uid_dir_1.join("shared.toml"),
            "[Service]\nExecStart = \"/bin/true\"\n",
        )
        .unwrap();
        std::fs::write(
            uid_dir_1.join("core-svc.toml"),
            "[Service]\nExecStart = \"/bin/false\"\n",
        )
        .unwrap();

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let conflict_core = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("add".into()),
                    dir: Some(uid_dir_1.display().to_string()),
                    uid: Some(2001),
                    gid: None,
                    root_dir: None,
                    workdir: None,
                },
                uid,
                gid,
            )
            .await;
        assert!(!conflict_core.success);
        assert!(
            conflict_core
                .error
                .as_deref()
                .unwrap_or("")
                .contains("conflicts"),
            "{conflict_core:?}"
        );
        assert_eq!(daemon.config_dirs.lock().len(), 1);

        std::fs::remove_file(uid_dir_1.join("core-svc.toml")).unwrap();
        let add_u1 = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("add".into()),
                    dir: Some(uid_dir_1.display().to_string()),
                    uid: Some(2001),
                    gid: None,
                    root_dir: None,
                    workdir: None,
                },
                uid,
                gid,
            )
            .await;
        assert!(add_u1.success, "{add_u1:?}");
        assert_eq!(
            add_u1.data.unwrap()["services"],
            serde_json::json!(["shared"])
        );

        std::fs::write(
            uid_dir_2.join("shared.toml"),
            "[Service]\nExecStart = \"/bin/true\"\n",
        )
        .unwrap();
        let conflict_uid = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("add".into()),
                    dir: Some(uid_dir_2.display().to_string()),
                    uid: Some(2002),
                    gid: None,
                    root_dir: None,
                    workdir: None,
                },
                uid,
                gid,
            )
            .await;
        assert!(!conflict_uid.success);
        assert_eq!(daemon.config_dirs.lock().len(), 2);

        // Subsequent core reload skips colliding or malformed user units cleanly.
        std::fs::write(
            uid_dir_1.join("core-svc.toml"),
            "[Service]\nExecStart = \"/bin/false\"\n",
        )
        .unwrap();
        std::fs::write(uid_dir_1.join("broken.toml"), "[Service\n").unwrap();
        let reload = daemon.handle_reload().await;
        assert!(reload.success, "{reload:?}");
        {
            let configs = daemon.configs.lock();
            let core_svc = configs.get("core-svc").unwrap();
            assert_eq!(core_svc.command, "/bin/true");
            assert!(core_svc.uid.is_none());
            assert!(configs.contains_key("shared"));
        }

        close(&daemon).await;
    }

    #[tokio::test]
    async fn config_dir_validates_auth_and_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let existing_dir = tmp.path().join("existing");
        std::fs::create_dir_all(&existing_dir).unwrap();
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: tmp.path().join("control.sock").display().to_string(),
        });
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        let list_unauth = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("list".into()),
                    dir: None,
                    uid: None,
                    gid: None,
                    root_dir: None,
                    workdir: None,
                },
                65534,
                65534,
            )
            .await;
        assert!(list_unauth.success, "{list_unauth:?}");

        for action in ["add", "remove"] {
            let denied = daemon
                .handle_request(
                    Request::ConfigDir {
                        action: Some(action.into()),
                        dir: Some(existing_dir.display().to_string()),
                        uid: None,
                        gid: None,
                        root_dir: None,
                        workdir: None,
                    },
                    65534,
                    65534,
                )
                .await;
            assert!(!denied.success);
            assert!(
                denied
                    .error
                    .as_deref()
                    .unwrap_or("")
                    .contains("permission denied"),
                "{denied:?}"
            );
        }

        let cases = [
            Request::ConfigDir {
                action: Some("add".into()),
                dir: None,
                uid: None,
                gid: None,
                root_dir: None,
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("add".into()),
                dir: Some("rel/path".into()),
                uid: None,
                gid: None,
                root_dir: None,
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("add".into()),
                dir: Some("/nonexistent/mesh-init-config-dir".into()),
                uid: None,
                gid: None,
                root_dir: None,
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("add".into()),
                dir: Some("/tmp/../tmp".into()),
                uid: None,
                gid: None,
                root_dir: None,
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("add".into()),
                dir: Some(existing_dir.display().to_string()),
                uid: None,
                gid: None,
                root_dir: Some("/".into()),
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("add".into()),
                dir: Some(existing_dir.display().to_string()),
                uid: None,
                gid: None,
                root_dir: Some("/tmp/../etc".into()),
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("add".into()),
                dir: Some(existing_dir.display().to_string()),
                uid: None,
                gid: None,
                root_dir: Some("/nonexistent/mesh-init-root".into()),
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("add".into()),
                dir: Some(existing_dir.display().to_string()),
                uid: None,
                gid: None,
                root_dir: None,
                workdir: Some("relative".into()),
            },
            Request::ConfigDir {
                action: Some("remove".into()),
                dir: None,
                uid: None,
                gid: None,
                root_dir: None,
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("remove".into()),
                dir: Some("/tmp/unregistered-dir".into()),
                uid: None,
                gid: None,
                root_dir: None,
                workdir: None,
            },
            Request::ConfigDir {
                action: Some("frobnicate".into()),
                dir: None,
                uid: None,
                gid: None,
                root_dir: None,
                workdir: None,
            },
        ];

        for req in cases {
            let resp = daemon.handle_request(req, uid, gid).await;
            assert!(!resp.success, "expected validation failure, got {resp:?}");
        }

        close(&daemon).await;
    }

    #[tokio::test]
    async fn config_dir_add_runs_with_applied_workdir() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("cfg");
        let work_dir = tmp.path().join("work");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();

        std::fs::write(
            cfg_dir.join("wd-probe.toml"),
            format!(
                "[Service]\nType = \"oneshot\"\nExecStart = \"/bin/sh -c 'pwd > out.txt'\"\n[Environment]\nHOME = {:?}\n",
                tmp.path().display().to_string()
            ),
        )
        .unwrap();

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: tmp.path().join("control.sock").display().to_string(),
        });
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };

        let resp = daemon
            .handle_request(
                Request::ConfigDir {
                    action: Some("add".into()),
                    dir: Some(cfg_dir.display().to_string()),
                    uid: Some(uid),
                    gid: Some(gid),
                    root_dir: None,
                    workdir: Some(work_dir.display().to_string()),
                },
                uid,
                gid,
            )
            .await;
        assert!(resp.success, "{resp:?}");

        let out_file = work_dir.join("out.txt");
        for _ in 0..120 {
            if std::fs::read_to_string(&out_file).is_ok_and(|s| !s.trim().is_empty()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let content = std::fs::read_to_string(&out_file)
            .expect("wd-probe should write out.txt inside applied workdir");
        assert_eq!(
            std::fs::canonicalize(content.trim()).unwrap(),
            std::fs::canonicalize(&work_dir).unwrap()
        );

        close(&daemon).await;
    }

    #[test]
    fn require_admin_or_root_matches_daemon_admin_policy() {
        assert!(require_admin_or_root_for(0, 0).is_ok());
        assert!(require_admin_or_root_for(mesh::auth::ADMIN_UID, 0).is_ok());
        assert!(require_admin_or_root_for(424_242, 0).is_err());

        assert!(require_admin_or_root_for(0, 1005).is_ok());
        assert!(require_admin_or_root_for(1005, 1005).is_ok());
        assert!(require_admin_or_root_for(2005, 1005).is_err());
    }

    #[test]
    fn prepare_activation_enforces_owner_and_privileged_uid() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: "/tmp/mesh-init-test-prepare-activation-auth.sock".to_string(),
        });
        let mut cfg = AppConfig::default();
        cfg.name = "owned".to_string();
        cfg.uid = Some(5000);
        cfg.gid = Some(5001);
        daemon.configs.lock().insert("owned".to_string(), cfg);

        let ctx = || ActivationContext {
            kind: "ssh".to_string(),
            user: "alice".to_string(),
            ..Default::default()
        };

        let denied_other = daemon.prepare_activation_context("owned".to_string(), ctx(), 6000, 6000);
        assert!(!denied_other.success);
        assert!(
            denied_other
                .error
                .as_deref()
                .is_some_and(|e| e.contains("permission denied"))
        );
        assert!(daemon.take_activation_context("owned").is_none());

        let denied_gid = daemon.prepare_activation_context("owned".to_string(), ctx(), 5000, 6000);
        assert!(!denied_gid.success);
        assert!(daemon.take_activation_context("owned").is_none());

        let denied_unknown =
            daemon.prepare_activation_context("unknown".to_string(), ctx(), 424_242, 424_242);
        assert!(!denied_unknown.success);
        assert!(
            denied_unknown
                .error
                .as_deref()
                .is_some_and(|e| e.contains("permission denied"))
        );
        assert!(daemon.take_activation_context("unknown").is_none());

        let allowed_owner =
            daemon.prepare_activation_context("owned".to_string(), ctx(), 5000, 5001);
        assert!(allowed_owner.success, "{allowed_owner:?}");
        assert_eq!(daemon.take_activation_context("owned").unwrap().user, "alice");

        let allowed_priv = daemon.prepare_activation_context("owned".to_string(), ctx(), 0, 0);
        assert!(allowed_priv.success, "{allowed_priv:?}");
        assert_eq!(daemon.take_activation_context("owned").unwrap().user, "alice");
    }
}
