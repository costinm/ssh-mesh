//! Supervisor-level `mesh-init.toml` configuration matching `proto/mesh-init.proto::MeshInitConfig`.
//!
//! Loaded once at startup (optional `/home/admin/etc/mesh-init.toml` for root or
//! `$HOME/etc/mesh-init.toml` for non-root). Environment variables always override
//! values from `mesh-init.toml` (`env > config > built-in default`).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::ConfigDirEntry;
use crate::pressure::PressurePolicy;

static INSTALLED_CONFIG: OnceLock<MeshInitConfig> = OnceLock::new();

/// Memory and CPU PSI pressure policy thresholds (`[pressure]` in `mesh-init.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct PressurePolicyConfig {
    pub entry_low: Option<f64>,
    pub entry_medium: Option<f64>,
    pub entry_high: Option<f64>,
    pub entry_critical: Option<f64>,
    pub exit_avg60: Option<f64>,
    pub hold_secs: Option<u64>,
    pub cooldown_secs: Option<u64>,
    pub reserve_ratio: Option<f64>,
    pub busy_stop_priority: Option<u32>,
    pub cpu_freeze_avg10: Option<f64>,
}

/// Supervisor concurrency limits (`[limits]` in `mesh-init.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct SupervisorLimits {
    pub max_activation_children: Option<u32>,
    pub max_control_connections: Option<u32>,
}

/// Well-known host role UIDs (`[identities.roles]` in `mesh-init.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct PrivilegedUidsConfig {
    pub system_uid: Option<u32>,
    pub ssh_mesh_uid: Option<u32>,
    pub shell_uid: Option<u32>,
}

/// Supervisor privilege and UID allocation settings (`[identities]` in `mesh-init.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct SupervisorIdentities {
    pub roles: PrivilegedUidsConfig,
    pub privileged_uids: Vec<u32>,
    pub ui_uid: Option<u32>,
    pub uidmap_path: Option<String>,
    pub uid_min: Option<u32>,
    pub uid_max: Option<u32>,
}

/// Supervisor runtime paths and kernel event listeners (`[runtime]` in `mesh-init.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct SupervisorRuntime {
    pub config_dir: Option<String>,
    pub fallback_dir: Option<String>,
    pub jobs_dir: Option<String>,
    pub control_socket: Option<String>,
    pub seqpacket_socket: Option<String>,
    pub compartment_dir: Option<String>,
    pub run_user_base: Option<String>,
    pub tun_control_socket: Option<String>,
    pub reap_all: bool,
    pub rtnetlink: Option<bool>,
    pub uevent_group: Option<u32>,
    pub defaults_dir: Option<String>,
    pub seed: Option<bool>,
    pub config_dirs: Vec<ConfigDirEntry>,
}

/// PID 1 VM boot settings (`[vm_boot]` in `mesh-init.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct VmBootConfig {
    pub enabled: bool,
    pub ip: Option<String>,
    pub gateway: Option<String>,
}

/// Top-level `mesh-init` supervisor configuration (`mesh-init.toml`).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct MeshInitConfig {
    pub pressure: PressurePolicyConfig,
    pub limits: SupervisorLimits,
    pub identities: SupervisorIdentities,
    pub dangerous_env: Vec<String>,
    pub runtime: SupervisorRuntime,
    pub vm_boot: VmBootConfig,
    pub logging: mesh::logging::LogConfig,
}

impl MeshInitConfig {
    /// Parse a `mesh-init.toml` string.
    pub fn parse_toml(text: &str) -> Result<Self> {
        toml::from_str(text).context("parse mesh-init.toml")
    }

    /// Resolve effective [`PressurePolicy`] with precedence `MESH_INIT_PSI_* env > config > default`.
    pub fn effective_pressure_policy(&self) -> PressurePolicy {
        PressurePolicy::default()
            .with_config(&self.pressure)
            .from_env()
    }

    /// Apply configured values as process environment defaults (only when the matching
    /// env var is currently unset or empty, preserving `env > config > default`).
    ///
    /// # Safety
    /// Must be called during early startup before spawning worker threads.
    pub unsafe fn apply_env_defaults(&self) {
        fn set_if_unset(key: &str, value: &str) {
            if value.is_empty() {
                return;
            }
            if std::env::var_os(key).is_none_or(|v| v.is_empty()) {
                // SAFETY: caller guarantees single-threaded startup before runtime/thread creation.
                unsafe { std::env::set_var(key, value) };
            }
        }

        if let Some(v) = self.limits.max_activation_children {
            set_if_unset("MESH_INIT_MAX_ACTIVATION_CHILDREN", &v.to_string());
        }
        if let Some(v) = self.limits.max_control_connections {
            set_if_unset("MESH_INIT_MAX_CONTROL_CONNECTIONS", &v.to_string());
        }
        if let Some(v) = self.identities.roles.system_uid {
            set_if_unset("MESH_SYSTEM_UID", &v.to_string());
        }
        if let Some(v) = self.identities.roles.ssh_mesh_uid {
            set_if_unset("MESH_SSH_MESH_UID", &v.to_string());
        }
        if let Some(v) = self.identities.roles.shell_uid {
            set_if_unset("MESH_SHELL_UID", &v.to_string());
        }
        if !self.identities.privileged_uids.is_empty() {
            let joined = self
                .identities
                .privileged_uids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            set_if_unset("MESH_INIT_PRIVILEGED_UIDS", &joined);
        }
        if let Some(v) = self.identities.ui_uid {
            set_if_unset("MESH_INIT_UI_UID", &v.to_string());
        }
        if let Some(v) = self.identities.uidmap_path.as_deref() {
            set_if_unset("MESH_INIT_UIDMAP", v);
        }
        if let Some(v) = self.identities.uid_min {
            set_if_unset("MESH_INIT_UID_MIN", &v.to_string());
        }
        if let Some(v) = self.identities.uid_max {
            set_if_unset("MESH_INIT_UID_MAX", &v.to_string());
        }
        if !self.dangerous_env.is_empty() {
            set_if_unset("MESH_DANGEROUS_ENV", &self.dangerous_env.join(","));
        }
        if let Some(v) = self.runtime.config_dir.as_deref() {
            set_if_unset("MESH_INIT_DIR", v);
        }
        if let Some(v) = self.runtime.fallback_dir.as_deref() {
            set_if_unset("MESH_INIT_FALLBACK_DIR", v);
        }
        if let Some(v) = self.runtime.jobs_dir.as_deref() {
            set_if_unset("MESH_INIT_JOBS_DIR", v);
        }
        if let Some(v) = self.runtime.control_socket.as_deref() {
            set_if_unset("MESH_INIT_SOCK", v);
        }
        if let Some(v) = self.runtime.seqpacket_socket.as_deref() {
            set_if_unset("MESH_INIT_SEQPACKET_SOCK", v);
        }
        if let Some(v) = self.runtime.compartment_dir.as_deref() {
            set_if_unset("MESH_INIT_COMPARTMENT_DIR", v);
        }
        if let Some(v) = self.runtime.run_user_base.as_deref() {
            set_if_unset("MESH_RUN_USER_BASE", v);
        }
        if let Some(v) = self.runtime.tun_control_socket.as_deref() {
            set_if_unset("MESH_TUN_CONTROL_SOCKET", v);
        }
        if self.runtime.reap_all {
            set_if_unset("MESH_INIT_REAP_ALL", "1");
        }
        if let Some(v) = self.runtime.rtnetlink {
            set_if_unset("MESH_INIT_RTNETLINK", if v { "1" } else { "0" });
        }
        if let Some(v) = self.runtime.uevent_group {
            set_if_unset("MESH_INIT_UEVENT_GROUP", &v.to_string());
        }
        if let Some(v) = self.runtime.defaults_dir.as_deref() {
            set_if_unset("MESH_INIT_DEFAULTS_DIR", v);
        }
        if let Some(v) = self.runtime.seed {
            set_if_unset("MESH_INIT_SEED", if v { "1" } else { "0" });
        }
        if let Some(dir) = self.logging.log_dir.as_deref() {
            if let Some(s) = dir.to_str() {
                set_if_unset("MESH_LOG_DIR", s);
            }
        }
        if let Some(name) = self.logging.log_name.as_deref() {
            set_if_unset("MESH_LOG_NAME", name);
        }
        if let Some(v) = self.logging.log_file_max_bytes.filter(|&v| v > 0) {
            set_if_unset("MESH_LOG_FILE_MAX_BYTES", &v.to_string());
        }
        if let Some(v) = self.logging.log_max_total_bytes.filter(|&v| v > 0) {
            set_if_unset("MESH_LOG_MAX_TOTAL_BYTES", &v.to_string());
        }
        if let Some(v) = self.logging.trace_level.as_deref() {
            set_if_unset("MESH_TRACE_LEVEL", v);
        }
    }
}

/// Default location of the optional supervisor config file (`mesh-init.toml`).
pub fn default_supervisor_config_path() -> PathBuf {
    if unsafe { libc::geteuid() } == 0 {
        mesh::paths::AppPaths::for_app("admin")
            .etc
            .join("mesh-init.toml")
    } else {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("etc/mesh-init.toml")
    }
}

/// Load `mesh-init.toml` from `path` (returning defaults if the file does not exist).
pub fn load_supervisor_config(path: &Path) -> Result<MeshInitConfig> {
    match std::fs::read_to_string(path) {
        Ok(text) => MeshInitConfig::parse_toml(&text)
            .with_context(|| format!("invalid supervisor config {}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(MeshInitConfig::default()),
        Err(err) => Err(err).with_context(|| format!("read supervisor config {}", path.display())),
    }
}

/// Load the default `mesh-init.toml` (if present), apply unset env defaults, and install it
/// process-wide. Must be called during single-threaded startup before spawning threads.
pub unsafe fn load_and_install_default() -> MeshInitConfig {
    let path = default_supervisor_config_path();
    let cfg = match load_supervisor_config(&path) {
        Ok(cfg) => cfg,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "supervisor_config_load_failed_using_defaults");
            MeshInitConfig::default()
        }
    };
    // SAFETY: caller guarantees single-threaded startup.
    unsafe { cfg.apply_env_defaults() };
    let _ = INSTALLED_CONFIG.set(cfg.clone());
    cfg
}

/// Return the effective [`PressurePolicy`] from installed `mesh-init.toml` + `MESH_INIT_PSI_*` env overrides.
pub fn effective_pressure_policy() -> PressurePolicy {
    INSTALLED_CONFIG
        .get()
        .map(MeshInitConfig::effective_pressure_policy)
        .unwrap_or_else(|| PressurePolicy::default().from_env())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mesh_init_toml_applies_all_pressure_fields_with_env_override() {
        let _guard = crate::env_lock().lock().unwrap();
        let toml = r#"
dangerous_env = ["SECRET_*", "LD_PRELOAD"]

[pressure]
entry_low = 7.5
entry_medium = 25.0
entry_high = 45.0
entry_critical = 70.0
exit_avg60 = 3.5
hold_secs = 90
cooldown_secs = 15
reserve_ratio = 0.75
busy_stop_priority = 400
cpu_freeze_avg10 = 55.0

[limits]
max_activation_children = 32
max_control_connections = 48

[identities]
privileged_uids = [0, 2900, 150]
ui_uid = 1001
uid_min = 3000
uid_max = 49999

[identities.roles]
system_uid = 1000
ssh_mesh_uid = 150
shell_uid = 2000

[runtime]
reap_all = true
rtnetlink = false
uevent_group = 0

[logging]
log_name = "supervisor.log"
log_file_max_bytes = 4194304
trace_level = "debug"
"#;
        let cfg = MeshInitConfig::parse_toml(toml).unwrap();
        assert_eq!(cfg.limits.max_activation_children, Some(32));
        assert_eq!(cfg.identities.ui_uid, Some(1001));
        assert_eq!(cfg.runtime.rtnetlink, Some(false));
        assert_eq!(cfg.logging.log_name.as_deref(), Some("supervisor.log"));

        unsafe { std::env::set_var("MESH_INIT_PSI_HIGH", "88.0") };
        let policy = cfg.effective_pressure_policy();
        unsafe { std::env::remove_var("MESH_INIT_PSI_HIGH") };

        assert_eq!(policy.entry_low, 7.5);
        assert_eq!(policy.entry_medium, 25.0);
        // Env overrides config
        assert_eq!(policy.entry_high, 88.0);
        assert_eq!(policy.entry_critical, 70.0);
        assert_eq!(policy.exit_avg60, 3.5);
        assert_eq!(policy.hold_secs, 90);
        assert_eq!(policy.cooldown_secs, 15);
        assert_eq!(policy.reserve_ratio, 0.75);
        assert_eq!(policy.busy_stop_priority, 400);
        assert_eq!(policy.cpu_freeze_avg10, 55.0);
    }
}
