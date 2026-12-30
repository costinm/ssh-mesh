//! Application configuration for mesh-init services.
//!
//! Supports TOML config files with mesh-init extensions:
//! - Service names are derived from the `.toml` filename.
//! - `Type = "oneshot"` services are not restarted after exit.
//! - `[Socket]` configs define FDs to listen on; accept triggers service start.
//! - Resource limits map to cgroup v2 knobs (memory.low/high/max, cpu.weight).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use tracing::{debug, info, warn};

pub use mesh::config::*;

/// Validate a cgroup scope name.
///
/// Cgroup scope names are used directly in filesystem paths under
/// `/sys/fs/cgroup/mesh.slice/`, so they must not contain path separators or
/// `..` components. This is a stricter check than the general service-name
/// check because cgroup names are also used in kernel paths.
pub fn validate_cgroup_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("cgroup name must not be empty".to_string());
    }
    if name.contains('/') || name.contains('\\') {
        return Err("cgroup name must not contain path separators".to_string());
    }
    if name == "." || name == ".." {
        return Err("cgroup name must not be '.' or '..'".to_string());
    }
    if std::path::Path::new(name)
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return Err("cgroup name must not contain '..' components".to_string());
    }
    if name.contains('\0') {
        return Err("cgroup name must not contain NUL bytes".to_string());
    }
    Ok(())
}

/// Load a single config file from disk.
pub fn load_app_config(path: &Path) -> Result<AppConfig, ConfigError> {
    info!(path = %path.display(), "loading_config");
    let content = std::fs::read_to_string(path)?;
    let service_name = path.file_stem().and_then(|s| s.to_str());
    let mut config = parse_service(&content, service_name)?;
    #[cfg(all(target_os = "linux", feature = "user-runtime-dir"))]
    if config.env.remove("XDG_RUNTIME_DIR").is_some() {
        warn!(path = %path.display(), "manifest_runtime_directory_ignored");
    }
    crate::console_tty::validate_config(&config, Some(&content))?;
    // A privileged daemon can open devices unavailable to the manifest owner.
    if config.tty_path.is_some() && unsafe { libc::geteuid() } == 0 {
        crate::console_tty::validate_source_path(path, &content)?;
    }
    if (config.root_directory.is_some()
        || !config.bind_paths.is_empty()
        || !config.bind_read_only_paths.is_empty())
        && unsafe { libc::geteuid() } == 0
    {
        // App-writable manifests cannot authorize privileged host mounts.
        // Root policy belongs in an operator-owned config directory.
        let canonical = std::fs::canonicalize(path)?;
        for ancestor in path.ancestors().chain(canonical.ancestors()) {
            let metadata = std::fs::metadata(ancestor)?;
            if !mesh::auth::is_admin_or_root(metadata.uid()) || metadata.mode() & 0o022 != 0 {
                return Err(ConfigError::Invalid(format!(
                    "RootDirectory/BindPaths/BindReadOnlyPaths require root- or admin-owned, non-group/world-writable config and ancestors: {}",
                    ancestor.display()
                )));
            }
        }
    }
    config.source_path = Some(path.to_string_lossy().into_owned());
    Ok(config)
}

/// Scan directories for `.toml` config files and load all of them.
///
/// Non-existent directories are silently skipped. Individual parse errors
/// are logged as warnings but do not stop loading of other configs.
/// Later directories replace whole units by filename, even if the winning file
/// is malformed (a broken operator override must not enable a fallback unit).
pub fn load_system_configs(dirs: &[&str]) -> Vec<AppConfig> {
    let mut configs = Vec::new();
    let mut seen = HashSet::new();

    for dir in dirs.iter().rev() {
        let dir_path = Path::new(dir);
        if !dir_path.is_dir() {
            debug!(directory = %dir, "config_directory_missing_skipping");
            continue;
        }

        let entries = match std::fs::read_dir(dir_path) {
            Ok(entries) => entries,
            Err(e) => {
                warn!(directory = %dir, error = %e, "read_config_directory_failed");
                continue;
            }
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("toml")
                && seen.insert(entry.file_name())
            {
                match load_app_config(&path) {
                    Ok(config) => {
                        info!(service = %config.name, "service_config_loaded");
                        configs.push(config);
                    }
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "parse_config_failed");
                    }
                }
            }
        }
    }

    configs
}

#[cfg(test)]
pub(crate) fn load_system_configs_for_reload(dirs: &[&str]) -> Result<Vec<AppConfig>, ConfigError> {
    let entries: Vec<_> = dirs.iter().map(ConfigDirEntry::plain).collect();
    load_configs_from_entries(&entries, None, None)
}

/// Runtime configuration directory entry with optional workload policy overrides.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ConfigDirEntry {
    pub dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
}

impl ConfigDirEntry {
    /// Create an unconstrained directory entry matching startup `config_dirs`.
    pub fn plain(dir: impl AsRef<str>) -> Self {
        Self {
            dir: normalize_dir_path(dir.as_ref()),
            uid: None,
            gid: None,
            root_dir: None,
            workdir: None,
        }
    }
}

/// Normalize redundant trailing slashes while preserving `"/"`.
pub fn normalize_dir_path(dir: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() && dir.starts_with('/') {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn same_dir_path(a: &str, b: &str) -> bool {
    if normalize_dir_path(a) == normalize_dir_path(b) {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

pub(crate) fn dir_matches_source(dir: &str, source_path: &str) -> bool {
    Path::new(source_path)
        .parent()
        .is_some_and(|parent| same_dir_path(dir, &parent.to_string_lossy()))
}

pub(crate) fn resolve_primary_gid(uid: u32) -> Option<u32> {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buffer = vec![0u8; 16 * 1024];
    let rc = unsafe {
        libc::getpwuid_r(
            uid as libc::uid_t,
            &mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    (rc == 0 && !result.is_null()).then_some(entry.pw_gid)
}

/// Enforce directory-level identity and sandbox policy overrides on a parsed unit.
pub fn apply_config_dir_policy(cfg: &mut AppConfig, entry: &ConfigDirEntry) {
    if let Some(uid) = entry.uid {
        let gid = entry
            .gid
            .unwrap_or_else(|| resolve_primary_gid(uid).unwrap_or(uid));
        cfg.uid = Some(uid);
        cfg.gid = Some(gid);
        cfg.user = None;
        cfg.group = None;
        if uid != 0 {
            cfg.supplementary_groups.clear();
            cfg.ambient_capabilities.clear();
            cfg.triggers.clear();
        }
    } else if let Some(gid) = entry.gid {
        cfg.gid = Some(gid);
        cfg.group = None;
    }
    if let Some(root_dir) = &entry.root_dir {
        cfg.root_directory = Some(root_dir.clone());
    }
    if let Some(workdir) = &entry.workdir
        && cfg.working_directory.is_none()
    {
        cfg.working_directory = Some(workdir.clone());
    }
}

fn is_trusted_dir_mode(mode: u32) -> bool {
    mode & 0o002 == 0 && (mode & 0o020 == 0 || mode & 0o1000 != 0)
}

fn owner_matches_euid(uid: u32, euid: u32) -> bool {
    if euid == 0 {
        mesh::auth::is_admin_or_root(uid)
    } else {
        uid == 0 || uid == euid
    }
}

/// Return true when `cfg`'s `[[Trigger]]` definitions originate from a trusted
/// `config_dirs` entry rather than an app-owned or unprivileged manifest.
pub fn manifest_triggers_trusted(cfg: &AppConfig, config_dirs: &[ConfigDirEntry]) -> bool {
    // SAFETY: geteuid has no failure conditions or invariants.
    manifest_triggers_trusted_with_euid(cfg, config_dirs, unsafe { libc::geteuid() })
}

pub(crate) fn manifest_triggers_trusted_with_euid(
    cfg: &AppConfig,
    config_dirs: &[ConfigDirEntry],
    euid: u32,
) -> bool {
    let Some(source) = cfg.source_path.as_deref() else {
        return false;
    };
    let matching: Vec<&ConfigDirEntry> = config_dirs
        .iter()
        .filter(|entry| dir_matches_source(&entry.dir, source))
        .collect();
    if matching.is_empty()
        || matching
            .iter()
            .any(|entry| !matches!(entry.uid, None | Some(0)))
    {
        return false;
    }
    let entry = matching[0];

    let path = Path::new(source);
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return false;
    }

    let Ok(canonical) = std::fs::canonicalize(path) else {
        return false;
    };
    let Ok(file_meta) = std::fs::metadata(&canonical) else {
        return false;
    };
    if !file_meta.is_file() || !owner_matches_euid(file_meta.uid(), euid) {
        return false;
    }

    if euid == 0 {
        if file_meta.mode() & 0o022 != 0 {
            return false;
        }
        for ancestor in path.ancestors() {
            let Ok(meta) = std::fs::symlink_metadata(ancestor) else {
                return false;
            };
            if !owner_matches_euid(meta.uid(), 0) {
                return false;
            }
            if !meta.is_symlink() {
                if ancestor == path {
                    if !meta.is_file() || meta.mode() & 0o022 != 0 {
                        return false;
                    }
                } else if !meta.is_dir() || !is_trusted_dir_mode(meta.mode()) {
                    return false;
                }
            }
        }
        for ancestor in canonical.ancestors() {
            if ancestor == canonical.as_path() {
                continue;
            }
            let Ok(meta) = std::fs::metadata(ancestor) else {
                return false;
            };
            if !meta.is_dir()
                || !owner_matches_euid(meta.uid(), 0)
                || !is_trusted_dir_mode(meta.mode())
            {
                return false;
            }
        }
    } else {
        if file_meta.mode() & 0o002 != 0 {
            return false;
        }
        let Ok(link_meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if !owner_matches_euid(link_meta.uid(), euid) {
            return false;
        }
        if !link_meta.is_symlink() && (!link_meta.is_file() || link_meta.mode() & 0o002 != 0) {
            return false;
        }
        let Ok(dir_meta) = std::fs::metadata(&entry.dir) else {
            return false;
        };
        if !dir_meta.is_dir()
            || !owner_matches_euid(dir_meta.uid(), euid)
            || dir_meta.mode() & 0o002 != 0
        {
            return false;
        }
    }

    true
}

pub(crate) fn strip_untrusted_triggers(
    cfg: &mut AppConfig,
    config_dirs: &[ConfigDirEntry],
    reason: &str,
) {
    if (!cfg.triggers.is_empty() || !cfg.event_handlers.is_empty())
        && !manifest_triggers_trusted(cfg, config_dirs)
    {
        warn!(
            service = %cfg.name,
            source = cfg.source_path.as_deref().unwrap_or("<none>"),
            triggers = cfg.triggers.len(),
            event_handlers = cfg.event_handlers.len(),
            reason,
            "untrusted_manifest_triggers_stripped"
        );
        cfg.triggers.clear();
        cfg.event_handlers.clear();
    }
}

/// Load initial configs across registered directory entries without failing on
/// missing or malformed individual files.
pub fn load_startup_configs_from_entries(entries: &[ConfigDirEntry]) -> Vec<AppConfig> {
    load_entries_inner(entries, false, None, None).unwrap_or_default()
}

/// Load a complete snapshot across registered directory entries for `reload` or
/// `config_dir` reconciliation.
pub(crate) fn load_configs_from_entries(
    entries: &[ConfigDirEntry],
    strict_uid_dir: Option<&str>,
    previous: Option<&HashMap<String, AppConfig>>,
) -> Result<Vec<AppConfig>, ConfigError> {
    load_entries_inner(entries, true, strict_uid_dir, previous)
}

fn load_entries_inner(
    entries: &[ConfigDirEntry],
    strict_non_uid: bool,
    strict_uid_dir: Option<&str>,
    previous: Option<&HashMap<String, AppConfig>>,
) -> Result<Vec<AppConfig>, ConfigError> {
    let mut configs = Vec::new();
    let mut seen: HashSet<OsString> = HashSet::new();
    let mut claimed_names: HashMap<String, String> = HashMap::new();

    for entry in entries.iter().rev().filter(|entry| entry.uid.is_none()) {
        let read_dir = match std::fs::read_dir(&entry.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                debug!(directory = %entry.dir, "config_directory_missing_skipping");
                continue;
            }
            Err(e) if !strict_non_uid => {
                warn!(directory = %entry.dir, error = %e, "read_config_directory_failed");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        for dir_entry in read_dir {
            let dir_entry = match dir_entry {
                Ok(dir_entry) => dir_entry,
                Err(e) if !strict_non_uid => {
                    warn!(directory = %entry.dir, error = %e, "read_config_entry_failed");
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let path = dir_entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("toml")
                && seen.insert(dir_entry.file_name())
            {
                match load_app_config(&path) {
                    Ok(mut cfg) => {
                        apply_config_dir_policy(&mut cfg, entry);
                        strip_untrusted_triggers(
                            &mut cfg,
                            std::slice::from_ref(entry),
                            "config_dir_untrusted",
                        );
                        claimed_names.insert(cfg.name.clone(), entry.dir.clone());
                        configs.push(cfg);
                    }
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "parse_config_failed");
                        // Keep the last good unit from this exact file, but
                        // never revive a shadowed fallback from another path.
                        if let Some(cfg) = previous_config_for_path(previous, &path) {
                            claimed_names.insert(cfg.name.clone(), entry.dir.clone());
                            configs.push(cfg.clone());
                        }
                    }
                }
            }
        }
    }

    for entry in entries.iter().filter(|entry| entry.uid.is_some()) {
        let is_strict = strict_uid_dir.is_some_and(|dir| same_dir_path(dir, &entry.dir));
        let read_dir = match std::fs::read_dir(&entry.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !is_strict => {
                debug!(directory = %entry.dir, "uid_config_directory_missing_skipping");
                continue;
            }
            Err(e) if !is_strict => {
                warn!(directory = %entry.dir, error = %e, "read_uid_config_directory_failed");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let mut paths = Vec::new();
        for dir_entry in read_dir {
            let dir_entry = match dir_entry {
                Ok(dir_entry) => dir_entry,
                Err(e) if !is_strict => {
                    warn!(directory = %entry.dir, error = %e, "read_uid_config_entry_failed");
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let path = dir_entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("toml") {
                paths.push(path);
            }
        }
        paths.sort();
        for path in paths {
            let service_name = path.file_stem().and_then(|s| s.to_str());
            if let Some(name) = service_name
                && let Some(owner) = claimed_names.get(name)
            {
                if is_strict {
                    return Err(ConfigError::Invalid(format!(
                        "service '{}' in '{}' conflicts with existing service from '{}'",
                        name, entry.dir, owner
                    )));
                }
                warn!(
                    service = %name,
                    directory = %entry.dir,
                    owner = %owner,
                    "uid_config_service_collision_skipped"
                );
                continue;
            }
            match load_app_config(&path) {
                Ok(mut cfg) => {
                    if let Some(owner) = claimed_names.get(&cfg.name) {
                        if is_strict {
                            return Err(ConfigError::Invalid(format!(
                                "service '{}' in '{}' conflicts with existing service from '{}'",
                                cfg.name, entry.dir, owner
                            )));
                        }
                        warn!(
                            service = %cfg.name,
                            directory = %entry.dir,
                            owner = %owner,
                            "uid_config_service_collision_skipped"
                        );
                        continue;
                    }
                    apply_config_dir_policy(&mut cfg, entry);
                    strip_untrusted_triggers(
                        &mut cfg,
                        std::slice::from_ref(entry),
                        "uid_config_dir_untrusted",
                    );
                    claimed_names.insert(cfg.name.clone(), entry.dir.clone());
                    configs.push(cfg);
                }
                Err(e) if is_strict => return Err(e),
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "parse_uid_config_failed");
                    if let Some(prev) = previous_config_for_path(previous, &path) {
                        claimed_names.insert(prev.name.clone(), entry.dir.clone());
                        configs.push(prev.clone());
                    }
                }
            }
        }
    }

    Ok(configs)
}

fn previous_config_for_path<'a>(
    previous: Option<&'a HashMap<String, AppConfig>>,
    path: &Path,
) -> Option<&'a AppConfig> {
    let config = previous?.get(path.file_stem()?.to_str()?)?;
    (config.source_path.as_deref() == Some(path.to_str()?)).then_some(config)
}

/// Resolve core config directories in load order.
///
/// Later directories override earlier ones when the same service name appears
/// more than once.
pub fn core_config_dirs() -> Vec<PathBuf> {
    core_config_dirs_with_context(
        |key| std::env::var_os(key),
        || std::env::current_dir().ok(),
        unsafe { libc::getuid() },
        packaged_fallback_dir,
    )
}

// Resolve relative to the executable, not HOME or the working directory.
fn packaged_fallback_for(executable: &Path) -> Option<PathBuf> {
    let path = executable
        .parent()?
        .parent()?
        .join("share/mesh-init/fallback");
    path.is_dir().then_some(path)
}

fn packaged_fallback_dir() -> Option<PathBuf> {
    packaged_fallback_for(&std::env::current_exe().ok()?)
}

fn fallback_dir(
    configured: Option<std::ffi::OsString>,
    packaged: impl FnOnce() -> Option<PathBuf>,
) -> Option<PathBuf> {
    match configured {
        Some(dir) => (!dir.is_empty()).then(|| PathBuf::from(dir)),
        None => packaged(),
    }
}

pub(crate) fn live_fallback_dir() -> Option<PathBuf> {
    fallback_dir(
        std::env::var_os("MESH_INIT_FALLBACK_DIR"),
        packaged_fallback_dir,
    )
}

fn core_config_dirs_with_context<F, C>(
    mut env: F,
    current_dir: C,
    uid: u32,
    packaged: impl FnOnce() -> Option<PathBuf>,
) -> Vec<PathBuf>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
    C: FnOnce() -> Option<PathBuf>,
{
    let fallback = fallback_dir(env("MESH_INIT_FALLBACK_DIR"), packaged);
    let operator = if let Some(dir) = env("MESH_INIT_DIR") {
        PathBuf::from(dir)
    } else if uid == 0 {
        let (home_base, _) = home_opt_bases(&mut env);
        home_base.join("admin/etc/mesh-init")
    } else {
        user_config_home(&mut env, current_dir).join("etc/mesh-init")
    };
    fallback
        .filter(|dir| dir != &operator)
        .into_iter()
        .chain(std::iter::once(operator))
        .collect()
}

/// Resolve on-demand config candidates for a service in precedence order.
pub fn on_demand_config_candidates(service_name: &str) -> Vec<PathBuf> {
    on_demand_config_candidates_with_context(
        service_name,
        |key| std::env::var_os(key),
        || std::env::current_dir().ok(),
        unsafe { libc::getuid() },
    )
}

fn on_demand_config_candidates_with_context<F, C>(
    service_name: &str,
    mut env: F,
    current_dir: C,
    uid: u32,
) -> Vec<PathBuf>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
    C: FnOnce() -> Option<PathBuf>,
{
    if let Some(dir) = env("USER_INIT") {
        return vec![PathBuf::from(dir).join(service_name).join("init.toml")];
    }
    if uid == 0 {
        // Host roles are defined only by core manifests. Their homes must
        // never supply an implicit on-demand service to the root supervisor.
        if matches!(
            service_name,
            "root" | "admin" | "system" | "shell" | "ssh-mesh"
        ) {
            return Vec::new();
        }
        let (home_base, opt_base) = home_opt_bases(&mut env);
        vec![
            opt_base
                .join(service_name)
                .join("etc/mesh-init")
                .join(format!("{service_name}.toml")),
            home_base
                .join(service_name)
                .join("etc/mesh-init")
                .join(format!("{service_name}.toml")),
        ]
    } else {
        vec![
            user_config_home(&mut env, current_dir)
                .join("etc/mesh-init")
                .join(format!("{service_name}.toml")),
        ]
    }
}

fn user_config_home<F, C>(env: &mut F, current_dir: C) -> PathBuf
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
    C: FnOnce() -> Option<PathBuf>,
{
    env("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| current_dir().unwrap_or_else(|| PathBuf::from(".")))
}

fn home_opt_bases<F>(env: &mut F) -> (PathBuf, PathBuf)
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let mesh_root = env("MESH_HOME").map(PathBuf::from);
    let home_base = env("MESH_HOME_BASE")
        .map(PathBuf::from)
        .or_else(|| mesh_root.as_ref().map(|root| root.join("home")))
        .unwrap_or_else(|| PathBuf::from("/home"));
    let opt_base = env("MESH_OPT_BASE")
        .map(PathBuf::from)
        .or_else(|| mesh_root.as_ref().map(|root| root.join("opt")))
        .unwrap_or_else(|| PathBuf::from("/opt"));
    (home_base, opt_base)
}

/// Return the last existing candidate, so mutable `/home` configs override
/// packaged `/opt` configs.
pub fn select_on_demand_config(service_name: &str) -> Option<PathBuf> {
    on_demand_config_candidates(service_name)
        .into_iter()
        .filter(|path| path.exists())
        .last()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppIdentity {
    pub uid: u32,
    pub gid: u32,
}

/// Resolve or create the root-mode identity for an on-demand app.
pub fn resolve_or_create_app_identity(service_name: &str) -> Result<AppIdentity, ConfigError> {
    if unsafe { libc::getuid() } != 0 {
        return Err(ConfigError::Invalid(
            "app identity allocation requires root".to_string(),
        ));
    }
    if let Err(reason) = mesh::config::validate_service_name(service_name) {
        return Err(ConfigError::Invalid(format!(
            "invalid service name: {reason}"
        )));
    }

    let home = mesh::paths::AppPaths::for_app(service_name).home;
    if home.exists() {
        if !home.is_dir() {
            return Err(ConfigError::Invalid(format!(
                "{} exists but is not a directory",
                home.display()
            )));
        }
        let metadata = std::fs::metadata(&home)?;
        let identity = AppIdentity {
            uid: metadata.uid(),
            gid: metadata.gid(),
        };
        ensure_run_user(identity)?;
        return Ok(identity);
    }

    let mut uidmap = load_uidmap()?;
    let identity = if let Some(identity) = uidmap.get(service_name).copied() {
        identity
    } else {
        let identity = allocate_app_identity(&uidmap)?;
        uidmap.insert(service_name.to_string(), identity);
        save_uidmap(&uidmap)?;
        identity
    };

    std::fs::create_dir_all(&home)?;
    chown_path(&home, identity.uid, identity.gid)?;
    let mut perms = std::fs::metadata(&home)?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&home, perms)?;
    ensure_run_user(identity)?;
    Ok(identity)
}

fn uidmap_path() -> PathBuf {
    std::env::var_os("MESH_INIT_UIDMAP")
        .map(PathBuf::from)
        .unwrap_or_else(|| mesh::paths::AppPaths::for_app("admin").etc.join("uidmap"))
}

fn uid_range() -> Result<(u32, u32), ConfigError> {
    let min = std::env::var("MESH_INIT_UID_MIN")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(2001);
    let max = std::env::var("MESH_INIT_UID_MAX")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(59999);
    if min > max {
        return Err(ConfigError::Invalid(format!(
            "MESH_INIT_UID_MIN ({min}) must be <= MESH_INIT_UID_MAX ({max})"
        )));
    }
    Ok((min, max))
}

pub(crate) fn load_uidmap() -> Result<BTreeMap<String, AppIdentity>, ConfigError> {
    let path = uidmap_path();
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.into()),
    };
    let mut entries = BTreeMap::new();
    for (line_no, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let name = parts
            .next()
            .ok_or_else(|| ConfigError::Invalid(format!("invalid uidmap line {}", line_no + 1)))?;
        let uid = parts
            .next()
            .ok_or_else(|| {
                ConfigError::Invalid(format!("missing uid on uidmap line {}", line_no + 1))
            })?
            .parse::<u32>()
            .map_err(|e| {
                ConfigError::Invalid(format!("invalid uid on uidmap line {}: {}", line_no + 1, e))
            })?;
        let gid = parts
            .next()
            .ok_or_else(|| {
                ConfigError::Invalid(format!("missing gid on uidmap line {}", line_no + 1))
            })?
            .parse::<u32>()
            .map_err(|e| {
                ConfigError::Invalid(format!("invalid gid on uidmap line {}: {}", line_no + 1, e))
            })?;
        if parts.next().is_some() {
            return Err(ConfigError::Invalid(format!(
                "too many fields on uidmap line {}",
                line_no + 1
            )));
        }
        if let Err(reason) = mesh::config::validate_service_name(name) {
            return Err(ConfigError::Invalid(format!(
                "invalid uidmap service '{}' on line {}: {}",
                name,
                line_no + 1,
                reason
            )));
        }
        entries.insert(name.to_string(), AppIdentity { uid, gid });
    }
    Ok(entries)
}

fn save_uidmap(entries: &BTreeMap<String, AppIdentity>) -> Result<(), ConfigError> {
    let path = uidmap_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut file = std::fs::File::create(&tmp)?;
        writeln!(file, "# service uid gid")?;
        for (service, identity) in entries {
            writeln!(file, "{} {} {}", service, identity.uid, identity.gid)?;
        }
        file.sync_all()?;
    }
    std::fs::rename(tmp, path)?;
    Ok(())
}

fn allocate_app_identity(
    entries: &BTreeMap<String, AppIdentity>,
) -> Result<AppIdentity, ConfigError> {
    allocate_in_range(entries, uid_range()?)
}

fn allocate_in_range(
    entries: &BTreeMap<String, AppIdentity>,
    (min, max): (u32, u32),
) -> Result<AppIdentity, ConfigError> {
    let mut used = HashSet::from([0, mesh::auth::DEFAULT_SHELL_UID, u32::MAX]);
    used.insert(mesh::auth::ADMIN_UID);
    used.extend(mesh::auth::shell_uid());
    used.extend(crate::compartment::extra_ui_uid());
    used.extend(crate::daemon::privileged_uids());
    if let Some(uid) = mesh::auth::system_uid() {
        used.insert(uid);
    }
    if let Some(uid) = mesh::auth::ssh_mesh_uid() {
        used.insert(uid);
    }
    for identity in entries.values() {
        used.insert(identity.uid);
        used.insert(identity.gid);
    }
    for id in min..=max {
        if !used.contains(&id) && !crate::compartment::IDS.contains(&id) {
            return Ok(AppIdentity { uid: id, gid: id });
        }
    }
    Err(ConfigError::Invalid(format!(
        "no free UID/GID in range {min}..={max}"
    )))
}

fn ensure_run_user(identity: AppIdentity) -> Result<(), ConfigError> {
    let path = run_user_base().join(identity.uid.to_string());
    std::fs::create_dir_all(&path)?;
    chown_path(&path, identity.uid, identity.gid)?;
    let mut perms = std::fs::metadata(&path)?.permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

pub(crate) fn run_user_base() -> PathBuf {
    std::env::var_os("MESH_RUN_USER_BASE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/user"))
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> Result<(), ConfigError> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
        ConfigError::Invalid(format!("path contains NUL bytes: {}", path.display()))
    })?;
    if unsafe { libc::chown(path.as_ptr(), uid, gid) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::OsString;

    fn env_lock() -> &'static std::sync::Mutex<()> {
        crate::env_lock()
    }

    fn env_from<'a>(vars: &'a [(&'a str, &'a str)]) -> impl FnMut(&str) -> Option<OsString> + 'a {
        let map: HashMap<&str, &str> = vars.iter().copied().collect();
        move |key| map.get(key).map(OsString::from)
    }

    #[test]
    #[ignore = "requires root and a trusted /run"]
    fn privileged_mount_manifest_ownership() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let dir = tempfile::tempdir_in("/run").unwrap();
        let units = dir.path().join("units");
        std::fs::create_dir(&units).unwrap();
        let path = units.join("mount.toml");
        for field in ["RootDirectory", "BindPaths", "BindReadOnlyPaths"] {
            std::fs::write(
                &path,
                format!("[Service]\nExecStart='/bin/true'\n{field}='/opt'\n"),
            )
            .unwrap();
            for (parent, owner, allowed) in [
                (0, 0, true),
                (2900, 2900, true),
                (2900, 1000, false),
                (1000, 0, false),
            ] {
                chown_path(&units, parent, parent).unwrap();
                chown_path(&path, owner, owner).unwrap();
                let result = load_app_config(&path);
                assert_eq!(
                    result.is_ok(),
                    allowed,
                    "{field} {parent}:{owner}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn core_config_dirs_root_uses_admin_home() {
        let dirs = core_config_dirs_with_context(env_from(&[]), || None, 0, || None);
        assert_eq!(
            dirs,
            vec![std::path::PathBuf::from("/home/admin/etc/mesh-init")]
        );
    }

    #[test]
    fn core_config_dirs_non_root_uses_home() {
        let dirs = core_config_dirs_with_context(
            env_from(&[("HOME", "/home/alice")]),
            || Some(std::path::PathBuf::from("/workspace/app")),
            1000,
            || None,
        );
        assert_eq!(
            dirs,
            vec![std::path::PathBuf::from("/home/alice/etc/mesh-init")]
        );
    }

    #[test]
    fn core_config_dirs_env_replaces_defaults() {
        let dirs = core_config_dirs_with_context(
            env_from(&[("MESH_INIT_DIR", "/custom/etc")]),
            || Some(std::path::PathBuf::from("/workspace/app")),
            0,
            || None,
        );
        assert_eq!(dirs, vec![std::path::PathBuf::from("/custom/etc")]);
    }

    #[test]
    fn core_config_dirs_fallback_precedes_operator_with_or_without_home() {
        for home in [None, Some(""), Some("/home/alice")] {
            let mut vars = vec![("MESH_INIT_FALLBACK_DIR", "/readonly/units")];
            if let Some(home) = home {
                vars.push(("HOME", home));
            }
            let dirs = core_config_dirs_with_context(env_from(&vars), || None, 0, || None);
            assert_eq!(
                dirs,
                vec![
                    PathBuf::from("/readonly/units"),
                    PathBuf::from("/home/admin/etc/mesh-init"),
                ]
            );
        }
        let dirs = core_config_dirs_with_context(
            env_from(&[
                ("MESH_INIT_DIR", "/operator/units"),
                ("MESH_INIT_FALLBACK_DIR", "/readonly/units"),
            ]),
            || None,
            1000,
            || None,
        );
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/readonly/units"),
                PathBuf::from("/operator/units"),
            ]
        );
        let dirs = core_config_dirs_with_context(
            env_from(&[("MESH_INIT_FALLBACK_DIR", "")]),
            || None,
            0,
            || panic!("explicit empty override must skip packaged discovery"),
        );
        assert_eq!(dirs, vec![PathBuf::from("/home/admin/etc/mesh-init")]);
    }

    #[test]
    fn packaged_fallback_precedes_operator_unless_overridden() {
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("bin/mesh-init");
        let packaged = root.path().join("share/mesh-init/fallback");
        assert!(packaged_fallback_for(&executable).is_none());
        std::fs::create_dir_all(&packaged).unwrap();
        let dirs = core_config_dirs_with_context(
            env_from(&[]),
            || None,
            0,
            || packaged_fallback_for(&executable),
        );
        assert_eq!(dirs, [packaged, PathBuf::from("/home/admin/etc/mesh-init")]);
        let dirs = core_config_dirs_with_context(
            env_from(&[("MESH_INIT_FALLBACK_DIR", "/explicit")]),
            || None,
            0,
            || panic!("explicit fallback takes precedence"),
        );
        assert_eq!(
            dirs,
            [
                PathBuf::from("/explicit"),
                PathBuf::from("/home/admin/etc/mesh-init")
            ]
        );
    }

    #[test]
    fn layered_configs_missing_empty_and_populated_operator_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let fallback = tmp.path().join("fallback");
        let operator = tmp.path().join("operator");
        std::fs::create_dir(&fallback).unwrap();
        let fallback_text = "[Service]\nExecStart = '/bin/true'\n[Environment]\nFALLBACK = 'yes'\n";
        std::fs::write(fallback.join("shared.toml"), fallback_text).unwrap();
        let dirs = [fallback.to_str().unwrap(), operator.to_str().unwrap()];

        for create_operator in [false, true] {
            if create_operator {
                std::fs::create_dir(&operator).unwrap();
            }
            let startup = load_system_configs(&dirs);
            assert_eq!(startup.len(), 1);
            assert_eq!(startup, load_system_configs_for_reload(&dirs).unwrap());
            assert_eq!(
                startup[0].source_path.as_deref(),
                fallback.join("shared.toml").to_str()
            );
            assert!(!operator.join("shared.toml").exists());
        }

        let operator_text = "[Service]\nExecStart = '/bin/false'\n";
        std::fs::write(operator.join("shared.toml"), operator_text).unwrap();
        std::fs::write(operator.join("local.toml"), operator_text).unwrap();
        std::fs::write(fallback.join("packaged.toml"), fallback_text).unwrap();
        let configs = load_system_configs(&dirs);
        assert_eq!(configs.len(), 3);
        let shared = configs.iter().find(|cfg| cfg.name == "shared").unwrap();
        assert_eq!(shared.command, "/bin/false");
        assert!(!shared.env.contains_key("FALLBACK"));
        assert_eq!(
            shared.source_path.as_deref(),
            operator.join("shared.toml").to_str()
        );
        let mut startup = configs;
        let mut reload = load_system_configs_for_reload(&dirs).unwrap();
        startup.sort_by(|a, b| a.name.cmp(&b.name));
        reload.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(startup, reload);
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "user-runtime-dir"))]
    fn runtime_directory_is_not_read_from_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("example.toml");
        std::fs::write(
            &path,
            "[Service]\nExecStart = '/bin/true'\n[Environment]\nXDG_RUNTIME_DIR = '/custom'\n",
        )
        .unwrap();
        let config = load_app_config(&path).unwrap();
        assert!(!config.env.contains_key("XDG_RUNTIME_DIR"));
    }

    #[test]
    fn layered_configs_malformed_override_never_enables_fallback() {
        let fallback = tempfile::tempdir().unwrap();
        let operator = tempfile::tempdir().unwrap();
        std::fs::write(
            fallback.path().join("shared.toml"),
            "[Service]\nExecStart = '/bin/true'\n",
        )
        .unwrap();
        std::fs::write(operator.path().join("shared.toml"), "[Service\n").unwrap();
        let dirs = [
            fallback.path().to_str().unwrap(),
            operator.path().to_str().unwrap(),
        ];
        assert!(load_system_configs(&dirs).is_empty());
        assert!(load_system_configs_for_reload(&dirs).unwrap().is_empty());

        // A malformed shadowed package file is irrelevant to the selected unit.
        std::fs::write(fallback.path().join("shared.toml"), "[Service\n").unwrap();
        std::fs::write(
            operator.path().join("shared.toml"),
            "[Service]\nExecStart = '/bin/true'\n",
        )
        .unwrap();
        assert_eq!(load_system_configs(&dirs).len(), 1);
        assert_eq!(load_system_configs_for_reload(&dirs).unwrap().len(), 1);
    }

    #[test]
    fn on_demand_candidates_root_opt_then_home() {
        for role in ["root", "admin", "system", "shell", "ssh-mesh"] {
            assert!(
                on_demand_config_candidates_with_context(role, env_from(&[]), || None, 0)
                    .is_empty()
            );
        }
        let dirs = on_demand_config_candidates_with_context("demo", env_from(&[]), || None, 0);
        assert_eq!(
            dirs,
            vec![
                std::path::PathBuf::from("/opt/demo/etc/mesh-init/demo.toml"),
                std::path::PathBuf::from("/home/demo/etc/mesh-init/demo.toml"),
            ]
        );
    }

    #[test]
    fn on_demand_candidates_user_init_replaces_defaults() {
        let dirs = on_demand_config_candidates_with_context(
            "demo",
            env_from(&[("USER_INIT", "/data/mesh")]),
            || None,
            0,
        );
        assert_eq!(
            dirs,
            vec![std::path::PathBuf::from("/data/mesh/demo/init.toml")]
        );
    }

    #[test]
    fn on_demand_candidates_non_root_use_home() {
        let dirs = on_demand_config_candidates_with_context(
            "demo",
            env_from(&[("HOME", "/home/alice")]),
            || Some(std::path::PathBuf::from("/workspace/app")),
            1000,
        );
        assert_eq!(
            dirs,
            vec![std::path::PathBuf::from(
                "/home/alice/etc/mesh-init/demo.toml"
            )]
        );
    }

    #[test]
    fn ordinary_allocation_skips_shell_and_compartments_even_with_custom_bounds() {
        let entries = BTreeMap::new();
        assert_eq!(allocate_in_range(&entries, (2000, 2001)).unwrap().uid, 2001);
        assert!(allocate_in_range(&entries, (10000, 19999)).is_err());
        assert!(allocate_in_range(&entries, (150, 150)).is_err());
        assert!(allocate_in_range(&entries, (1000, 1000)).is_err());
        assert!(allocate_in_range(&entries, (2900, 2900)).is_err());
    }

    #[test]
    fn uidmap_reuses_existing_identity() {
        if unsafe { libc::getuid() } != 0 {
            return;
        }
        let _guard = env_lock().lock().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let home_base = tmp.path().join("home");
        let run_user_base = tmp.path().join("run/user");
        let uidmap = home_base.join("admin/etc/uidmap");
        std::fs::create_dir_all(uidmap.parent().unwrap()).unwrap();
        std::fs::write(&uidmap, "demo 4242 4242\n").unwrap();
        unsafe {
            std::env::set_var("MESH_HOME_BASE", &home_base);
            std::env::set_var("MESH_RUN_USER_BASE", &run_user_base);
            std::env::set_var("MESH_INIT_UIDMAP", &uidmap);
        }

        let identity = resolve_or_create_app_identity("demo").unwrap();

        unsafe {
            std::env::remove_var("MESH_HOME_BASE");
            std::env::remove_var("MESH_RUN_USER_BASE");
            std::env::remove_var("MESH_INIT_UIDMAP");
        }
        assert_eq!(
            identity,
            AppIdentity {
                uid: 4242,
                gid: 4242
            }
        );
        assert!(home_base.join("demo").is_dir());
        assert!(run_user_base.join("4242").is_dir());
    }

    #[test]
    fn test_parse_toml_basic() {
        let toml = r#"
[Service]
ExecStart = "/bin/sleep 60"
"#;
        let config = parse_service(toml, Some("test-svc")).unwrap();
        assert_eq!(config.name, "test-svc");
        assert_eq!(config.command, "/bin/sleep");
        assert_eq!(config.args, vec!["60"]);
        assert_eq!(config.priority, 1000); // default OOMScoreAdjust=0 equivalent
        assert!(!config.oneshot);
    }

    #[test]
    fn test_parse_toml_full() {
        let toml = r#"
[Service]
ExecStart = "/usr/bin/google-chrome-stable --no-sandbox"
User = "1000"
Group = "1000"
OOMScoreAdjust = -800

[Resources]
MemoryMin = "256M"
MemoryHigh = "2G"
MemoryMax = "4G"
CPUWeight = 100

[Environment]
DISPLAY = ":0"
HOME = "/home/user1"
"#;
        let config = parse_service(toml, Some("chrome")).unwrap();
        assert_eq!(config.name, "chrome");
        assert_eq!(config.uid, Some(1000));
        assert_eq!(config.gid, Some(1000));
        assert_eq!(config.user.as_deref(), Some("1000"));
        assert_eq!(config.group.as_deref(), Some("1000"));
        assert_eq!(config.priority, 200);
        assert_eq!(config.oom_score_adjust, Some(-800));
        assert_eq!(config.resources.memory_low, Some(256 * 1024 * 1024));
        assert_eq!(config.resources.memory_high, Some(2 * 1024 * 1024 * 1024));
        assert_eq!(config.resources.memory_max, Some(4 * 1024 * 1024 * 1024));
        assert_eq!(config.resources.cpu_weight, Some(100));
        assert_eq!(config.env.get("DISPLAY").unwrap(), ":0");
        assert!(config.activation.is_empty());
    }

    #[test]
    fn test_parse_toml_lowercase_resource_aliases() {
        let toml = r#"
[Service]
ExecStart = "/bin/true"

[Resources]
memory_min = "64M"
memory_high = "1G"
memory_max = "2G"
cpu_weight = 200
"#;
        let config = parse_service(toml, Some("lowercase-resources")).unwrap();
        assert_eq!(config.resources.memory_low, Some(64 * 1024 * 1024));
        assert_eq!(config.resources.memory_high, Some(1024 * 1024 * 1024));
        assert_eq!(config.resources.memory_max, Some(2 * 1024 * 1024 * 1024));
        assert_eq!(config.resources.cpu_weight, Some(200));
    }

    #[test]
    fn test_parse_toml_resolves_user_and_primary_group() {
        let toml = r#"
[Service]
ExecStart = "/bin/true"
User = "root"
"#;
        let config = parse_service(toml, Some("root-svc")).unwrap();
        assert_eq!(config.uid, Some(0));
        assert_eq!(config.gid, Some(0));
    }

    #[test]
    fn test_parse_toml_rejects_unknown_user() {
        let toml = r#"
[Service]
ExecStart = "/bin/true"
User = "mesh-init-user-that-should-not-exist"
"#;
        assert!(parse_service(toml, Some("bad-user")).is_err());
    }

    #[test]
    fn test_parse_toml_rejects_removed_mesh_uid_gid() {
        let toml = r#"
[Service]
ExecStart = "/bin/true"
MeshUID = 1000
MeshGID = 1000
"#;
        let err = parse_service(toml, Some("old-identity")).unwrap_err();
        assert!(err.to_string().contains("User=/Group="));
    }

    #[test]
    fn test_parse_acme_defaults() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let acme = std::fs::read_to_string(manifest_dir.join("defaults/acme.toml")).unwrap();
        let service = parse_service(&acme, Some("acme")).unwrap();
        assert_eq!(service.name, "acme");
        assert_eq!(service.uid, Some(151));
        assert_eq!(service.gid, Some(150));

        let acme_job =
            std::fs::read_to_string(manifest_dir.join("defaults/jobs/acme.toml")).unwrap();
        let job = mesh::jobs::config::JobSpec::parse_declarative_toml(&acme_job, "acme").unwrap();
        assert_eq!(job.name, "acme");
        assert_eq!(job.service.as_deref(), Some("acme"));
        assert_eq!(job.schedule.as_ref().unwrap().periodic_secs, Some(43200));
        assert_eq!(job.backoff.max_retries, Some(5));
    }

    #[test]
    fn test_parse_all_fields_example() {
        let toml = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/all-fields.toml"),
        )
        .unwrap();
        let config = parse_service(&toml, Some("all-fields")).unwrap();
        assert_eq!(config.name, "all-fields");
        assert_eq!(config.uid, Some(1000));
        assert_eq!(config.gid, Some(1000));
        assert_eq!(config.activation_mode, ServiceActivationMode::Hybrid);
        assert_eq!(config.exec_start_pre, vec!["/bin/true"]);
        assert_eq!(config.exec_start_post, vec!["/bin/true"]);
        assert_eq!(config.exec_stop, vec!["/bin/true"]);
        assert_eq!(config.exec_reload, vec!["/bin/true"]);
        assert_eq!(config.working_directory.as_deref(), Some("/tmp"));
        assert_eq!(config.restart, RestartPolicy::OnFailure);
        assert_eq!(config.restart_sec, 5);
        assert_eq!(config.timeout_start_sec, Some(30));
        assert_eq!(config.timeout_stop_sec, Some(10));
        assert_eq!(config.kill_signal, libc::SIGTERM);
        assert_eq!(config.umask, Some(0o022));
        assert_eq!(config.supplementary_groups, vec![0]);
        assert!(config.no_new_privileges);
        assert_eq!(config.resources.memory_max, Some(512 * 1024 * 1024));
        assert_eq!(config.network.backend, NetworkBackend::MeshTun);
        assert_eq!(config.network.egress_redirect_port, Some(15001));
        assert!(config.auth.is_some());
        assert!(config.schedule.is_some());
        assert!(config.constraints.is_some());
        assert_eq!(config.backoff.max_retries, Some(10));
        assert_eq!(config.trace_tag.as_deref(), Some("example.all-fields"));
        assert_eq!(config.triggers.len(), 1);
        assert_eq!(config.triggers[0].name, "example-pre-start");
        assert_eq!(config.triggers[0].trigger, "service.pre_start");
    }

    #[test]
    fn test_parse_toml_with_peer() {
        let toml = r#"
[Service]
ExecStart = "/bin/true"

[[Peer]]
uid = 1000

[[Peer]]
uid = 1001
delegate = "*.mesh.local"

[[MeshImpersonation]]
from = "root@example.m"
to = "*"
"#;
        let config = parse_service(toml, Some("auth-svc")).unwrap();
        assert_eq!(config.name, "auth-svc");
        let auth = config.auth.expect("auth should be present");
        assert_eq!(auth.peers.len(), 2);
        assert_eq!(auth.peers[0].uid, Some(1000));
        assert_eq!(auth.peers[1].uid, Some(1001));
        assert_eq!(auth.peers[1].delegate.as_deref(), Some("*.mesh.local"));
        assert_eq!(auth.impersonation.len(), 1);
        assert!(auth.can_impersonate("root@example.m", "root@host3-vm.example.m"));
    }

    #[test]
    fn managed_requires_peer_without_listener_or_restart() {
        let unit = r#"
[Service]
ExecStart = "/bin/true"
MeshActivationMode = "managed"
Restart = "no"
[[Peer]]
uid = 1000
"#;
        assert_eq!(
            parse_service(unit, Some("app")).unwrap().activation_mode,
            ServiceActivationMode::Managed
        );
        for invalid in [
            format!("{unit}\n[Socket]\nAccept=true\nListenStream='/run/mesh/app.sock'"),
            unit.replace("\"no\"", "\"always\""),
            unit.replace("Restart", "Type = 'exec'\nRestart"),
            unit.replace("Restart", "SendSIGKILL = false\nRestart"),
            unit.replace("Restart", "KillMode = 'process'\nRestart"),
            unit.replace("Restart", "ExecStartPre = '/bin/true'\nRestart"),
            unit.replace("Restart", "ExecStartPost = '/bin/true'\nRestart"),
            unit.replace("Restart", "ExecStop = '/bin/true'\nRestart"),
            unit.replace("Restart", "ExecReload = '/bin/true'\nRestart"),
            unit.split("[[Peer]]").next().unwrap().to_owned(),
        ] {
            assert!(parse_service(&invalid, Some("app")).is_err(), "{invalid}");
        }
    }

    #[test]
    fn test_parse_toml_with_hybrid_activation_mode() {
        // A11: MeshActivationSocket must be under the service's run_dir.
        // The test resolves run_dir relative to the test working directory.
        let run_dir = mesh::paths::AppPaths::for_app("hybrid-svc").run_dir("hybrid-svc");
        let socket_path = run_dir.join("control.sock");
        let toml = format!(
            r#"
[Service]
ExecStart = "/bin/true"
MeshActivationMode = "hybrid"
MeshActivationSocket = "{}"
"#,
            socket_path.display()
        );
        let config = parse_service(&toml, Some("hybrid-svc")).unwrap();
        assert_eq!(config.activation_mode, ServiceActivationMode::Hybrid);
        assert_eq!(
            config.activation_socket.as_deref(),
            Some(socket_path.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn test_parse_toml_with_ordered_socket_listeners() {
        let toml = r#"
[Service]
ExecStart = "/bin/true"

[Socket]
Accept = false

[[Socket.Listen]]
Type = "stream"
Address = "127.0.0.1:14022"
Name = "ssh"

[[Socket.Listen]]
Type = "stream"
Address = "/run/example/control.sock"
Name = "control"

[[Socket.Listen]]
Type = "datagram"
Address = "127.0.0.1:14023"
Name = "events"

[[Socket.Listen]]
Type = "stream"
Address = "vsock::5000"
Name = "vsock"
"#;
        let config = parse_service(toml, Some("ordered-svc")).unwrap();
        assert_eq!(config.activation.len(), 4);

        assert_eq!(config.activation[0].port, Some(14022));
        assert_eq!(config.activation[0].bind.as_deref(), Some("127.0.0.1"));
        assert!(!config.activation[0].datagram);
        assert_eq!(config.activation[0].fd_name.as_deref(), Some("ssh"));

        assert_eq!(
            config.activation[1].socket.as_deref(),
            Some("/run/example/control.sock")
        );
        assert!(!config.activation[1].datagram);
        assert_eq!(config.activation[1].fd_name.as_deref(), Some("control"));

        assert_eq!(config.activation[2].port, Some(14023));
        assert!(config.activation[2].datagram);
        assert_eq!(config.activation[2].fd_name.as_deref(), Some("events"));

        assert_eq!(config.activation[3].vsock_cid, None);
        assert_eq!(config.activation[3].vsock_port, Some(5000));
        assert!(!config.activation[3].datagram);
        assert_eq!(config.activation[3].fd_name.as_deref(), Some("vsock"));
    }

    #[test]
    fn empty_socket_section_uses_service_mesh_socket() {
        let config = parse_service(
            "[Service]\nExecStart = \"mesh-echo\"\n\n[Socket]\n",
            Some("echo"),
        )
        .unwrap();
        assert_eq!(config.command, "mesh-echo");
        assert_eq!(config.activation.len(), 1);
        assert_eq!(
            config.activation[0].socket.as_deref(),
            Some(
                mesh::paths::AppPaths::for_app("echo")
                    .mesh_socket
                    .to_string_lossy()
                    .as_ref()
            )
        );
        assert!(config.activation[0].wait);
        assert_eq!(config.activation[0].fd_name.as_deref(), Some("echo"));
    }

    #[test]
    fn test_parse_toml_with_pasta_network() {
        let toml = r#"
[Service]
ExecStart = "/bin/sleep 60"

[Network]
backend = "pasta"
command = "pasta"
args = ["--config-net", "{pid}"]
"#;
        let config = parse_service(toml, Some("net-svc")).unwrap();
        assert_eq!(config.network.backend, NetworkBackend::Pasta);
        assert_eq!(config.network.command.as_deref(), Some("pasta"));
        assert_eq!(config.network.args, vec!["--config-net", "{pid}"]);
    }

    #[test]
    fn test_parse_toml_with_mesh_tun_network() {
        let toml = r#"
[Service]
ExecStart = "/bin/sleep 60"

[Network]
backend = "mesh-tun"
control_socket = "/tmp/mesh/control.sock"
if_name = "tap0"
address = "10.5.0.2/24"
gateway = "10.5.0.1"
mtu = 65520
default_route = true
egress_redirect_port = 15001
egress_redirect_uid = 1234
"#;
        let config = parse_service(toml, Some("mesh-tun-svc")).unwrap();
        assert_eq!(config.network.backend, NetworkBackend::MeshTun);
        assert_eq!(
            config.network.control_socket.as_deref(),
            Some("/tmp/mesh/control.sock")
        );
        assert_eq!(config.network.if_name.as_deref(), Some("tap0"));
        assert_eq!(config.network.address.as_deref(), Some("10.5.0.2/24"));
        assert_eq!(config.network.gateway.as_deref(), Some("10.5.0.1"));
        assert_eq!(config.network.mtu, Some(65520));
        assert!(config.network.default_route);
        assert_eq!(config.network.egress_redirect_port, Some(15001));
        assert_eq!(config.network.egress_redirect_uid, Some(1234));
    }

    #[test]
    fn test_parse_memory_size() {
        assert_eq!(parse_memory_size("4096").unwrap(), 4096);
        assert_eq!(parse_memory_size("256K").unwrap(), 256 * 1024);
        assert_eq!(parse_memory_size("256M").unwrap(), 256 * 1024 * 1024);
        assert_eq!(parse_memory_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_memory_size("1T").unwrap(), 1024 * 1024 * 1024 * 1024);
        // case insensitive
        assert_eq!(parse_memory_size("256m").unwrap(), 256 * 1024 * 1024);
        // with whitespace
        assert_eq!(parse_memory_size(" 100M ").unwrap(), 100 * 1024 * 1024);
    }

    #[test]
    fn test_parse_memory_size_invalid() {
        assert!(parse_memory_size("").is_err());
        assert!(parse_memory_size("abc").is_err());
        assert!(parse_memory_size("M").is_err());
    }

    #[test]
    fn test_invalid_config_empty_command() {
        let toml = r#"
[Service]
ExecStart = ""
"#;
        assert!(parse_service(toml, Some("bad")).is_err());
    }

    #[test]
    fn test_invalid_oom_score() {
        let toml = r#"
[Service]
ExecStart = "/bin/true"
OOMScoreAdjust = 2000
"#;
        assert!(parse_service(toml, Some("bad")).is_err());
    }

    #[test]
    fn test_load_configs_directory() {
        let dir = tempfile::tempdir().unwrap();

        // Write a valid config
        let config_path = dir.path().join("test.toml");
        std::fs::write(
            &config_path,
            r#"
[Service]
ExecStart = "/bin/true"
"#,
        )
        .unwrap();

        // Write a non-toml file (should be skipped)
        std::fs::write(dir.path().join("readme.txt"), "not a config").unwrap();

        let configs = load_system_configs(&[dir.path().to_str().unwrap()]);
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].name, "test");
    }

    #[test]
    fn test_load_configs_nonexistent_dir() {
        let configs = load_system_configs(&["/nonexistent/mesh-init-test"]);
        assert!(configs.is_empty());
    }

    #[test]
    fn normalize_dir_path_strips_trailing_slashes_only() {
        assert_eq!(normalize_dir_path("/"), "/");
        assert_eq!(normalize_dir_path("///"), "/");
        assert_eq!(normalize_dir_path("/etc/mesh-init/"), "/etc/mesh-init");
        assert_eq!(normalize_dir_path("/etc/mesh-init///"), "/etc/mesh-init");
        assert_eq!(normalize_dir_path(""), "");
    }

    #[test]
    fn apply_config_dir_policy_enforces_identity_root_and_default_workdir() {
        let mut cfg = parse_service(
            r#"
[Service]
ExecStart = "/bin/true"
User = "0"
Group = "0"
SupplementaryGroups = ["0"]
AmbientCapabilities = ["CAP_NET_BIND_SERVICE"]
"#,
            Some("app1"),
        )
        .unwrap();
        let entry = ConfigDirEntry {
            dir: "/home/app/etc".to_string(),
            uid: Some(2345),
            gid: None,
            root_dir: Some("/srv/app-root".to_string()),
            workdir: Some("/app".to_string()),
        };
        apply_config_dir_policy(&mut cfg, &entry);
        assert_eq!(cfg.uid, Some(2345));
        assert_eq!(cfg.gid, Some(resolve_primary_gid(2345).unwrap_or(2345)));
        assert!(cfg.user.is_none());
        assert!(cfg.group.is_none());
        assert!(cfg.supplementary_groups.is_empty());
        assert!(cfg.ambient_capabilities.is_empty());
        assert_eq!(cfg.root_directory.as_deref(), Some("/srv/app-root"));
        assert_eq!(cfg.working_directory.as_deref(), Some("/app"));

        let mut explicit_wd = parse_service(
            r#"
[Service]
ExecStart = "/bin/true"
WorkingDirectory = "/custom"
"#,
            Some("app2"),
        )
        .unwrap();
        apply_config_dir_policy(&mut explicit_wd, &entry);
        assert_eq!(explicit_wd.working_directory.as_deref(), Some("/custom"));
    }

    #[test]
    fn load_configs_from_entries_enforces_precedence_and_uid_collision_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let fallback = tmp.path().join("fallback");
        let core = tmp.path().join("core");
        let user_dir = tmp.path().join("user");
        std::fs::create_dir_all(&fallback).unwrap();
        std::fs::create_dir_all(&core).unwrap();
        std::fs::create_dir_all(&user_dir).unwrap();

        std::fs::write(
            fallback.join("shared.toml"),
            "[Service]\nExecStart = '/bin/false'\n",
        )
        .unwrap();
        std::fs::write(
            core.join("shared.toml"),
            "[Service]\nExecStart = '/bin/true'\n",
        )
        .unwrap();
        std::fs::write(
            user_dir.join("user-svc.toml"),
            "[Service]\nExecStart = '/bin/true'\nUser = 'root'\n",
        )
        .unwrap();

        let entries = vec![
            ConfigDirEntry::plain(fallback.to_string_lossy()),
            ConfigDirEntry::plain(core.to_string_lossy()),
            ConfigDirEntry {
                dir: user_dir.to_string_lossy().into_owned(),
                uid: Some(2345),
                gid: Some(2345),
                root_dir: None,
                workdir: Some("/work".to_string()),
            },
        ];

        let loaded =
            load_configs_from_entries(&entries, Some(&user_dir.to_string_lossy()), None).unwrap();
        assert_eq!(loaded.len(), 2);
        let shared = loaded.iter().find(|c| c.name == "shared").unwrap();
        assert_eq!(shared.command, "/bin/true");
        assert_eq!(shared.uid, None);
        let user_svc = loaded.iter().find(|c| c.name == "user-svc").unwrap();
        assert_eq!(user_svc.uid, Some(2345));
        assert_eq!(user_svc.gid, Some(2345));
        assert_eq!(user_svc.working_directory.as_deref(), Some("/work"));

        // Strict add of a UID-scoped dir that collides with `shared` must error.
        std::fs::write(
            user_dir.join("shared.toml"),
            "[Service]\nExecStart = '/bin/sleep 5'\n",
        )
        .unwrap();
        let err = load_configs_from_entries(&entries, Some(&user_dir.to_string_lossy()), None)
            .unwrap_err();
        assert!(err.to_string().contains("conflicts"), "{err}");

        // Non-strict reload skips the colliding UID unit without disrupting core.
        let reloaded = load_configs_from_entries(&entries, None, None).unwrap();
        assert_eq!(reloaded.len(), 2);
        let shared_after = reloaded.iter().find(|c| c.name == "shared").unwrap();
        assert_eq!(shared_after.command, "/bin/true");
    }

    #[test]
    fn manifest_triggers_trusted_checks_provenance_and_strips_on_load() {
        let tmp = tempfile::tempdir().unwrap();
        let trusted_dir = tmp.path().join("trusted");
        let outside_dir = tmp.path().join("outside");
        let uid_dir = tmp.path().join("app-uid");
        let world_dir = tmp.path().join("world-dir");
        std::fs::create_dir_all(&trusted_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::create_dir_all(&uid_dir).unwrap();
        std::fs::create_dir_all(&world_dir).unwrap();

        let toml = r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "hook"
trigger = "control.request"
rules = ["true"]
"#;
        let trusted_path = trusted_dir.join("trusted.toml");
        let outside_path = outside_dir.join("outside.toml");
        let uid_path = uid_dir.join("uid.toml");
        let writable_file_path = trusted_dir.join("writable.toml");
        let world_dir_file = world_dir.join("svc.toml");
        for path in [
            &trusted_path,
            &outside_path,
            &uid_path,
            &writable_file_path,
            &world_dir_file,
        ] {
            std::fs::write(path, toml).unwrap();
        }
        std::fs::set_permissions(&writable_file_path, std::fs::Permissions::from_mode(0o666))
            .unwrap();
        std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        let entries = vec![
            ConfigDirEntry::plain(trusted_dir.to_string_lossy()),
            ConfigDirEntry::plain(world_dir.to_string_lossy()),
            ConfigDirEntry {
                dir: uid_dir.to_string_lossy().into_owned(),
                uid: Some(unsafe { libc::geteuid() }),
                gid: None,
                root_dir: None,
                workdir: None,
            },
        ];

        let mut cfg = load_app_config(&trusted_path).unwrap();
        assert!(manifest_triggers_trusted(&cfg, &entries));

        // In root mode, paths under world-writable /tmp must be rejected.
        assert!(!manifest_triggers_trusted_with_euid(&cfg, &entries, 0));

        // Missing source_path or source outside config_dirs must be rejected.
        let mut no_source = cfg.clone();
        no_source.source_path = None;
        assert!(!manifest_triggers_trusted(&no_source, &entries));
        cfg.source_path = Some(outside_path.to_string_lossy().into_owned());
        assert!(!manifest_triggers_trusted(&cfg, &entries));

        // Loaded snapshot retains trusted unit triggers and strips untrusted ones.
        let loaded = load_configs_from_entries(&entries, None, None).unwrap();
        let trusted_loaded = loaded.iter().find(|c| c.name == "trusted").unwrap();
        assert_eq!(trusted_loaded.triggers.len(), 1);
        for stripped in ["writable", "svc", "uid"] {
            let entry = loaded.iter().find(|c| c.name == stripped).unwrap();
            assert!(
                entry.triggers.is_empty(),
                "expected triggers stripped for {stripped}"
            );
        }
    }
}
