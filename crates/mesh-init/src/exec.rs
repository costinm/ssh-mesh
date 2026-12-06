//! In-place process replacement (`execve`) and root switching (`switch_root` / `pivot_root`).
//!
//! Supports replacing `mesh-init` with a newer version of itself, switching PID 1 to another
//! init (such as `systemd`), and transitioning out of an initramfs (`switch_root`) or between
//! mounted root filesystems (`pivot_root`).

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Parameters for `mesh-init.pivot`.
#[derive(Debug, Clone, Default)]
pub struct ExecRequest {
    pub command: Option<String>,
    pub args: Option<Vec<String>>,
    pub env: HashMap<String, String>,
    pub stop_services: Option<bool>,
    pub root: Option<String>,
    pub root_mode: Option<String>,
    pub old_root: Option<String>,
    pub move_mounts: Option<bool>,
}

fn parse_optional_string(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("pivot field {key} must be a string"),
    }
}

fn parse_optional_bool(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<bool>> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Bool(b)) => Ok(Some(*b)),
        Some(serde_json::Value::String(s)) => s
            .parse::<bool>()
            .map(Some)
            .with_context(|| format!("pivot field {key} must be a boolean")),
        Some(_) => bail!("pivot field {key} must be a boolean"),
    }
}

fn parse_optional_args(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<Vec<String>>> {
    match obj.get("args") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .context("pivot field args elements must be strings")
            })
            .collect::<Result<Vec<String>>>()
            .map(Some),
        Some(serde_json::Value::String(raw)) => {
            if raw.trim_start().starts_with('[') {
                serde_json::from_str::<Vec<String>>(raw)
                    .map(Some)
                    .context("pivot field args JSON array must contain strings")
            } else if raw.is_empty() {
                Ok(Some(Vec::new()))
            } else {
                Ok(Some(
                    raw.split(',')
                        .filter(|item| !item.is_empty())
                        .map(str::to_string)
                        .collect(),
                ))
            }
        }
        Some(serde_json::Value::Number(n)) => Ok(Some(vec![n.to_string()])),
        Some(serde_json::Value::Bool(b)) => Ok(Some(vec![b.to_string()])),
        Some(_) => bail!("pivot field args must be a string array or string list"),
    }
}

fn parse_env_map(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<HashMap<String, String>> {
    match obj.get("env") {
        None | Some(serde_json::Value::Null) => Ok(HashMap::new()),
        Some(serde_json::Value::Object(entries)) => entries
            .iter()
            .map(|(k, v)| {
                v.as_str()
                    .map(|s| (k.clone(), s.to_string()))
                    .with_context(|| format!("pivot env.{k} must be a string"))
            })
            .collect(),
        Some(serde_json::Value::String(raw)) => {
            serde_json::from_str::<HashMap<String, String>>(raw)
                .context("pivot field env JSON string must be a string map")
        }
        Some(_) => bail!("pivot field env must be an object of string values"),
    }
}

impl ExecRequest {
    /// Decode `mesh-init.pivot` parameters from structured JSON, text lines,
    /// or a `TaggedCatalog::documented_request` payload.
    pub fn from_json_value(value: &serde_json::Value) -> Result<Self> {
        let obj = value
            .as_object()
            .context("pivot parameters must be a JSON object")?;
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "method"
                    | "id"
                    | "command"
                    | "args"
                    | "env"
                    | "stop_services"
                    | "root"
                    | "root_mode"
                    | "old_root"
                    | "move_mounts"
            ) {
                bail!("unknown pivot field {key:?}");
            }
        }
        Ok(Self {
            command: parse_optional_string(obj, "command")?,
            args: parse_optional_args(obj)?,
            env: parse_env_map(obj)?,
            stop_services: parse_optional_bool(obj, "stop_services")?,
            root: parse_optional_string(obj, "root")?,
            root_mode: parse_optional_string(obj, "root_mode")?,
            old_root: parse_optional_string(obj, "old_root")?,
            move_mounts: parse_optional_bool(obj, "move_mounts")?,
        })
    }
}

/// Effective root-switching mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootSwitchMode {
    SwitchRoot,
    PivotRoot,
}

impl RootSwitchMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SwitchRoot => "switch_root",
            Self::PivotRoot => "pivot_root",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootSwitchRequestMode {
    Auto,
    SwitchRoot,
    PivotRoot,
}

/// Validated root transition plan.
#[derive(Debug, Clone)]
pub struct RootSwitchPlan {
    pub new_root: PathBuf,
    new_root_c: CString,
    pub mode: RootSwitchMode,
    pub is_initrd: bool,
    pub old_root_rel: Option<String>,
    old_root_c: Option<CString>,
    pub move_mounts: bool,
}

/// Validated `execve` plan prepared before tearing down the control server and runtime.
#[derive(Debug, Clone)]
pub struct ExecPlan {
    pub command: String,
    command_c: CString,
    pub args: Vec<String>,
    argv_c: Vec<CString>,
    env_overrides: HashMap<String, String>,
    pub stop_services: bool,
    pub root: Option<RootSwitchPlan>,
}

fn parse_root_mode(raw: Option<&str>) -> Result<RootSwitchRequestMode> {
    let Some(raw) = raw else {
        return Ok(RootSwitchRequestMode::Auto);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(RootSwitchRequestMode::Auto),
        "switch_root" | "switch-root" | "switchroot" => Ok(RootSwitchRequestMode::SwitchRoot),
        "pivot_root" | "pivot-root" | "pivotroot" => Ok(RootSwitchRequestMode::PivotRoot),
        _ => bail!("invalid root_mode {raw:?}; expected auto, switch_root, or pivot_root"),
    }
}

fn path_to_cstring(path: &Path, label: &str) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("{label} path contains NUL byte: {}", path.display()))
}

fn str_to_cstring(value: &str, label: &str) -> Result<CString> {
    CString::new(value.as_bytes())
        .map_err(|_| anyhow::anyhow!("{label} contains NUL byte: {value:?}"))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

/// Resolve absolute and relative symlinks strictly inside `root`, never against the host `/`.
/// Parent-directory components (`..`) clamp at `root`, and symlink traversal is bounded to 40 hops.
pub fn resolve_in_root(root: &Path, path: &str) -> std::io::Result<PathBuf> {
    let mut pending = PathBuf::from(path);
    let mut parts = PathBuf::new();
    let mut links = 0usize;
    while let Some(component) = pending.components().next() {
        let rest: PathBuf = pending.components().skip(1).collect();
        match component {
            Component::RootDir => parts.clear(),
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(part) => {
                parts.push(part);
                if let Ok(link) = std::fs::read_link(root.join(&parts)) {
                    links += 1;
                    if links > 40 {
                        return Err(std::io::Error::other(
                            "symlink loop while resolving path in root",
                        ));
                    }
                    parts.pop();
                    pending = link.join(rest);
                    continue;
                }
            }
            Component::CurDir | Component::Prefix(_) => {}
        }
        pending = rest;
    }
    Ok(root.join(parts))
}

fn parse_mountinfo_unescape(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_mountinfo_line(line: &str) -> Option<(u64, u64, String, &str)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 8 {
        return None;
    }
    let sep = parts.iter().position(|&p| p == "-")?;
    if sep < 5 || sep + 1 >= parts.len() {
        return None;
    }
    let mount_id = parts[0].parse::<u64>().ok()?;
    let parent_id = parts[1].parse::<u64>().ok()?;
    let mount_point = parse_mountinfo_unescape(parts[4]);
    let fstype = parts[sep + 1];
    Some((mount_id, parent_id, mount_point, fstype))
}

/// Determine whether `/` is an initramfs/rootfs based on `/proc/self/mountinfo` and
/// whether `/` is ramfs/tmpfs when mountinfo has no `/` entry.
///
/// The kernel's `pivot_root(2)` rejects `/` with `EINVAL` when the root mount has no
/// parent (`mount_id == parent_id`, such as kernel `rootfs` / early initramfs). After
/// switching to a real root (or inside a mount namespace), `/` has a distinct parent
/// mount (`mount_id != parent_id`) and `pivot_root` succeeds.
pub(crate) fn is_initrd_from_mountinfo(mountinfo: &str, root_is_ramfs_or_tmpfs: bool) -> bool {
    let mut last_root: Option<(u64, u64, &str)> = None;
    for line in mountinfo.lines() {
        if let Some((mount_id, parent_id, mount_point, fstype)) = parse_mountinfo_line(line)
            && mount_point == "/"
        {
            last_root = Some((mount_id, parent_id, fstype));
        }
    }
    match last_root {
        Some((mount_id, parent_id, fstype)) => fstype == "rootfs" || mount_id == parent_id,
        None => root_is_ramfs_or_tmpfs,
    }
}

pub(crate) fn is_mountpoint_in_mountinfo(mountinfo: &str, target: &Path) -> bool {
    let target_str = target.to_string_lossy();
    mountinfo
        .lines()
        .filter_map(parse_mountinfo_line)
        .any(|(_, _, mount_point, _)| mount_point == target_str)
}

fn open_dir_readonly(path: &CStr) -> std::io::Result<File> {
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn is_ramfs_or_tmpfs(dir: &File) -> Option<libc::dev_t> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(dir.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    let st = unsafe { st.assume_init() };
    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(dir.as_raw_fd(), sfs.as_mut_ptr()) } != 0 {
        return None;
    }
    const RAMFS_MAGIC: u64 = 0x8584_58f6;
    let sfs = unsafe { sfs.assume_init() };
    let ftype = sfs.f_type as u64;
    if ftype == RAMFS_MAGIC || ftype == (libc::TMPFS_MAGIC as u64) {
        Some(st.st_dev)
    } else {
        None
    }
}

/// Detect whether the current root filesystem is an initramfs (`rootfs` or parentless root).
pub fn detect_initrd_root() -> bool {
    let root_is_ramfs_or_tmpfs = open_dir_readonly(c"/")
        .ok()
        .and_then(|dir| is_ramfs_or_tmpfs(&dir))
        .is_some();
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    is_initrd_from_mountinfo(&mountinfo, root_is_ramfs_or_tmpfs)
}

/// Remove entries inside an initramfs root directory strictly staying on `root_dev`
/// so active mountpoints and child mounts are never crossed or modified.
pub(crate) fn clean_dir_same_dev(dir: &File, root_dev: libc::dev_t) {
    let dup_fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return;
    }
    let d = unsafe { libc::fdopendir(dup_fd) };
    if d.is_null() {
        unsafe { libc::close(dup_fd) };
        return;
    }
    let mut entries = Vec::new();
    loop {
        let dent = unsafe { libc::readdir(d) };
        if dent.is_null() {
            break;
        }
        let name = unsafe { CStr::from_ptr((*dent).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        entries.push(name.to_owned());
    }
    unsafe { libc::closedir(d) };

    for name in entries {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            continue;
        }
        let st = unsafe { st.assume_init() };
        if st.st_dev != root_dev {
            continue;
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            let sub_fd = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if sub_fd >= 0 {
                let sub = unsafe { File::from_raw_fd(sub_fd) };
                clean_dir_same_dev(&sub, root_dev);
            }
            unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
        } else {
            unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        }
    }
}

/// Validate and construct an [`ExecPlan`] before shutting down services or the control plane.
pub fn build_exec_plan(req: ExecRequest, self_argv: &[String]) -> Result<ExecPlan> {
    for (key, value) in &req.env {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            bail!("invalid environment variable name {key:?}");
        }
        if value.contains('\0') {
            bail!("environment variable {key} contains NUL byte");
        }
    }

    if req.root.is_none() {
        if req.root_mode.is_some() {
            bail!("root_mode requires root");
        }
        if req.old_root.is_some() {
            bail!("old_root requires root");
        }
        if req.move_mounts.is_some() {
            bail!("move_mounts requires root");
        }
    }

    let (command, args, root_plan) = if let Some(raw_root) = req.root {
        if raw_root.is_empty() || !raw_root.starts_with('/') || raw_root.contains('\0') {
            bail!("root must be a non-empty absolute path");
        }
        if Path::new(&raw_root)
            .components()
            .any(|c| c == Component::ParentDir)
        {
            bail!("root must not contain '..'");
        }
        let canonical_root = std::fs::canonicalize(&raw_root)
            .with_context(|| format!("canonicalize root {raw_root}"))?;
        if !canonical_root.is_dir() || canonical_root == Path::new("/") {
            bail!(
                "root {} must be an existing directory other than /",
                canonical_root.display()
            );
        }
        let new_root_c = path_to_cstring(&canonical_root, "root")?;

        let requested_mode = parse_root_mode(req.root_mode.as_deref())?;
        let is_initrd = detect_initrd_root();
        let mode = match requested_mode {
            RootSwitchRequestMode::Auto => {
                if is_initrd {
                    RootSwitchMode::SwitchRoot
                } else {
                    RootSwitchMode::PivotRoot
                }
            }
            RootSwitchRequestMode::SwitchRoot => RootSwitchMode::SwitchRoot,
            RootSwitchRequestMode::PivotRoot => RootSwitchMode::PivotRoot,
        };

        let (old_root_rel, old_root_c) = if let Some(raw_old) = req.old_root {
            if mode != RootSwitchMode::PivotRoot {
                bail!("old_root is only supported with pivot_root");
            }
            if raw_old.is_empty()
                || !raw_old.starts_with('/')
                || raw_old == "/"
                || raw_old.contains('\0')
            {
                bail!("old_root must be a non-root absolute path inside root");
            }
            let mut cur = canonical_root.clone();
            let mut rel_parts = Vec::new();
            for comp in Path::new(&raw_old).components() {
                match comp {
                    Component::RootDir | Component::CurDir => {}
                    Component::ParentDir => bail!("old_root must not contain '..'"),
                    Component::Normal(part) => {
                        cur.push(part);
                        let meta = std::fs::symlink_metadata(&cur).with_context(|| {
                            format!(
                                "inspect old_root component {} inside {}",
                                cur.display(),
                                canonical_root.display()
                            )
                        })?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            bail!(
                                "old_root component {} must be a real directory (no symlinks)",
                                cur.display()
                            );
                        }
                        rel_parts.push(part.to_string_lossy().into_owned());
                    }
                    Component::Prefix(_) => bail!("invalid old_root path"),
                }
            }
            if rel_parts.is_empty() {
                bail!("old_root must be a subdirectory inside root");
            }
            let rel = format!("/{}", rel_parts.join("/"));
            let c = path_to_cstring(&cur, "old_root")?;
            (Some(rel), Some(c))
        } else {
            (None, None)
        };

        let cmd = req
            .command
            .filter(|c| !c.is_empty())
            .context("pivot with root requires an explicit command")?;
        if !cmd.starts_with('/') || cmd.contains('\0') {
            bail!("command with root must be an absolute path without NUL bytes");
        }
        let resolved = resolve_in_root(&canonical_root, &cmd)
            .with_context(|| format!("resolve {cmd} inside {}", canonical_root.display()))?;
        let meta = std::fs::metadata(&resolved)
            .with_context(|| format!("stat {} inside {}", cmd, canonical_root.display()))?;
        if !meta.is_file() {
            bail!(
                "command {cmd} inside {} is not a regular file",
                canonical_root.display()
            );
        }
        if meta.permissions().mode() & 0o111 == 0 {
            bail!(
                "command {cmd} inside {} is not executable",
                canonical_root.display()
            );
        }
        let resolved_c = path_to_cstring(&resolved, "resolved command")?;
        if unsafe { libc::access(resolved_c.as_ptr(), libc::X_OK) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "command {cmd} inside {} is not executable",
                    canonical_root.display()
                )
            });
        }

        let plan = RootSwitchPlan {
            new_root: canonical_root,
            new_root_c,
            mode,
            is_initrd,
            old_root_rel,
            old_root_c,
            move_mounts: req.move_mounts.unwrap_or(true),
        };
        (cmd, req.args.unwrap_or_default(), Some(plan))
    } else if let Some(cmd) = req.command {
        if cmd.is_empty() || !cmd.starts_with('/') || cmd.contains('\0') {
            bail!("command must be a non-empty absolute path");
        }
        let cmd_path = Path::new(&cmd);
        let meta = std::fs::metadata(cmd_path).with_context(|| format!("stat command {cmd}"))?;
        if !meta.is_file() {
            bail!("command {cmd} is not a regular file");
        }
        let cmd_c = str_to_cstring(&cmd, "command")?;
        if meta.permissions().mode() & 0o111 == 0
            || unsafe { libc::access(cmd_c.as_ptr(), libc::X_OK) } != 0
        {
            bail!("command {cmd} is not executable");
        }
        (cmd, req.args.unwrap_or_default(), None)
    } else {
        // Self re-exec: prefer original absolute argv[0] so symlink upgrades (e.g.
        // `/opt/ssh-mesh/bin/mesh-init` updated to a new Nix store path) pick up the new target.
        let arg0_candidate = self_argv
            .first()
            .filter(|a| a.starts_with('/') && !a.contains('\0'))
            .filter(|a| is_executable_file(Path::new(a)))
            .cloned();
        let cmd = if let Some(cmd) = arg0_candidate {
            cmd
        } else {
            let exe = std::env::current_exe()
                .context("cannot resolve current executable for self re-exec")?;
            let exe_str = exe.to_string_lossy().into_owned();
            if exe_str.ends_with(" (deleted)") || !is_executable_file(&exe) {
                bail!(
                    "current executable ({exe_str}) is deleted or not executable; pass an explicit command"
                );
            }
            exe_str
        };
        let default_args = self_argv.get(1..).unwrap_or_default().to_vec();
        (cmd, req.args.unwrap_or(default_args), None)
    };

    let command_c = str_to_cstring(&command, "command")?;
    let mut argv_c = Vec::with_capacity(args.len() + 1);
    argv_c.push(command_c.clone());
    for arg in &args {
        argv_c.push(str_to_cstring(arg, "exec arg")?);
    }

    Ok(ExecPlan {
        command,
        command_c,
        args,
        argv_c,
        env_overrides: req.env,
        stop_services: req.stop_services.unwrap_or(true),
        root: root_plan,
    })
}

pub(crate) fn build_envp(overrides: &HashMap<String, String>) -> Result<Vec<CString>> {
    let mut merged: BTreeMap<std::ffi::OsString, std::ffi::OsString> =
        std::env::vars_os().collect();
    for (k, v) in overrides {
        merged.insert(k.into(), v.into());
    }
    merged
        .into_iter()
        .map(|(k, v)| {
            let mut bytes = Vec::with_capacity(k.len() + 1 + v.len());
            bytes.extend_from_slice(k.as_encoded_bytes());
            bytes.push(b'=');
            bytes.extend_from_slice(v.as_encoded_bytes());
            CString::new(bytes).map_err(|e| anyhow::anyhow!("environment entry contains NUL: {e}"))
        })
        .collect()
}

fn mark_fds_cloexec_from(min_fd: u32) {
    // CLOSE_RANGE_CLOEXEC = 4 (Linux >= 5.11).
    let rc = unsafe { libc::syscall(libc::SYS_close_range, min_fd, u32::MAX, 4u32) };
    if rc == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return;
    };
    for entry in entries.flatten() {
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        if fd < min_fd as i32 {
            continue;
        }
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
            unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
}

fn reset_signals_for_exec() {
    for sig in 1..64 {
        if sig == libc::SIGKILL || sig == libc::SIGSTOP || sig == 32 || sig == 33 {
            continue;
        }
        unsafe { libc::signal(sig, libc::SIG_DFL) };
    }
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
    }
}

fn same_dev(a: &Path, b: &Path) -> Option<bool> {
    let a_c = CString::new(a.as_os_str().as_bytes()).ok()?;
    let b_c = CString::new(b.as_os_str().as_bytes()).ok()?;
    let mut st_a = std::mem::MaybeUninit::<libc::stat>::uninit();
    let mut st_b = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::stat(a_c.as_ptr(), st_a.as_mut_ptr()) } != 0
        || unsafe { libc::stat(b_c.as_ptr(), st_b.as_mut_ptr()) } != 0
    {
        return None;
    }
    let st_a = unsafe { st_a.assume_init() };
    let st_b = unsafe { st_b.assume_init() };
    Some(st_a.st_dev == st_b.st_dev)
}

fn stat_dev(path: &CStr) -> Option<libc::dev_t> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::stat(path.as_ptr(), st.as_mut_ptr()) } == 0 {
        Some(unsafe { st.assume_init() }.st_dev)
    } else {
        None
    }
}

fn perform_root_switch(root: &RootSwitchPlan) -> Result<()> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();

    // Ensure mount propagation is private so MS_MOVE and pivot_root never fail with EINVAL
    // when `/` is MS_SHARED.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("make / mount propagation private");
    }

    if !is_mountpoint_in_mountinfo(&mountinfo, &root.new_root)
        && unsafe {
            libc::mount(
                root.new_root_c.as_ptr(),
                root.new_root_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            )
        } != 0
    {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "bind-mount new root {} onto itself",
                root.new_root.display()
            )
        });
    }

    if root.move_mounts {
        // Move /proc last so earlier checks / warnings can still use procfs if needed.
        for sub in ["dev", "sys", "run", "proc"] {
            let src = Path::new("/").join(sub);
            if root.new_root.starts_with(&src) {
                continue;
            }
            let dst = root.new_root.join(sub);
            let src_mounted = is_mountpoint_in_mountinfo(&mountinfo, &src)
                || same_dev(&src, Path::new("/")) == Some(false);
            if !src_mounted {
                continue;
            }
            if !std::fs::symlink_metadata(&dst).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let dst_already_mounted = is_mountpoint_in_mountinfo(&mountinfo, &dst)
                || same_dev(&dst, &root.new_root) == Some(false);
            if dst_already_mounted {
                continue;
            }
            let Ok(src_c) = path_to_cstring(&src, "move_mounts src") else {
                continue;
            };
            let Ok(dst_c) = path_to_cstring(&dst, "move_mounts dst") else {
                continue;
            };
            if unsafe {
                libc::mount(
                    src_c.as_ptr(),
                    dst_c.as_ptr(),
                    std::ptr::null(),
                    libc::MS_MOVE,
                    std::ptr::null(),
                )
            } != 0
            {
                let err = std::io::Error::last_os_error();
                eprintln!(
                    "mesh-init: warning: mount --move {} -> {} failed: {err}",
                    src.display(),
                    dst.display()
                );
            }
        }
    }

    match root.mode {
        RootSwitchMode::SwitchRoot => {
            let old_root = open_dir_readonly(c"/").ok();
            let old_ramfs_dev = if root.is_initrd {
                old_root.as_ref().and_then(is_ramfs_or_tmpfs)
            } else {
                None
            };

            if unsafe { libc::chdir(root.new_root_c.as_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("chdir {}", root.new_root.display()));
            }

            let cleanup_old = match (old_root, old_ramfs_dev) {
                (Some(old_root), Some(old_dev))
                    if root.is_initrd && stat_dev(c".") != Some(old_dev) =>
                {
                    Some((old_root, old_dev))
                }
                _ => None,
            };

            if unsafe {
                libc::mount(
                    c".".as_ptr(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_MOVE,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("switch_root mount --move . /");
            }

            if let Some((old_root, old_dev)) = cleanup_old {
                clean_dir_same_dev(&old_root, old_dev);
            }

            if unsafe { libc::chroot(c".".as_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error()).context("switch_root chroot .");
            }
            if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error()).context("switch_root chdir /");
            }
        }
        RootSwitchMode::PivotRoot => {
            if unsafe { libc::chdir(root.new_root_c.as_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("chdir {}", root.new_root.display()));
            }
            if let Some(old_root_c) = &root.old_root_c {
                if unsafe {
                    libc::syscall(
                        libc::SYS_pivot_root,
                        root.new_root_c.as_ptr(),
                        old_root_c.as_ptr(),
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error())
                        .context("pivot_root(new_root, old_root)");
                }
                if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                    return Err(std::io::Error::last_os_error()).context("pivot_root chdir /");
                }
            } else {
                // Pivot onto "." then detach the old root stacked on ".", which works even
                // when the new root is read-only.
                if unsafe { libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c".".as_ptr()) } != 0
                {
                    return Err(std::io::Error::last_os_error()).context("pivot_root(., .)");
                }
                if unsafe { libc::umount2(c".".as_ptr(), libc::MNT_DETACH) } != 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("pivot_root detach old root");
                }
                if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
                    return Err(std::io::Error::last_os_error()).context("pivot_root chdir /");
                }
            }
        }
    }

    Ok(())
}

fn cstring_ptrs(values: &[CString]) -> Vec<*const libc::c_char> {
    let mut ptrs = Vec::with_capacity(values.len() + 1);
    ptrs.extend(values.iter().map(|s| s.as_ptr()));
    ptrs.push(std::ptr::null());
    ptrs
}

fn open_self_exe_fd() -> Option<OwnedFd> {
    let fd = unsafe { libc::open(c"/proc/self/exe".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd >= 0 {
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    } else {
        None
    }
}

/// Replace the running process with `plan` on the main thread after runtime/capture teardown.
///
/// Never returns on success. If running as PID 1 and replacement fails, attempts emergency
/// `execveat` recovery into `/proc/self/exe`, or holds PID 1 reaping children rather than
/// exiting and panicking the kernel.
pub fn execute_plan(plan: &ExecPlan, orig_argv: &[String]) -> Result<()> {
    let is_pid1 = crate::process::is_pid1();
    let self_exe_fd = if is_pid1 { open_self_exe_fd() } else { None };
    let orig_envp = build_envp(&HashMap::new())?;
    let envp = build_envp(&plan.env_overrides)?;

    mark_fds_cloexec_from(3);
    reset_signals_for_exec();

    let exec_err = (|| -> Result<()> {
        if let Some(root) = &plan.root {
            perform_root_switch(root)?;
        }
        let argv_ptrs = cstring_ptrs(&plan.argv_c);
        let envp_ptrs = cstring_ptrs(&envp);
        unsafe {
            libc::execve(
                plan.command_c.as_ptr(),
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
            );
        }
        Err(std::io::Error::last_os_error()).with_context(|| format!("execve {}", plan.command))
    })()
    .unwrap_err();

    eprintln!("mesh-init: exec failed: {exec_err:#}");

    if !is_pid1 {
        return Err(exec_err);
    }

    if let Some(exe_fd) = self_exe_fd {
        let mut fallback_argv = Vec::new();
        for arg in orig_argv {
            if let Ok(c) = CString::new(arg.as_bytes()) {
                fallback_argv.push(c);
            }
        }
        if fallback_argv.is_empty() {
            fallback_argv.push(CString::new("mesh-init").expect("static string has no NUL"));
        }
        let argv_ptrs = cstring_ptrs(&fallback_argv);
        let envp_ptrs = cstring_ptrs(&orig_envp);
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                exe_fd.as_raw_fd(),
                c"".as_ptr(),
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
        }
        eprintln!(
            "mesh-init: PID 1 recovery execveat failed: {}",
            std::io::Error::last_os_error()
        );
    }

    eprintln!("mesh-init: PID 1 entering emergency zombie-reap loop");
    loop {
        let mut status = 0;
        while unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) } > 0 {}
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn detects_initrd_vs_real_root_from_mountinfo() {
        let kernel_rootfs = "1 1 0:2 / / rw - rootfs rootfs rw\n";
        assert!(is_initrd_from_mountinfo(kernel_rootfs, true));
        assert!(is_initrd_from_mountinfo(kernel_rootfs, false));

        let tmpfs_initrd = "2 2 0:15 / / rw,relatime - tmpfs tmpfs rw\n";
        assert!(is_initrd_from_mountinfo(tmpfs_initrd, true));

        let real_ext4 =
            "34 2 259:1 /c/roots/ROOTA / rw,relatime shared:1 - ext4 /dev/nvme2n1p1 rw\n";
        assert!(!is_initrd_from_mountinfo(real_ext4, false));

        let unshare_ns = "571 565 259:1 / / rw,relatime - ext4 /dev/nvme2n1p1 rw\n";
        assert!(!is_initrd_from_mountinfo(unshare_ns, false));

        let post_initrd_tmpfs = "35 1 0:25 / / rw,relatime - tmpfs tmpfs rw\n";
        assert!(!is_initrd_from_mountinfo(post_initrd_tmpfs, true));

        let stacked_overmount = concat!(
            "1 1 0:2 / / rw - rootfs rootfs rw\n",
            "40 1 259:1 / / rw,relatime - ext4 /dev/sda1 rw\n",
        );
        assert!(!is_initrd_from_mountinfo(stacked_overmount, false));

        assert!(is_initrd_from_mountinfo("", true));
        assert!(!is_initrd_from_mountinfo("", false));
    }

    #[test]
    fn mountpoint_lookup_handles_exact_and_escaped_paths() {
        let mountinfo = concat!(
            "34 2 259:1 / / rw - ext4 /dev/sda1 rw\n",
            "35 34 0:5 / /dev rw - devtmpfs devtmpfs rw\n",
            "36 34 0:20 / /mnt/with\\040space rw - tmpfs tmpfs rw\n",
        );
        assert!(is_mountpoint_in_mountinfo(mountinfo, Path::new("/")));
        assert!(is_mountpoint_in_mountinfo(mountinfo, Path::new("/dev")));
        assert!(!is_mountpoint_in_mountinfo(mountinfo, Path::new("/de")));
        assert!(!is_mountpoint_in_mountinfo(
            mountinfo,
            Path::new("/dev/pts")
        ));
        assert!(is_mountpoint_in_mountinfo(
            mountinfo,
            Path::new("/mnt/with space")
        ));
    }

    #[test]
    fn resolve_in_root_handles_links_clamps_parent_and_rejects_loops() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("sbin")).unwrap();
        std::fs::write(root.join("bin/target"), "ok").unwrap();

        assert_eq!(
            resolve_in_root(root, "/bin/target").unwrap(),
            root.join("bin/target")
        );
        symlink("/bin/target", root.join("sbin/abs-init")).unwrap();
        assert_eq!(
            resolve_in_root(root, "/sbin/abs-init").unwrap(),
            root.join("bin/target")
        );

        symlink("../../../bin/target", root.join("sbin/clamped")).unwrap();
        assert_eq!(
            resolve_in_root(root, "/sbin/clamped").unwrap(),
            root.join("bin/target")
        );

        symlink("/loop", root.join("loop")).unwrap();
        assert!(resolve_in_root(root, "/loop").is_err());
    }

    #[test]
    fn clean_dir_same_dev_removes_contents_without_crossing_symlink_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"keep").unwrap();

        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/file1"), b"one").unwrap();
        std::fs::write(dir.path().join("a/b/file2"), b"two").unwrap();
        symlink(outside.path(), dir.path().join("a/link_dir")).unwrap();

        let dir_fd = File::open(dir.path()).unwrap();
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        assert_eq!(
            unsafe { libc::fstat(dir_fd.as_raw_fd(), st.as_mut_ptr()) },
            0
        );
        let dev = unsafe { st.assume_init() }.st_dev;

        clean_dir_same_dev(&dir_fd, dev);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        assert!(outside.path().join("keep").is_file());
    }

    fn make_exec(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, "#!/bin/sh\necho ok\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn build_exec_plan_prefers_absolute_symlink_argv0_for_self_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = dir.path().join("v1/mesh-init");
        make_exec(&v1);
        let current = dir.path().join("current/mesh-init");
        std::fs::create_dir_all(current.parent().unwrap()).unwrap();
        symlink(&v1, &current).unwrap();

        let self_argv = vec![current.to_string_lossy().into_owned(), "--flag".to_string()];
        let plan = build_exec_plan(ExecRequest::default(), &self_argv).unwrap();
        assert_eq!(plan.command, current.to_string_lossy());
        assert_eq!(plan.args, vec!["--flag"]);
        assert!(plan.stop_services);
        assert!(plan.root.is_none());
    }

    #[test]
    fn build_exec_plan_validates_root_and_command_constraints() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("rootfs");
        make_exec(&root.join("bin/init-real"));
        std::fs::create_dir_all(root.join("sbin")).unwrap();
        symlink("/bin/init-real", root.join("sbin/init")).unwrap();
        std::fs::create_dir_all(root.join("oldroot")).unwrap();
        std::fs::write(root.join("bin/not-exec"), "data").unwrap();
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        symlink(&outside_dir, root.join("escape")).unwrap();

        // Reject root-only options without root.
        assert!(
            build_exec_plan(
                ExecRequest {
                    command: Some("/bin/sh".into()),
                    root_mode: Some("pivot_root".into()),
                    ..Default::default()
                },
                &[],
            )
            .is_err()
        );
        assert!(
            build_exec_plan(
                ExecRequest {
                    command: Some("/bin/sh".into()),
                    old_root: Some("/oldroot".into()),
                    ..Default::default()
                },
                &[],
            )
            .is_err()
        );
        assert!(
            build_exec_plan(
                ExecRequest {
                    command: Some("/bin/sh".into()),
                    move_mounts: Some(false),
                    ..Default::default()
                },
                &[],
            )
            .is_err()
        );

        // Reject root="/" or relative or "..".
        for bad_root in ["/", "rel", "/tmp/../etc"] {
            assert!(
                build_exec_plan(
                    ExecRequest {
                        command: Some("/bin/sh".into()),
                        root: Some(bad_root.into()),
                        ..Default::default()
                    },
                    &[],
                )
                .is_err(),
                "{bad_root}"
            );
        }

        // Reject missing command when root is set.
        assert!(
            build_exec_plan(
                ExecRequest {
                    root: Some(root.to_string_lossy().into_owned()),
                    ..Default::default()
                },
                &[],
            )
            .is_err()
        );

        // Reject non-executable inside root.
        assert!(
            build_exec_plan(
                ExecRequest {
                    command: Some("/bin/not-exec".into()),
                    root: Some(root.to_string_lossy().into_owned()),
                    ..Default::default()
                },
                &[],
            )
            .is_err()
        );

        // Reject old_root with switch_root.
        assert!(
            build_exec_plan(
                ExecRequest {
                    command: Some("/sbin/init".into()),
                    root: Some(root.to_string_lossy().into_owned()),
                    root_mode: Some("switch_root".into()),
                    old_root: Some("/oldroot".into()),
                    ..Default::default()
                },
                &[],
            )
            .is_err()
        );

        // Reject symlinked old_root component.
        assert!(
            build_exec_plan(
                ExecRequest {
                    command: Some("/sbin/init".into()),
                    root: Some(root.to_string_lossy().into_owned()),
                    root_mode: Some("pivot_root".into()),
                    old_root: Some("/escape".into()),
                    ..Default::default()
                },
                &[],
            )
            .is_err()
        );

        // Reject invalid env names and NULs.
        assert!(
            build_exec_plan(
                ExecRequest {
                    command: Some("/sbin/init".into()),
                    root: Some(root.to_string_lossy().into_owned()),
                    env: HashMap::from([("BAD=KEY".into(), "val".into())]),
                    ..Default::default()
                },
                &[],
            )
            .is_err()
        );

        // Accept valid root-relative symlink /sbin/init -> /bin/init-real and old_root.
        let plan = build_exec_plan(
            ExecRequest {
                command: Some("/sbin/init".into()),
                args: Some(vec!["--unit=default.target".into()]),
                root: Some(root.to_string_lossy().into_owned()),
                root_mode: Some("pivot_root".into()),
                old_root: Some("/oldroot".into()),
                move_mounts: Some(false),
                stop_services: Some(false),
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        assert_eq!(plan.command, "/sbin/init");
        assert_eq!(plan.args, vec!["--unit=default.target"]);
        assert!(!plan.stop_services);
        let root_plan = plan.root.unwrap();
        assert_eq!(root_plan.mode, RootSwitchMode::PivotRoot);
        assert_eq!(root_plan.old_root_rel.as_deref(), Some("/oldroot"));
        assert!(!root_plan.move_mounts);
    }

    #[test]
    fn build_envp_applies_overrides() {
        let envp = build_envp(&HashMap::from([(
            "MESH_INIT_EXEC_TEST_VAR".to_string(),
            "override_value".to_string(),
        )]))
        .unwrap();
        assert!(
            envp.iter()
                .any(|entry| entry.to_string_lossy() == "MESH_INIT_EXEC_TEST_VAR=override_value")
        );
    }

    #[test]
    fn exec_request_from_json_value_handles_structured_and_cli_forms() {
        let empty = ExecRequest::from_json_value(&serde_json::json!({})).unwrap();
        assert!(empty.command.is_none());
        assert!(empty.args.is_none());
        assert!(empty.env.is_empty());
        assert!(empty.stop_services.is_none());

        let structured = ExecRequest::from_json_value(&serde_json::json!({
            "method": "mesh-init.pivot",
            "id": 7,
            "command": "/sbin/init",
            "args": ["--unit=multi-user.target", "--log-level=info"],
            "env": {"FOO": "bar"},
            "stop_services": false,
            "root": "/sysroot",
            "root_mode": "pivot_root",
            "old_root": "/oldroot",
            "move_mounts": true
        }))
        .unwrap();
        assert_eq!(structured.command.as_deref(), Some("/sbin/init"));
        assert_eq!(
            structured.args,
            Some(vec![
                "--unit=multi-user.target".to_string(),
                "--log-level=info".to_string()
            ])
        );
        assert_eq!(structured.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(structured.stop_services, Some(false));
        assert_eq!(structured.root.as_deref(), Some("/sysroot"));
        assert_eq!(structured.root_mode.as_deref(), Some("pivot_root"));
        assert_eq!(structured.old_root.as_deref(), Some("/oldroot"));
        assert_eq!(structured.move_mounts, Some(true));

        let cli_json = ExecRequest::from_json_value(&serde_json::json!({
            "command": "/bin/sh",
            "args": r#"["-c","echo hi"]"#,
            "env": r#"{"VAR":"1"}"#,
            "stop_services": "false"
        }))
        .unwrap();
        assert_eq!(
            cli_json.args,
            Some(vec!["-c".to_string(), "echo hi".to_string()])
        );
        assert_eq!(cli_json.env.get("VAR").map(String::as_str), Some("1"));
        assert_eq!(cli_json.stop_services, Some(false));

        let comma_args = ExecRequest::from_json_value(&serde_json::json!({
            "args": "one,two"
        }))
        .unwrap();
        assert_eq!(
            comma_args.args,
            Some(vec!["one".to_string(), "two".to_string()])
        );

        let empty_args = ExecRequest::from_json_value(&serde_json::json!({
            "args": ""
        }))
        .unwrap();
        assert_eq!(empty_args.args, Some(vec![]));

        let scalar_args = ExecRequest::from_json_value(&serde_json::json!({
            "args": 42
        }))
        .unwrap();
        assert_eq!(scalar_args.args, Some(vec!["42".to_string()]));

        assert!(ExecRequest::from_json_value(&serde_json::json!({"bogus": 1})).is_err());
        assert!(ExecRequest::from_json_value(&serde_json::json!({"args": [123]})).is_err());
        assert!(ExecRequest::from_json_value(&serde_json::json!({"env": {"K": 1}})).is_err());
        assert!(ExecRequest::from_json_value(&serde_json::json!({"stop_services": 1})).is_err());
    }
}
