use super::psi::PsiWatcher;
use super::{ProcMemInfo, ProcessInfo, read_process_info_from_proc};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::mpsc;
use tracing::{debug, error, info, instrument, trace};
use users::get_current_uid;

// ============================================================================
// Error Types
// ============================================================================

/// Custom error type for mesh-init observer operations.
#[derive(Debug, thiserror::Error)]
pub enum ObserverError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Process not found: PID {0}")]
    ProcessNotFound(u32),

    #[error("Cgroup error: {0}")]
    CgroupError(String),

    #[error("Parse error: {0}")]
    ParseError(String),

    #[error("Already running")]
    AlreadyRunning,

    #[error("PSI watcher error: {0}")]
    PsiError(String),
}

impl From<Box<dyn std::error::Error>> for ObserverError {
    fn from(e: Box<dyn std::error::Error>) -> Self {
        ObserverError::PsiError(e.to_string())
    }
}

// ============================================================================
// Configuration
// ============================================================================

/// Configuration for process monitoring.
#[derive(Debug, Clone, Default)]
pub struct ProcCfg {
    pub refresh_interval: Option<std::time::Duration>,
}

// ============================================================================
// Process Monitor
// ============================================================================

/// Monitors process state.
pub struct ProcessObserver {
    pub running: Arc<AtomicBool>,
    pub handles: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,

    pub psi_watcher: Arc<PsiWatcher>,

    pub config: Arc<Mutex<ProcCfg>>,

    // snap1 is the last periodic snapshot - should be less than refresh_interval old.
    pub snap1: Arc<Mutex<HashMap<u32, ProcessInfo>>>,

    // snap2 is the previous snapshot - between refresh and 2xrefresh.
    pub snap2: Arc<Mutex<HashMap<u32, ProcessInfo>>>,

    // snap_user is a user generate snapshot, at an arbitrary point in time.
    pub snap_user: Arc<Mutex<HashMap<u32, ProcessInfo>>>,
}

impl ProcessObserver {
    /// Create a new monitor.
    #[instrument]
    pub fn new() -> Result<Self, ObserverError> {
        let psi_watcher = Arc::new(PsiWatcher::new());

        Ok(ProcessObserver {
            running: Arc::new(AtomicBool::new(false)),
            handles: Arc::new(Mutex::new(Vec::new())),
            psi_watcher,
            config: Arc::new(Mutex::new(ProcCfg::default())),
            snap1: Arc::new(Mutex::new(HashMap::new())),
            snap2: Arc::new(Mutex::new(HashMap::new())),
            snap_user: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Update the configuration.
    pub fn set_config(&self, config: ProcCfg) {
        let mut cfg = self.config.lock();
        *cfg = config;
    }

    /// Start the monitoring and periodic checker. Will also read
    /// the existing processes and optionally maintain PSI watches.
    ///
    /// This method is not required - can just call get_process and get_all_processes
    /// directly without background update and PSI watching.
    #[instrument(skip(self), fields(read_sync = _read_sync, watch_psi = watch_psi))]
    pub fn start(
        &self,
        _read_sync: bool,
        watch_psi: bool,
        event_tx: Option<mpsc::Sender<super::MonitoringEvent>>,
    ) -> Result<(), ObserverError> {
        if self.running.load(Ordering::SeqCst) {
            return Err(ObserverError::AlreadyRunning);
        }
        self.running.store(true, Ordering::SeqCst);

        let snapshot_handle = spawn_snapshot_checker(
            self.running.clone(),
            self.snap1.clone(),
            self.snap2.clone(),
            self.config.clone(),
            self.psi_watcher.clone(),
        );

        self.handles.lock().push(snapshot_handle);

        let initial_processes = read_existing_processes_impl();

        {
            let mut s1 = self.snap1.lock();
            let mut s2 = self.snap2.lock();

            *s1 = initial_processes.clone();
            *s2 = initial_processes.clone();
        }

        if watch_psi {
            debug!("psi_watcher_starting");
            self.psi_watcher.start(event_tx)?;
        }

        Ok(())
    }

    /// Stop monitoring.
    #[instrument(skip(self))]
    pub fn stop(&self) -> Result<(), ObserverError> {
        debug!("monitoring_stopping");
        self.running.store(false, Ordering::SeqCst);

        debug!("psi_watcher_stopping");
        self.psi_watcher.stop()?;

        // Abort all spawned handles
        let handles = std::mem::take(&mut *self.handles.lock());
        for handle in handles {
            handle.abort();
        }

        info!("monitoring_stopped");
        Ok(())
    }

    /// Close the monitor and release resources.
    #[instrument(skip(self))]
    pub fn close(&self) -> Result<(), ObserverError> {
        debug!("process_observer_closing");
        self.stop()?;
        info!("process_observer_closed");
        Ok(())
    }

    /// Retrieve current process by PID.
    #[instrument(skip(self), fields(pid = pid))]
    pub fn get_process(&self, pid: u32) -> Option<ProcessInfo> {
        trace!(pid, "get_process_by_pid");

        read_process_info_from_proc(pid).ok()
    }

    /// Get all processes.
    /// mode 0: current life processes (real-time from /proc). If running, calculate deltas from snap1.
    /// mode 1: return snap1 (latest background snapshot).
    /// mode 2: return snap2 (previous background snapshot).
    #[instrument(skip(self))]
    pub fn get_all_processes(&self, mode: i32) -> HashMap<u32, ProcessInfo> {
        match mode {
            0 => {
                let current = read_existing_processes_impl();
                if self.running.load(Ordering::SeqCst) {
                    let _s1 = self.snap1.lock();
                    // calculate_memory_deltas removed
                }
                current
            }
            1 => self.snap1.lock().clone(),
            2 => self.snap2.lock().clone(),
            _ => {
                trace!("Invalid mode {}, defaulting to snap1", mode);
                self.snap1.lock().clone()
            }
        }
    }

    /// Read cgroup information by path.
    pub fn read_cgroup(&self, cgroup_path: &str) -> Option<ProcMemInfo> {
        super::read_cgroup_info(cgroup_path).ok()
    }

    /// Get all cgroups used by known processes or present in /sys/fs/cgroup.
    pub fn get_all_cgroups(&self) -> HashMap<String, ProcMemInfo> {
        let mut cgroups = HashMap::new();

        // 1. Discovery via processes
        let processes = read_existing_processes_impl();
        for info in processes.values() {
            if let Some(ref cgroup_path) = info.cgroup_path {
                if !cgroups.contains_key(cgroup_path) {
                    if let Some(mem_info) = self.read_cgroup(cgroup_path) {
                        cgroups.insert(cgroup_path.clone(), mem_info);
                    }
                }
            }
        }

        // 2. Discovery via filesystem (scan /sys/fs/cgroup)
        self.scan_cgroups("/sys/fs/cgroup", &mut cgroups);

        cgroups
    }

    fn scan_cgroups(&self, dir: &str, cgroups: &mut HashMap<String, ProcMemInfo>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if let Ok(file_type) = entry.file_type() {
                    if file_type.is_dir() {
                        let path = entry.path().to_string_lossy().into_owned();
                        if !cgroups.contains_key(&path) {
                            let procs_file = format!("{}/cgroup.procs", path);
                            if std::path::Path::new(&procs_file).exists() {
                                if let Ok(mem_info) = super::read_cgroup_info(&path) {
                                    cgroups.insert(path.clone(), mem_info);
                                }
                            }
                        }
                        // Recurse into sub-cgroups
                        self.scan_cgroups(&path, cgroups);
                    }
                }
            }
        }
    }

    /// Adjust memory.high for a cgroup.
    /// percentage: 0.0 to 100.0, or negative for 'max'
    /// interval_secs: if > 0, reset to 'max' after this interval.
    pub fn adjust_cgroup_memory_high(
        &self,
        cgroup_path: String,
        percentage: f64,
        interval_secs: u64,
    ) -> Result<(), ObserverError> {
        let canonical = validate_cgroup_subpath(&cgroup_path)?;
        let current_path = canonical.join("memory.current");
        let high_path = canonical.join("memory.high");

        let current_str = fs::read_to_string(&current_path).map_err(|e| {
            error!(path = %current_path.display(), error = %e, "read_memory_current_failed");
            ObserverError::CgroupError(format!("Failed to read {}: {}", current_path.display(), e))
        })?;

        let current: u64 = current_str.trim().parse().map_err(|e| {
            error!(path = %current_path.display(), error = %e, "parse_memory_current_failed");
            ObserverError::ParseError(format!(
                "Failed to parse memory.current from {}: {}",
                current_path.display(),
                e
            ))
        })?;

        let target_str = if percentage < 0.0 {
            "max".to_string()
        } else {
            let target = (current as f64 * percentage / 100.0) as u64;
            let s = target.to_string();
            info!(
                target_bytes = %s,
                percentage,
                current,
                "calculated_target_memory"
            );
            s
        };

        info!(val = %target_str, path = %high_path.display(), "writing_memory_high");
        fs::write(&high_path, &target_str).map_err(|e| {
            error!(path = %high_path.display(), error = %e, "write_memory_high_failed");
            ObserverError::CgroupError(format!(
                "Failed to write to {}: {}",
                high_path.display(),
                e
            ))
        })?;

        info!(
            cgroup = %canonical.display(),
            val = %target_str,
            percentage,
            current,
            "memory_high_set_success"
        );

        if interval_secs > 0 && percentage >= 0.0 {
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
                info!(path = %high_path.display(), "memory_high_reset_interval_expired");
                if let Err(e) = tokio::fs::write(&high_path, "max").await {
                    error!(
                        path = %high_path.display(),
                        error = %e,
                        "reset_memory_high_failed"
                    );
                } else {
                    info!(
                        path = %high_path.display(),
                        interval_secs,
                        "reset_memory_high_success"
                    );
                }
            });
        }

        Ok(())
    }

    /// Get all processes in a specific cgroup.
    pub fn get_processes_in_cgroup(&self, cgroup_path: &str) -> Vec<super::ProcessInfo> {
        let procs_path = format!("{}/cgroup.procs", cgroup_path);
        let mut result = Vec::new();

        if let Ok(content) = fs::read_to_string(&procs_path) {
            for line in content.lines() {
                if let Ok(pid) = line.trim().parse::<u32>() {
                    if let Ok(info) = super::read_process_info_from_proc(pid) {
                        result.push(info);
                    }
                }
            }
        }
        result
    }

    /// Move a process to a new cgroup, under mesh.slice or custom systemd path.
    ///
    /// Moving processes will NOT move the memory stats and limits - they stay with the original
    /// group. This is useful for tracking new allocations after init and other special uses.
    /// SSH and long-running processes should be started with cgexec or similar wrappers - or moved
    /// immediately after startup if a wrapper (or using a library) is not possible.
    ///
    /// Will:
    ///  - find the process and it's current cgroup path.
    ///  - create a subdirectory on the cgroup path with the new cgroup_name if it doesn't exist.
    ///    This is under mesh.slice if systemd is not detected.
    ///  - move the process to the new cgroup.
    pub fn move_process_to_cgroup(
        &self,
        pid: u32,
        cgroup_name: Option<String>,
    ) -> Result<(), ObserverError> {
        let process_info = self
            .get_process(pid)
            .ok_or(ObserverError::ProcessNotFound(pid))?;

        // 1. Determine the base path for systemd delegation
        let uid = process_info.uid.unwrap_or(1000);
        let systemd_path = format!(
            "/sys/fs/cgroup/user.slice/user-{}.slice/user@{}.service",
            uid, uid
        );

        let base_path = if std::path::Path::new(&systemd_path).exists() {
            systemd_path
        } else {
            // Fallback: /sys/fs/cgroup/mesh.slice/user-{uid}.slice
            // We create this top-level to avoid systemd leaf node conflicts
            let mesh_top = "/sys/fs/cgroup/mesh.slice";
            let user_slice = format!("{}/user-{}.slice", mesh_top, uid);

            self.setup_cgroup_dir("/sys/fs/cgroup", "mesh.slice")?;
            self.setup_cgroup_dir(mesh_top, &format!("user-{}.slice", uid))?;

            user_slice
        };

        // 2. Enable controllers in the final base path before creating the scope
        self.enable_controllers(&base_path)?;

        // 3. Determine final cgroup name (must end in .scope for systemd delegation)
        let name = cgroup_name.unwrap_or_else(|| format!("{}-{}", process_info.comm, pid));
        let name = if name.contains('.') {
            name
        } else {
            format!("{}.scope", name)
        };

        // A4: Validate the name to prevent path traversal. Without this, a
        // peer-supplied cgroup_name like "../../system.slice" would escape the
        // base_path via format!("{}/{}", base_path, name).
        if let Err(reason) = crate::config::validate_cgroup_name(&name) {
            return Err(ObserverError::CgroupError(format!(
                "invalid cgroup name '{}': {}",
                name, reason
            )));
        }

        let target_cgroup_path = format!("{}/{}", base_path, name);

        if !std::path::Path::new(&target_cgroup_path).exists() {
            fs::create_dir_all(&target_cgroup_path)?;
            info!(path = %target_cgroup_path, "cgroup_target_created");
        }

        // 4. Move the process
        let procs_path = format!("{}/cgroup.procs", target_cgroup_path);
        fs::write(&procs_path, pid.to_string())?;
        info!(pid, path = %target_cgroup_path, "process_moved_to_cgroup");

        // Refresh process info in cache after move
        let _ = self.get_process(pid);

        Ok(())
    }

    /// Ensure a cgroup directory exists and has controllers enabled in its parent.
    fn setup_cgroup_dir(&self, parent: &str, name: &str) -> Result<(), ObserverError> {
        let path = format!("{}/{}", parent, name);
        if !std::path::Path::new(&path).exists() {
            fs::create_dir_all(&path)?;
            info!(path = %path, "cgroup_dir_created");
        }
        // Try to enable controllers in the parent for this child to use
        let _ = self.enable_controllers(parent);
        Ok(())
    }

    fn enable_controllers(&self, path: &str) -> Result<(), ObserverError> {
        let controllers_path = format!("{}/cgroup.controllers", path);
        let subtree_control_path = format!("{}/cgroup.subtree_control", path);

        if let Ok(available) = fs::read_to_string(&controllers_path) {
            let mut to_enable = Vec::new();
            if available.contains("memory") {
                to_enable.push("+memory");
            }
            if available.contains("cpu") {
                to_enable.push("+cpu");
            }
            if available.contains("io") {
                to_enable.push("+io");
            }
            if !to_enable.is_empty() {
                let cmd = to_enable.join(" ");
                // Be careful: if there are processes in this node, writing to subtree_control will fail
                // with EBUSY in cgroupv2. We attempt it and log.
                if let Err(e) = fs::write(&subtree_control_path, &cmd) {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        error!(
                            path = %subtree_control_path,
                            "enable_controllers_permission_denied"
                        );
                    } else {
                        debug!(
                            path = %subtree_control_path,
                            error = %e,
                            "enable_controllers_failed"
                        );
                    }
                } else {
                    info!(controllers = %cmd, path = %subtree_control_path, "controllers_enabled");
                }
            }
        }
        Ok(())
    }

    /// Clear process memory references (PSS, etc)
    pub fn clear_refs(&self, pid: u32, value: &str) -> Result<(), ObserverError> {
        super::clear_process_refs(pid, value)?;
        // After clearing, we might want to refresh the stats immediately
        let _ = self.get_process(pid);
        Ok(())
    }

    /// Freeze or unfreeze a process
    pub fn freeze_process(&self, pid: u32, freeze: bool) -> Result<(), ObserverError> {
        let sig = if freeze { libc::SIGSTOP } else { libc::SIGCONT };
        let res = unsafe { libc::kill(pid as i32, sig) };
        if res == 0 {
            info!(pid, signal = sig, "signal_sent_to_process");
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            error!(pid, error = %err, "freeze_unfreeze_process_failed");
            Err(ObserverError::Io(err))
        }
    }

    /// Freeze or unfreeze a cgroup
    pub fn freeze_cgroup(&self, cgroup_path: &str, freeze: bool) -> Result<(), ObserverError> {
        let canonical = validate_cgroup_subpath(cgroup_path)?;
        let freeze_path = canonical.join("cgroup.freeze");
        let val = if freeze { "1" } else { "0" };
        fs::write(&freeze_path, val).map_err(|e| {
            error!(path = %freeze_path.display(), error = %e, "write_freeze_failed");
            ObserverError::CgroupError(format!(
                "Failed to write to {}: {}",
                freeze_path.display(),
                e
            ))
        })?;
        info!(path = %freeze_path.display(), val = %val, "freeze_value_set");
        Ok(())
    }

    /// Get all PSI watches and their current status.
    pub fn get_psi_watches(&self) -> std::collections::HashMap<String, super::psi::PressureInfo> {
        self.psi_watcher.watches.lock().clone()
    }
}

// ============================================================================
// Standalone Helper Functions
// ============================================================================

/// Read existing processes from /proc. This is a standalone function that doesn't
/// require a full ProcessObserver instance.
fn read_existing_processes_impl() -> HashMap<u32, ProcessInfo> {
    let mut result = HashMap::new();

    // Check if we're running as root
    let current_uid = get_current_uid();
    let is_root = current_uid == 0;

    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            {
                if let Ok(process_info) = super::read_process_info_from_proc(pid) {
                    // Filter processes if not running as root
                    if !is_root && process_info.uid != Some(current_uid) {
                        continue;
                    }

                    trace!("Found process: {} (PID: {})", process_info.comm, pid);
                    result.insert(pid, process_info);
                }
            }
        }
    }
    result
}

/// Spawn the periodic snapshot checker task.
fn spawn_snapshot_checker(
    running: Arc<AtomicBool>,
    snap1: Arc<Mutex<HashMap<u32, ProcessInfo>>>,
    snap2: Arc<Mutex<HashMap<u32, ProcessInfo>>>,
    config: Arc<Mutex<ProcCfg>>,
    psi_watcher: Arc<PsiWatcher>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while running.load(Ordering::SeqCst) {
            let interval = get_refresh_interval(&config);
            tokio::time::sleep(interval).await;

            if !running.load(Ordering::SeqCst) {
                break;
            }

            let snap1_clone = snap1.clone();
            let snap2_clone = snap2.clone();
            let psi_watcher_clone = psi_watcher.clone();

            let _ = tokio::task::spawn_blocking(move || {
                // Take fresh snapshot
                let new_processes = read_existing_processes_impl();

                // --------------------------------------------------------------------
                // PSI Watcher Logic
                // --------------------------------------------------------------------

                // 1. Extract the set of cgroups referenced from each process in the new list
                let active_cgroups: HashSet<String> = new_processes
                    .values()
                    .filter_map(|p| p.cgroup_path.clone())
                    .collect();

                // 2. Pass it to the psi_watcher - it should iterate over the cgroups it is watching
                // and remove any that is not present in the new list.
                psi_watcher_clone.prune_cgroups(&active_cgroups);

                // 3. Go over snap2 - and find the set of cgroups referenced that is still present
                // in the set discovered at the first step.
                let stable_cgroups: HashSet<String> = {
                    let s2 = snap2_clone.lock();
                    s2.values()
                        .filter_map(|p| p.cgroup_path.clone())
                        .filter(|path| active_cgroups.contains(path))
                        .collect()
                };

                // 4. Pass it to psi watcher, and have it add any cgroup that is not already watched.
                // This will ensure psi is watching 'old' cgroups for processes that are still running.
                psi_watcher_clone.watch_cgroups(&stable_cgroups);

                // --------------------------------------------------------------------
                // Delta Calculation and Snapshot Rotation
                // The intent is to know what changed in last 2 intervals.
                // --------------------------------------------------------------------
                {
                    let mut s1 = snap1_clone.lock();
                    let mut s2 = snap2_clone.lock();

                    // 6. Finally set snap2 with snap1 and snap1 with new_processes
                    // snap2 becomes the previous snap1 (T-1)
                    *s2 = s1.clone();
                    // snap1 becomes the new processes (T)
                    *s1 = new_processes;
                }
            })
            .await;
        }
    })
}

/// Validate that `cgroup_path` resolves to a strict subdirectory under
/// `/sys/fs/cgroup`.
fn validate_cgroup_subpath(cgroup_path: &str) -> Result<PathBuf, ObserverError> {
    validate_cgroup_subpath_under(cgroup_path, Path::new("/sys/fs/cgroup"))
}

fn validate_cgroup_subpath_under(
    cgroup_path: &str,
    cgroup_root: &Path,
) -> Result<PathBuf, ObserverError> {
    if cgroup_path.is_empty() || cgroup_path.contains('\0') {
        return Err(ObserverError::CgroupError(
            "invalid empty or NUL-containing cgroup path".to_string(),
        ));
    }
    let root_canon = fs::canonicalize(cgroup_root).map_err(|e| {
        ObserverError::CgroupError(format!(
            "Failed to canonicalize cgroup root {}: {}",
            cgroup_root.display(),
            e
        ))
    })?;
    let resolved = fs::canonicalize(cgroup_path).map_err(|e| {
        ObserverError::CgroupError(format!(
            "Invalid cgroup path '{}': {}",
            cgroup_path, e
        ))
    })?;
    if !resolved.is_dir() {
        return Err(ObserverError::CgroupError(format!(
            "cgroup path '{}' is not a directory",
            cgroup_path
        )));
    }
    if !resolved.starts_with(&root_canon) || resolved == root_canon {
        return Err(ObserverError::CgroupError(format!(
            "cgroup path '{}' must be a subdirectory under {}",
            cgroup_path,
            root_canon.display()
        )));
    }
    Ok(resolved)
}

/// Get refresh interval from config, defaulting to 20 seconds.
fn get_refresh_interval(config: &Mutex<ProcCfg>) -> std::time::Duration {
    config
        .lock()
        .refresh_interval
        .unwrap_or(std::time::Duration::from_secs(20))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_procmon_start_and_get_processes() {
        let proc_mon = ProcessObserver::new().expect("Failed to create ProcessObserver");
        proc_mon.set_config(ProcCfg {
            refresh_interval: Some(std::time::Duration::from_millis(100)),
        });
        proc_mon
            .start(true, false, None)
            .expect("Failed to start ProcessObserver");

        let processes = proc_mon.get_all_processes(1);
        assert!(
            !processes.is_empty(),
            "Processes list should not be empty after start()"
        );

        proc_mon.stop().expect("Failed to stop ProcessObserver");
    }

    #[test]
    fn test_observer_error_display() {
        let io_err = ObserverError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "test error",
        ));
        assert!(io_err.to_string().contains("I/O error"));

        let proc_err = ObserverError::ProcessNotFound(1234);
        assert!(proc_err.to_string().contains("1234"));
    }

    #[test]
    fn test_validate_cgroup_subpath_under_containment() {
        let tmp = tempfile::tempdir().unwrap();
        let cg_root = tmp.path().join("cgroup");
        let child = cg_root.join("svc.slice/app.scope");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let ok = validate_cgroup_subpath_under(child.to_str().unwrap(), &cg_root).unwrap();
        assert_eq!(ok, fs::canonicalize(&child).unwrap());

        assert!(validate_cgroup_subpath_under("", &cg_root).is_err());
        assert!(validate_cgroup_subpath_under("foo\0bar", &cg_root).is_err());
        assert!(validate_cgroup_subpath_under(cg_root.to_str().unwrap(), &cg_root).is_err());
        assert!(validate_cgroup_subpath_under(outside.to_str().unwrap(), &cg_root).is_err());

        let traversal = format!("{}/../outside", cg_root.display());
        assert!(validate_cgroup_subpath_under(&traversal, &cg_root).is_err());

        #[cfg(unix)]
        {
            let link = cg_root.join("escape");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(validate_cgroup_subpath_under(link.to_str().unwrap(), &cg_root).is_err());
        }
    }
}
