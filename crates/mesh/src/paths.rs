//! Shared application path layout helpers.

use std::ffi::OsString;
use std::path::PathBuf;

/// Standard mutable and packaged paths for one mesh component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub app: String,
    pub home: PathBuf,
    pub opt: PathBuf,
    pub mesh_run_base: PathBuf,
    pub mesh_ipc_dir: PathBuf,
    pub mesh_socket: PathBuf,
    pub etc: PathBuf,
    pub files: PathBuf,
    pub cache: PathBuf,
    pub run: PathBuf,
    pub tmp: PathBuf,
    pub logs: PathBuf,
    pub opt_bin: PathBuf,
    pub opt_etc: PathBuf,
    pub opt_resources: PathBuf,
    pub opt_web: PathBuf,
    pub opt_share: PathBuf,
    pub opt_lib: PathBuf,
}

impl AppPaths {
    /// Prefer readable shared app configuration, otherwise use `$HOME/etc`.
    /// Logs use the shared app directory when writable (or creatable), otherwise
    /// `$HOME/logs`. Explicit mesh home overrides retain their existing meaning.
    pub fn for_accessible_app(app: impl Into<String>) -> Self {
        let app = app.into();
        if ["MESH_APP_HOME", "MESH_HOME_BASE", "MESH_HOME"]
            .iter()
            .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
        {
            return Self::for_app(app);
        }
        let shared = PathBuf::from("/home").join(&app);
        let personal = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let home = accessible_home(&shared, &personal);
        let mut paths = Self::for_app_with_env_and_context(
            app,
            |key| {
                if key == "MESH_APP_HOME" {
                    Some(home.clone().into_os_string())
                } else {
                    std::env::var_os(key)
                }
            },
            || std::env::current_dir().ok(),
            current_uid(),
        );
        let logs = shared.join("logs");
        paths.logs = if directory_access(&logs, true)
            || (!logs.exists() && directory_access(&shared, true))
        {
            logs
        } else {
            personal.join("logs")
        };
        paths
    }

    /// Resolve standard paths for an app.
    ///
    /// Defaults are `/home/<app>` for mutable state and `/opt/<app>` for
    /// packaged read-only files. `MESH_HOME_BASE` and `MESH_OPT_BASE` change
    /// those bases; `MESH_APP_HOME` and `MESH_APP_OPT` override the final app
    /// paths directly.
    pub fn for_app(app: impl Into<String>) -> Self {
        Self::for_app_with_env_and_context(
            app,
            |key| std::env::var_os(key),
            || std::env::current_dir().ok(),
            current_uid(),
        )
    }

    #[cfg(test)]
    fn for_app_with_env<F>(app: impl Into<String>, mut env: F) -> Self
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        Self::for_app_with_env_and_context(app, &mut env, || None, 0)
    }

    fn for_app_with_env_and_context<F, C>(
        app: impl Into<String>,
        mut env: F,
        current_dir: C,
        uid: u32,
    ) -> Self
    where
        F: FnMut(&str) -> Option<OsString>,
        C: FnOnce() -> Option<PathBuf>,
    {
        let app = app.into();
        let current_dir = current_dir();
        let mesh_root = env("MESH_HOME").map(PathBuf::from).or_else(|| {
            if uid == 0 {
                None
            } else {
                Some(
                    current_dir
                        .clone()
                        .unwrap_or_else(|| PathBuf::from("."))
                        .join("mesh"),
                )
            }
        });
        let home = env("MESH_APP_HOME").map(PathBuf::from).unwrap_or_else(|| {
            env("MESH_HOME_BASE")
                .map(PathBuf::from)
                .or_else(|| mesh_root.as_ref().map(|root| root.join("home")))
                .unwrap_or_else(|| PathBuf::from("/home"))
                .join(&app)
        });
        let opt = env("MESH_APP_OPT").map(PathBuf::from).unwrap_or_else(|| {
            env("MESH_OPT_BASE")
                .map(PathBuf::from)
                .or_else(|| mesh_root.as_ref().map(|root| root.join("opt")))
                .unwrap_or_else(|| PathBuf::from("/opt"))
                .join(&app)
        });
        let mesh_run_base = env("MESH_RUN_BASE").map(PathBuf::from).unwrap_or_else(|| {
            if let Some(root) = env("MESH_HOME").map(PathBuf::from) {
                root.join("run/mesh")
            } else if uid == 0 {
                PathBuf::from("/run/mesh")
            } else {
                env("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| current_dir.clone().unwrap_or_else(|| PathBuf::from(".")))
                    .join(".local/run")
            }
        });
        let mesh_ipc_dir = mesh_run_base.join(&app);
        let mesh_socket = mesh_ipc_dir.join("mesh.sock");

        Self {
            app,
            mesh_run_base,
            mesh_ipc_dir,
            mesh_socket,
            etc: home.join("etc"),
            files: home.join("files"),
            cache: home.join("cache"),
            run: home.join("run"),
            tmp: home.join("tmp"),
            logs: home.join("logs"),
            opt_bin: opt.join("bin"),
            opt_etc: opt.join("etc"),
            opt_resources: opt.join("resources"),
            opt_web: opt.join("web"),
            opt_share: opt.join("share"),
            opt_lib: opt.join("lib"),
            home,
            opt,
        }
    }

    /// Runtime directory for a service namespace under the app home.
    pub fn run_dir(&self, name: impl AsRef<str>) -> PathBuf {
        self.run.join(name.as_ref())
    }

    /// Default control socket for a service namespace under the app home.
    pub fn control_socket(&self, name: impl AsRef<str>) -> PathBuf {
        self.run_dir(name).join("control.sock")
    }

    /// Public mesh IPC directory for this app.
    pub fn mesh_ipc_dir(&self) -> &PathBuf {
        &self.mesh_ipc_dir
    }

    /// Public protocol-neutral mesh endpoint for this app.
    pub fn mesh_socket(&self) -> &PathBuf {
        &self.mesh_socket
    }

    /// Mutable resource override directory.
    pub fn mutable_resources(&self) -> PathBuf {
        self.etc.join("resources")
    }

    /// Resource directories in lookup order.
    pub fn resource_dirs(&self) -> Vec<PathBuf> {
        self.resource_dirs_with_env(|key| std::env::var_os(key))
    }

    fn resource_dirs_with_env<F>(&self, mut env: F) -> Vec<PathBuf>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        if let Some(dir) = env("MESH_RES_DIR") {
            return vec![PathBuf::from(dir)];
        }
        vec![self.mutable_resources(), self.opt_resources.clone()]
    }
}

fn accessible_home(shared: &std::path::Path, personal: &std::path::Path) -> PathBuf {
    if directory_access(&shared.join("etc"), false) {
        shared.to_path_buf()
    } else {
        personal.to_path_buf()
    }
}

fn directory_access(path: &std::path::Path, write: bool) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(path_string) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mode = libc::X_OK | if write { libc::W_OK } else { libc::R_OK };
        #[cfg(target_os = "android")]
        let flags = 0;
        #[cfg(not(target_os = "android"))]
        let flags = libc::AT_EACCESS;
        path.is_dir()
            && unsafe {
                libc::faccessat(libc::AT_FDCWD, path_string.as_ptr(), mode, flags)
            } == 0
    }
    #[cfg(not(unix))]
    {
        path.is_dir()
            && (!write || std::fs::metadata(path).is_ok_and(|m| !m.permissions().readonly()))
    }
}

/// Conventional FVal4 seqpacket socket for a system service.
pub fn system_service_cbor_socket(service: impl AsRef<str>) -> PathBuf {
    PathBuf::from("/run/mesh")
        .join(service.as_ref())
        .join("mesh.sock.fval")
}

/// Conventional mesh socket for a system service.
pub fn system_service_socket(service: impl AsRef<str>) -> PathBuf {
    PathBuf::from("/run/mesh")
        .join(service.as_ref())
        .join("mesh.sock")
}

/// Conventional FVal4 seqpacket socket for a service owned by `$HOME`.
pub fn user_service_cbor_socket(service: impl AsRef<str>) -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".local/run")
            .join(service.as_ref())
            .join("mesh.sock.fval")
    })
}

/// Conventional mesh socket for a service owned by the current home directory.
pub fn user_service_socket(service: impl AsRef<str>) -> Option<PathBuf> {
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".local/run")
            .join(service.as_ref())
            .join("mesh.sock")
    })
}

/// Candidate local endpoints for a service, in caller-appropriate order.
///
/// Within each scope (system vs user), `.fval` (`SOCK_SEQPACKET`) precedes `.sock`.
pub fn service_socket_candidates(service: impl AsRef<str>) -> Vec<PathBuf> {
    let service = service.as_ref();
    let system_cbor = system_service_cbor_socket(service);
    let system = system_service_socket(service);
    let user_cbor = user_service_cbor_socket(service);
    let user = user_service_socket(service);
    if current_uid() == 0 {
        [Some(system_cbor), Some(system), user_cbor, user]
            .into_iter()
            .flatten()
            .collect()
    } else {
        [user_cbor, user, Some(system_cbor), Some(system)]
            .into_iter()
            .flatten()
            .collect()
    }
}

/// Resolve a service socket consistently for clients and libraries.
///
/// A socket owned by the caller is preferred in user mode; root prefers the
/// system endpoint, and within each scope `.fval` (`SOCK_SEQPACKET`) is
/// preferred over `.sock`. A candidate only wins when a client can actually
/// connect to it, so a stale socket file left behind by a dead service does
/// not shadow a live endpoint. If no candidate is connectable, the caller's
/// standard `AppPaths` endpoint is returned so connection errors name the
/// expected path.
pub fn resolve_service_socket(service: impl AsRef<str>) -> PathBuf {
    let service = service.as_ref();
    select_connectable_socket(
        service_socket_candidates(service),
        AppPaths::for_app(service).mesh_socket().clone(),
    )
}

fn select_connectable_socket(candidates: Vec<PathBuf>, fallback: PathBuf) -> PathBuf {
    candidates
        .into_iter()
        .find(|path| socket_is_connectable(path))
        .unwrap_or(fallback)
}

#[cfg(unix)]
pub fn seqpacket_is_connectable(path: &std::path::Path) -> bool {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.contains(&0) || bytes.len() >= 108 {
        return false;
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return false;
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = *src as libc::c_char;
    }
    let len = (std::mem::size_of_val(&addr.sun_family) + bytes.len() + 1) as libc::socklen_t;
    unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast(),
            len,
        ) == 0
    }
}

#[cfg(not(unix))]
pub fn seqpacket_is_connectable(_path: &std::path::Path) -> bool {
    false
}

/// True when `path` is a stream Unix socket that accepts a connection.
#[cfg(unix)]
pub fn stream_is_connectable(path: &std::path::Path) -> bool {
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

/// True when `path` is a stream Unix socket that accepts a connection.
#[cfg(not(unix))]
pub fn stream_is_connectable(_path: &std::path::Path) -> bool {
    false
}

/// True when `path` is a socket (`.fval` seqpacket or stream) a client can connect to right now.
fn socket_is_connectable(path: &std::path::Path) -> bool {
    if matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("fval" | "cbor")
    ) {
        seqpacket_is_connectable(path)
    } else {
        stream_is_connectable(path) || seqpacket_is_connectable(path)
    }
}

/// Resolve the base directory that contains app home directories.
pub fn default_home_base() -> PathBuf {
    home_base_with_env_and_context(
        |key| std::env::var_os(key),
        || std::env::current_dir().ok(),
        current_uid(),
    )
}

fn home_base_with_env_and_context<F, C>(mut env: F, current_dir: C, uid: u32) -> PathBuf
where
    F: FnMut(&str) -> Option<OsString>,
    C: FnOnce() -> Option<PathBuf>,
{
    if let Some(base) = env("MESH_HOME_BASE") {
        return PathBuf::from(base);
    }
    if let Some(root) = env("MESH_HOME") {
        return PathBuf::from(root).join("home");
    }
    if uid == 0 {
        PathBuf::from("/home")
    } else {
        current_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("mesh/home")
    }
}

fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    fn paths_with(vars: &[(&str, &str)]) -> AppPaths {
        let map: HashMap<&str, &str> = vars.iter().copied().collect();
        AppPaths::for_app_with_env("demo", |key| map.get(key).map(OsString::from))
    }

    #[test]
    fn accessible_home_uses_shared_config_then_personal_fallback() {
        let root = tempfile::tempdir().unwrap();
        let shared = root.path().join("shared");
        let personal = root.path().join("personal");
        assert_eq!(accessible_home(&shared, &personal), personal);
        std::fs::create_dir_all(shared.join("etc")).unwrap();
        assert_eq!(accessible_home(&shared, &personal), shared);
        assert!(directory_access(&shared, true));
        // A regular file is not a usable configuration directory.
        std::fs::remove_dir(shared.join("etc")).unwrap();
        std::fs::write(shared.join("etc"), "not a directory").unwrap();
        assert_eq!(accessible_home(&shared, &personal), personal);
    }

    #[test]
    fn root_default_paths_use_system_home_and_opt_bases() {
        let paths = AppPaths::for_app_with_env_and_context("demo", |_| None, || None, 0);
        assert_eq!(paths.home, PathBuf::from("/home/demo"));
        assert_eq!(paths.mesh_run_base, PathBuf::from("/run/mesh"));
        assert_eq!(paths.mesh_ipc_dir, PathBuf::from("/run/mesh/demo"));
        assert_eq!(paths.mesh_socket, PathBuf::from("/run/mesh/demo/mesh.sock"));
        assert_eq!(paths.run, PathBuf::from("/home/demo/run"));
        assert_eq!(paths.etc, PathBuf::from("/home/demo/etc"));
        assert_eq!(paths.files, PathBuf::from("/home/demo/files"));
        assert_eq!(paths.cache, PathBuf::from("/home/demo/cache"));
        assert_eq!(paths.opt, PathBuf::from("/opt/demo"));
        assert_eq!(paths.opt_resources, PathBuf::from("/opt/demo/resources"));
        assert_eq!(
            paths.control_socket("demo"),
            PathBuf::from("/home/demo/run/demo/control.sock")
        );
    }

    #[test]
    fn non_root_default_paths_use_home_runtime_directory() {
        let cwd = PathBuf::from("/workspace");
        let paths = AppPaths::for_app_with_env_and_context(
            "demo",
            |key| (key == "HOME").then(|| OsString::from("/home/alice")),
            || Some(cwd.clone()),
            1000,
        );
        assert_eq!(paths.home, PathBuf::from("/workspace/mesh/home/demo"));
        assert_eq!(paths.mesh_run_base, PathBuf::from("/home/alice/.local/run"));
        assert_eq!(
            paths.mesh_socket,
            PathBuf::from("/home/alice/.local/run/demo/mesh.sock")
        );
        assert_eq!(paths.run, PathBuf::from("/workspace/mesh/home/demo/run"));
        assert_eq!(paths.etc, PathBuf::from("/workspace/mesh/home/demo/etc"));
        assert_eq!(paths.opt, PathBuf::from("/workspace/mesh/opt/demo"));
        assert_eq!(
            paths.control_socket("demo"),
            PathBuf::from("/workspace/mesh/home/demo/run/demo/control.sock")
        );
    }

    #[test]
    fn mesh_home_overrides_root_for_home_and_opt() {
        let paths = paths_with(&[("MESH_HOME", "/tmp/mesh-root")]);
        assert_eq!(paths.home, PathBuf::from("/tmp/mesh-root/home/demo"));
        assert_eq!(paths.opt, PathBuf::from("/tmp/mesh-root/opt/demo"));
        assert_eq!(
            paths.mesh_socket,
            PathBuf::from("/tmp/mesh-root/run/mesh/demo/mesh.sock")
        );
    }

    #[test]
    fn base_overrides_keep_app_suffix() {
        let paths = paths_with(&[
            ("MESH_HOME_BASE", "/apex/home"),
            ("MESH_OPT_BASE", "/apex/opt"),
        ]);
        assert_eq!(paths.home, PathBuf::from("/apex/home/demo"));
        assert_eq!(paths.opt, PathBuf::from("/apex/opt/demo"));
        assert_eq!(paths.mesh_socket, PathBuf::from("/run/mesh/demo/mesh.sock"));
    }

    #[test]
    fn mesh_run_base_overrides_public_ipc_base() {
        let paths = paths_with(&[("MESH_RUN_BASE", "/mesh-ipc")]);
        assert_eq!(paths.mesh_run_base, PathBuf::from("/mesh-ipc"));
        assert_eq!(paths.mesh_ipc_dir, PathBuf::from("/mesh-ipc/demo"));
        assert_eq!(paths.mesh_socket, PathBuf::from("/mesh-ipc/demo/mesh.sock"));
    }

    #[test]
    fn direct_overrides_replace_app_paths() {
        let paths = paths_with(&[
            ("MESH_APP_HOME", "/data/user/demo"),
            ("MESH_APP_OPT", "/apex/demo"),
            ("MESH_HOME_BASE", "/ignored"),
            ("MESH_OPT_BASE", "/ignored"),
        ]);
        assert_eq!(paths.home, PathBuf::from("/data/user/demo"));
        assert_eq!(paths.opt, PathBuf::from("/apex/demo"));
    }

    #[test]
    fn resource_dirs_use_explicit_override_or_overlay() {
        let paths = AppPaths::for_app_with_env_and_context("demo", |_| None, || None, 0);
        assert_eq!(
            paths.resource_dirs_with_env(|_| None),
            vec![
                PathBuf::from("/home/demo/etc/resources"),
                PathBuf::from("/opt/demo/resources"),
            ]
        );
        assert_eq!(
            paths.resource_dirs_with_env(|key| {
                (key == "MESH_RES_DIR").then(|| OsString::from("/custom/resources"))
            }),
            vec![PathBuf::from("/custom/resources")]
        );
    }

    #[test]
    fn default_home_base_uses_mesh_home_for_non_root() {
        let base =
            home_base_with_env_and_context(|_| None, || Some(PathBuf::from("/workspace")), 1000);
        assert_eq!(base, PathBuf::from("/workspace/mesh/home"));
    }

    #[test]
    fn select_connectable_socket_prefers_cbor_seqpacket_and_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let cbor_path = dir.path().join("mesh.sock.fval");
        let stream_path = dir.path().join("mesh.sock");
        let fallback_path = dir.path().join("fallback.sock");

        // Stale non-socket `.fval` file should be skipped in favor of live stream socket.
        std::fs::write(&cbor_path, "stale").unwrap();
        let _stream_listener = std::os::unix::net::UnixListener::bind(&stream_path).unwrap();
        assert_eq!(
            select_connectable_socket(
                vec![cbor_path.clone(), stream_path.clone()],
                fallback_path.clone()
            ),
            stream_path
        );

        // Live `.fval` seqpacket listener wins over live stream socket.
        std::fs::remove_file(&cbor_path).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _seq_listener = rt.block_on(async {
            crate::seqpacket::UnixSeqpacketListener::bind(&cbor_path).unwrap()
        });
        assert_eq!(
            select_connectable_socket(
                vec![cbor_path.clone(), stream_path],
                fallback_path.clone()
            ),
            cbor_path
        );

        // Absent sockets return the caller fallback path.
        let missing = dir.path().join("missing.sock");
        assert_eq!(
            select_connectable_socket(vec![missing], fallback_path.clone()),
            fallback_path
        );
    }

    #[test]
    fn socket_is_connectable_distinguishes_fval_seqpacket_from_stream() {
        let dir = tempfile::tempdir().unwrap();
        let fake_fval = dir.path().join("stream.sock.fval");
        let _stream_listener = std::os::unix::net::UnixListener::bind(&fake_fval).unwrap();
        assert!(!socket_is_connectable(&fake_fval));

        let real_fval = dir.path().join("real.sock.fval");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _seq_listener = rt.block_on(async {
            crate::seqpacket::UnixSeqpacketListener::bind(&real_fval).unwrap()
        });
        assert!(socket_is_connectable(&real_fval));
    }
}
