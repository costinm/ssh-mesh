//! Provision the standard host runtime directory for a non-root service.

use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use crate::config::AppConfig;

// Another service of the same UID must not observe mkdir before fchown.
static PREPARE: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

pub(super) fn configure(cmd: &mut Command, config: &AppConfig) -> io::Result<()> {
    let Some(uid) = config.uid.filter(|uid| *uid != 0) else {
        return Ok(());
    };
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let managed = config.activation_mode == crate::config::ServiceActivationMode::Managed;
    if !managed && config.env.contains_key("XDG_RUNTIME_DIR") {
        return Ok(());
    }
    let protected = !matches!(
        super::parse_protect_home(config.protect_home.as_deref()),
        Ok(None)
    );
    if managed && protected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ProtectHome blocks the writable /run/user directory required by managed templates",
        ));
    }
    let gid = config.gid.unwrap_or_else(|| unsafe { libc::getegid() });
    if let Some(root) = config.root_directory.as_deref() {
        configure_for_root(cmd, config, Path::new(root), uid, gid, Path::new("/run"));
        return Ok(());
    }
    if !managed && (std::env::var_os("XDG_RUNTIME_DIR").is_some() || protected) {
        return Ok(());
    }

    let users = crate::config::run_user_base();
    match prepare(&users, uid, gid) {
        Ok(()) => {
            cmd.env("XDG_RUNTIME_DIR", users.join(uid.to_string()));
        }
        Err(error) if managed => return Err(error),
        Err(error) => tracing::warn!(
            service = %config.name,
            uid,
            %error,
            "user_runtime_directory_unavailable"
        ),
    }
    Ok(())
}

fn configure_for_root(
    cmd: &mut Command,
    config: &AppConfig,
    root: &Path,
    uid: u32,
    gid: u32,
    run_base: &Path,
) {
    let has_run = config.root_overlay
        || std::fs::symlink_metadata(root.join("run")).is_ok_and(|m| m.is_dir());
    if !has_run {
        cmd.env_remove("XDG_RUNTIME_DIR");
        return;
    }
    let runtime_path = format!("/run/user/{uid}");
    let binds_host_user_runtime = config.bind_paths.iter().any(|raw| {
        matches!(
            mesh::config::parse_bind_spec(raw, "BindPaths"),
            Ok((src, _, false)) if src == runtime_path
        )
    });
    if binds_host_user_runtime && let Err(error) = prepare(&run_base.join("user"), uid, gid) {
        tracing::warn!(
            service = %config.name,
            uid,
            %error,
            "user_runtime_directory_unavailable"
        );
    }
    cmd.env("XDG_RUNTIME_DIR", &runtime_path);
}

fn prepare(base: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let _guard = PREPARE.lock();
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid runtime base");
    if !base.is_absolute() {
        return Err(invalid());
    }
    let name =
        CString::new(base.file_name().ok_or_else(invalid)?.as_bytes()).map_err(|_| invalid())?;
    let run = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(base.parent().ok_or_else(invalid)?)?;
    let owner = unsafe { libc::geteuid() };
    check_parent(&run, owner)?;
    let (users, created) = open_or_create(&run, &name, 0o755)?;
    if created {
        users.set_permissions(Permissions::from_mode(0o755))?;
    }
    check_parent(&users, owner)?;

    let name = CString::new(uid.to_string()).expect("numeric UID");
    let (runtime, created) = open_or_create(&users, &name, 0o700)?;
    if created {
        runtime.set_permissions(Permissions::from_mode(0o700))?;
        if unsafe { libc::fchown(runtime.as_raw_fd(), uid, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let meta = runtime.metadata()?;
    if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory must be owned by the service UID and have mode 0700",
        ));
    }
    Ok(())
}

fn check_parent(dir: &File, owner: u32) -> io::Result<()> {
    let meta = dir.metadata()?;
    if meta.uid() != owner || meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime parent is not owned by the supervisor or is writable by others",
        ));
    }
    Ok(())
}

fn open_or_create(parent: &File, name: &CStr, mode: libc::mode_t) -> io::Result<(File, bool)> {
    let parent = parent.as_raw_fd();
    let created = unsafe { libc::mkdirat(parent, name.as_ptr(), mode) } == 0;
    if !created {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err);
        }
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new, owned file descriptor.
    Ok((unsafe { File::from_raw_fd(fd) }, created))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn creates_and_reuses_private_runtime() {
        let run = tempfile::tempdir().unwrap();
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let base = run.path().join("custom");
        prepare(&base, uid, gid).unwrap();
        let runtime = base.join(uid.to_string());
        let meta = runtime.metadata().unwrap();
        assert_eq!(
            (meta.uid(), meta.gid(), meta.mode() & 0o7777),
            (uid, gid, 0o700)
        );
        prepare(&base, uid, gid).unwrap();
        assert_eq!(runtime.metadata().unwrap().ino(), meta.ino());
    }

    #[test]
    fn rejects_unsafe_existing_paths_without_repairing_them() {
        let run = tempfile::tempdir().unwrap();
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let users = run.path().join("user");
        std::fs::create_dir(&users).unwrap();
        let runtime = users.join(uid.to_string());
        symlink(run.path(), &runtime).unwrap();
        assert!(prepare(&users, uid, gid).is_err());
        assert!(runtime.is_symlink());

        std::fs::remove_file(&runtime).unwrap();
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, Permissions::from_mode(0o755)).unwrap();
        assert!(prepare(&users, uid, gid).is_err());
        assert_eq!(runtime.metadata().unwrap().mode() & 0o7777, 0o755);

        std::fs::set_permissions(&users, Permissions::from_mode(0o777)).unwrap();
        assert!(prepare(&users, uid, gid).is_err());
    }

    #[test]
    fn configure_for_root_provisions_and_removes_xdg_runtime_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let root_no_run = tmp.path().join("root-no-run");
        let root_with_run = tmp.path().join("root-with-run");
        std::fs::create_dir_all(&root_no_run).unwrap();
        std::fs::create_dir_all(root_with_run.join("run")).unwrap();
        let host_run = tmp.path().join("host-run");
        std::fs::create_dir_all(&host_run).unwrap();

        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let runtime_path = format!("/run/user/{uid}");

        let cfg_no_run = AppConfig {
            name: "demo".into(),
            root_directory: Some(root_no_run.display().to_string()),
            ..Default::default()
        };
        let mut cmd_no_run = Command::new("/bin/true");
        configure_for_root(
            &mut cmd_no_run,
            &cfg_no_run,
            &root_no_run,
            uid,
            gid,
            &host_run,
        );
        let removed = cmd_no_run
            .get_envs()
            .find(|(k, _)| *k == "XDG_RUNTIME_DIR")
            .expect("XDG_RUNTIME_DIR must be explicitly removed when /run is absent");
        assert!(removed.1.is_none());

        let cfg_with_run = AppConfig {
            name: "demo".into(),
            root_directory: Some(root_with_run.display().to_string()),
            bind_paths: vec![runtime_path.clone()],
            ..Default::default()
        };
        let mut cmd_with_run = Command::new("/bin/true");
        configure_for_root(
            &mut cmd_with_run,
            &cfg_with_run,
            &root_with_run,
            uid,
            gid,
            &host_run,
        );
        let set = cmd_with_run
            .get_envs()
            .find(|(k, _)| *k == "XDG_RUNTIME_DIR")
            .expect("XDG_RUNTIME_DIR must be set when /run is present");
        assert_eq!(set.1.and_then(|v| v.to_str()), Some(runtime_path.as_str()));
        let created = host_run.join("user").join(uid.to_string());
        let meta = created.metadata().unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o700);
    }
}
