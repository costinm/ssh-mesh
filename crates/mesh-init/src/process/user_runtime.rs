//! Provision the standard host runtime directory for a non-root service.

use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use crate::config::AppConfig;

// Another service of the same UID must not observe mkdir before fchown.
static PREPARE: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

pub(super) fn configure(cmd: &mut Command, config: &AppConfig) {
    let Some(uid) = config.uid.filter(|uid| *uid != 0) else {
        return;
    };
    if unsafe { libc::geteuid() } != 0
        || config.env.contains_key("XDG_RUNTIME_DIR")
        || std::env::var_os("XDG_RUNTIME_DIR").is_some()
        || config.root_directory.is_some()
        || !matches!(
            super::parse_protect_home(config.protect_home.as_deref()),
            Ok(None)
        )
    {
        return;
    }

    let gid = config.gid.unwrap_or_else(|| unsafe { libc::getegid() });
    match prepare(Path::new("/run"), uid, gid) {
        Ok(()) => {
            cmd.env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"));
        }
        Err(error) => tracing::warn!(
            service = %config.name,
            uid,
            %error,
            "user_runtime_directory_unavailable"
        ),
    }
}

fn prepare(run: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let _guard = PREPARE.lock();
    let run = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(run)?;
    let owner = unsafe { libc::geteuid() };
    check_parent(&run, owner)?;
    let (users, created) = open_or_create(&run, c"user", 0o755)?;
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
        prepare(run.path(), uid, gid).unwrap();
        let runtime = run.path().join("user").join(uid.to_string());
        let meta = runtime.metadata().unwrap();
        assert_eq!(
            (meta.uid(), meta.gid(), meta.mode() & 0o7777),
            (uid, gid, 0o700)
        );
        prepare(run.path(), uid, gid).unwrap();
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
        assert!(prepare(run.path(), uid, gid).is_err());
        assert!(runtime.is_symlink());

        std::fs::remove_file(&runtime).unwrap();
        std::fs::create_dir(&runtime).unwrap();
        std::fs::set_permissions(&runtime, Permissions::from_mode(0o755)).unwrap();
        assert!(prepare(run.path(), uid, gid).is_err());
        assert_eq!(runtime.metadata().unwrap().mode() & 0o7777, 0o755);

        std::fs::set_permissions(&users, Permissions::from_mode(0o777)).unwrap();
        assert!(prepare(run.path(), uid, gid).is_err());
    }
}
