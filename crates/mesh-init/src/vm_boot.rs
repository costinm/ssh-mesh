//! Early boot for a prepared, already-mounted virtiofs guest root.

use std::ffi::{CStr, OsStr};
use std::fs;

use anyhow::{Context, Result, ensure};

mod ipv4;

pub(super) fn enabled(pid: u32, flag: Option<&OsStr>) -> bool {
    pid == 1 && flag == Some(OsStr::new("1"))
}

pub(super) fn setup() -> Result<()> {
    // /proc may not be available yet to tell us what is already mounted.
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let proc_mounted = unsafe {
        libc::statfs(c"/proc".as_ptr(), stat.as_mut_ptr()) == 0
            && stat.assume_init().f_type as i64 == libc::PROC_SUPER_MAGIC as i64
    };
    if !proc_mounted {
        mount(c"proc", c"/proc", c"proc", 0, None)?;
    }

    mount_once(c"devtmpfs", c"/dev", c"devtmpfs", 0, None)?;
    mount_once(c"sysfs", c"/sys", c"sysfs", 0, None)?;
    // These directories live on the writable devtmpfs, not the staged root.
    for path in ["/dev/pts", "/dev/shm"] {
        fs::create_dir_all(path).with_context(|| format!("create {path}"))?;
    }
    mount_once(
        c"devpts",
        c"/dev/pts",
        c"devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some(c"gid=5,mode=620,ptmxmode=0666"),
    )?;
    let tmp_flags = libc::MS_NOSUID | libc::MS_NODEV;
    mount_once(
        c"tmpfs",
        c"/dev/shm",
        c"tmpfs",
        tmp_flags | libc::MS_NOEXEC,
        Some(c"mode=1777"),
    )?;
    mount_once(c"tmpfs", c"/run", c"tmpfs", tmp_flags, Some(c"mode=0755"))?;
    mount_once(c"tmpfs", c"/tmp", c"tmpfs", tmp_flags, Some(c"mode=1777"))?;
    ipv4::setup().context("configure static guest IPv4")
}

fn mount_once(
    source: &CStr,
    target: &CStr,
    kind: &CStr,
    flags: libc::c_ulong,
    options: Option<&CStr>,
) -> Result<()> {
    let info = fs::read_to_string("/proc/self/mountinfo").context("read guest mountinfo")?;
    if let Some(existing) = mounted_kind(&info, target.to_str()?) {
        ensure!(
            existing == kind.to_str()?,
            "{} already mounted as {existing}, expected {}",
            target.to_string_lossy(),
            kind.to_string_lossy()
        );
        return Ok(());
    }
    mount(source, target, kind, flags, options)
}

fn mounted_kind<'a>(mountinfo: &'a str, target: &str) -> Option<&'a str> {
    mountinfo.lines().find_map(|line| {
        let (mount, fs) = line.split_once(" - ")?;
        (mount.split_ascii_whitespace().nth(4)? == target)
            .then(|| fs.split_ascii_whitespace().next())
            .flatten()
    })
}

fn mount(
    source: &CStr,
    target: &CStr,
    kind: &CStr,
    flags: libc::c_ulong,
    options: Option<&CStr>,
) -> Result<()> {
    let data = options.map_or(std::ptr::null(), |opts| opts.as_ptr().cast());
    let rc = unsafe { libc::mount(source.as_ptr(), target.as_ptr(), kind.as_ptr(), flags, data) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "mount {} on {} as {}",
                source.to_string_lossy(),
                target.to_string_lossy(),
                kind.to_string_lossy()
            )
        });
    }
    Ok(())
}

pub(super) fn poweroff(result: Result<()>) -> ! {
    match result {
        Ok(()) => eprintln!("mesh-init: VM supervisor finished; powering off"),
        Err(error) => eprintln!("mesh-init: VM failed: {error:#}; powering off"),
    }
    // Only the explicit VM PID 1 path calls this. In a child PID namespace,
    // Linux confines reboot to that namespace.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    eprintln!(
        "mesh-init: VM poweroff returned: {}",
        std::io::Error::last_os_error()
    );
    // Never exit PID 1 if poweroff failed (e.g. missing CAP_SYS_BOOT).
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_requires_explicit_opt_in_and_pid_one() {
        assert!(enabled(1, Some(OsStr::new("1"))));
        assert!(!enabled(2, Some(OsStr::new("1"))));
        assert!(!enabled(1, None));
        assert!(!enabled(1, Some(OsStr::new("true"))));
    }

    #[test]
    fn mountinfo_matches_exact_target_and_handles_optional_fields() {
        let info = "1 0 0:1 / /dev/pts rw - devpts devpts rw\n\
                    2 1 0:2 / /dev rw shared:1 - devtmpfs devtmpfs rw\n";
        assert_eq!(mounted_kind(info, "/dev"), Some("devtmpfs"));
        assert_eq!(mounted_kind(info, "/dev/pts"), Some("devpts"));
        assert_eq!(mounted_kind(info, "/de"), None);
    }
}
