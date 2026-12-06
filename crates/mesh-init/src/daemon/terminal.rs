//! Terminal control sessions (SSH/remote PTY and stdio terminal RPCs).

use std::collections::HashMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::Ordering;

use tracing::debug;

use super::{Daemon, apply_activation_context_env, check_impersonation, scrub_dangerous_env};
use crate::config::AppConfig;
use crate::process;
use crate::protocol::{ActivationContext, Response};

pub(super) struct TerminalSession {
    name: String,
    pid: u32,
    pty_fd: Option<OwnedFd>,
    /// pidfd for the terminal process. Used by `pidfd_send_signal(2)` to
    /// signal without PID-recycle risk. See `process::open_pidfd`.
    pidfd: Option<OwnedFd>,
}

fn preferred_shell() -> &'static str {
    if std::path::Path::new("/opt/busybox/bin/sh").is_file() {
        "/opt/busybox/bin/sh"
    } else {
        "/bin/sh"
    }
}

impl Daemon {
    pub(super) fn handle_start_terminal(
        &self,
        name: &str,
        home: &str,
        uid: u32,
        gid: Option<u32>,
        pty: bool,
        mut extra_env: HashMap<String, String>,
        context: Option<ActivationContext>,
        command: Option<String>,
        mut fds: Vec<OwnedFd>,
        peer_uid: u32,
        peer_gid: u32,
    ) -> Response {
        if let Err(reason) = crate::config::validate_cgroup_name(name) {
            return Response::err(format!("invalid service name: {reason}"));
        }
        // Authorization: a non-privileged peer may only spawn processes as
        // itself. Privileged UIDs (root, system, sshd — see `privileged_uids`)
        // may target any UID. This prevents privilege escalation where an
        // authorized non-privileged peer requests uid=0.
        if let Err(resp) = check_impersonation(peer_uid, peer_gid, uid, gid, name) {
            return resp;
        }
        let home_path = std::path::Path::new(home);
        if !home_path.is_dir() {
            return Response::err(format!("home directory '{}' does not exist", home));
        }
        // A16: Validate that the home directory is owned by the target
        // UID. Otherwise a privileged ssh-mesh peer could set HOME
        // to any directory, influencing the child's startup scripts.
        if let Ok(metadata) = std::fs::metadata(home_path) {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != uid {
                return Response::err(format!(
                    "home directory '{}' is owned by UID {}, not the target UID {}",
                    home,
                    metadata.uid(),
                    uid
                ));
            }
        }

        let mut config = {
            let configs = self.configs.lock();
            configs.get(name).cloned()
        }
        .unwrap_or_else(|| {
            let current_uid = unsafe { libc::getuid() };
            let current_gid = unsafe { libc::getgid() };
            let run_as_uid = if current_uid == 0 { uid } else { current_uid };
            let run_as_gid = if current_uid == 0 {
                gid.unwrap_or(uid)
            } else {
                current_gid
            };

            let mut env = HashMap::new();
            env.insert("HOME".to_string(), home.to_string());
            env.insert("USER".to_string(), name.to_string());
            env.insert("LOGNAME".to_string(), name.to_string());
            let shell = preferred_shell();
            env.insert("SHELL".to_string(), shell.to_string());
            env.insert("TERM".to_string(), "xterm-256color".to_string());

            AppConfig {
                name: name.to_string(),
                command: shell.to_string(),
                args: vec!["-l".to_string()],
                uid: Some(run_as_uid),
                gid: Some(run_as_gid),
                user: None,
                group: None,
                env,
                oneshot: true,
                ..Default::default()
            }
        });

        if config.uid.is_none() {
            config.uid = Some(if unsafe { libc::getuid() } == 0 {
                uid
            } else {
                unsafe { libc::getuid() }
            });
        }
        if config.gid.is_none() {
            config.gid = Some(if unsafe { libc::getuid() } == 0 {
                gid.unwrap_or(uid)
            } else {
                unsafe { libc::getgid() }
            });
        }
        config
            .env
            .entry("HOME".to_string())
            .or_insert_with(|| home.to_string());
        config
            .env
            .entry("USER".to_string())
            .or_insert_with(|| name.to_string());
        config
            .env
            .entry("LOGNAME".to_string())
            .or_insert_with(|| name.to_string());
        scrub_dangerous_env(&mut extra_env, &config);
        config.env.extend(extra_env);
        apply_activation_context_env(&mut config, context);

        if let Some(command) = command {
            config.command = if config.root_directory.is_some() {
                "/bin/sh".to_string()
            } else {
                preferred_shell().to_string()
            };
            config.args = vec!["-c".to_string(), command];
            config.oneshot = true;
        }

        // Final authorization guard on the resolved config. The config file
        // may have specified a uid different from the request; a non-privileged
        // peer must not benefit from that.
        if let Err(resp) = check_impersonation(
            peer_uid,
            peer_gid,
            config.uid.unwrap_or(peer_uid),
            config.gid,
            name,
        ) {
            return resp;
        }

        let cg =
            crate::cgroup::create_cgroup(name).unwrap_or_else(|_| "/sys/fs/cgroup".to_string());
        let (retained_pty, activation_fd) = if pty {
            if fds.len() != 1 {
                return Response::err(format!("pty terminal expected 1 fd, got {}", fds.len()));
            }
            let fd = fds.pop().expect("one fd");
            let retained_pty = match fd.try_clone() {
                Ok(fd) => Some(fd),
                Err(e) => return Response::err(format!("failed to retain PTY fd: {}", e)),
            };
            (retained_pty, process::ActivationFd::Pty(fd))
        } else if fds.len() == 1 {
            (
                None,
                process::ActivationFd::Stdio(fds.pop().expect("one fd")),
            )
        } else if fds.len() == 3 {
            let stderr = fds.pop().expect("stderr fd");
            let stdout = fds.pop().expect("stdout fd");
            let stdin = fds.pop().expect("stdin fd");
            (
                None,
                process::ActivationFd::StdioPipes {
                    stdin,
                    stdout,
                    stderr,
                },
            )
        } else {
            return Response::err(format!(
                "stdio terminal expected 1 or 3 fds, got {}",
                fds.len()
            ));
        };

        match process::spawn_process(&config, &cg, Some(activation_fd)) {
            Ok((pid, _)) => {
                if let Some(ref tracked) = *self.tracked_child_pids.lock() {
                    tracked.lock().insert(pid);
                }
                let terminal_id = format!(
                    "term-{}",
                    self.next_terminal_id.fetch_add(1, Ordering::Relaxed)
                );
                self.terminal_sessions.lock().insert(
                    terminal_id.clone(),
                    TerminalSession {
                        name: name.to_string(),
                        pid,
                        pty_fd: retained_pty,
                        pidfd: process::open_pidfd(pid).ok(),
                    },
                );
                Response::ok_with_data(serde_json::json!({
                    "pid": pid,
                    "terminal_id": terminal_id
                }))
            }
            Err(e) => Response::err(e.to_string()),
        }
    }

    pub(super) fn handle_terminal_resize(
        &self,
        terminal_id: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
    ) -> Response {
        let terminals = self.terminal_sessions.lock();
        let Some(session) = terminals.get(terminal_id) else {
            return Response::err(format!("terminal session '{}' not found", terminal_id));
        };
        let Some(fd) = session.pty_fd.as_ref() else {
            return Response::err(format!("terminal session '{}' has no PTY", terminal_id));
        };

        let mut winsize = libc::winsize {
            ws_row: row_height as u16,
            ws_col: col_width as u16,
            ws_xpixel: pix_width as u16,
            ws_ypixel: pix_height as u16,
        };
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSWINSZ, &mut winsize) };
        if rc < 0 {
            return Response::err(format!(
                "failed to resize terminal '{}': {}",
                terminal_id,
                std::io::Error::last_os_error()
            ));
        }

        Response::ok_with_data(serde_json::json!({"terminal_id": terminal_id}))
    }

    pub(super) fn handle_terminal_command(
        &self,
        terminal_id: &str,
        command: &str,
        data: serde_json::Value,
    ) -> Response {
        let signal = match command {
            "close" | "hup" => Some(libc::SIGHUP),
            "signal" => data
                .get("signal")
                .and_then(serde_json::Value::as_i64)
                .map(|signal| signal as i32),
            _ => {
                return Response::err(format!(
                    "unsupported terminal command '{}' for '{}'",
                    command, terminal_id
                ));
            }
        };

        let Some(signal) = signal else {
            return Response::err(format!(
                "terminal command '{}' for '{}' requires a signal",
                command, terminal_id
            ));
        };

        let (pid, pidfd) = {
            let mut terminals = self.terminal_sessions.lock();
            let Some(session) = terminals.get_mut(terminal_id) else {
                return Response::err(format!("terminal session '{}' not found", terminal_id));
            };
            (session.pid, session.pidfd.take())
        };

        match process::send_signal_pidfd(pidfd.as_ref(), pid, signal) {
            Ok(()) => Response::ok_with_data(serde_json::json!({
                "terminal_id": terminal_id,
                "pid": pid,
                "signal": signal
            })),
            Err(e) => Response::err(e.to_string()),
        }
    }

    pub(super) fn reap_terminal_sessions(&self, pid: u32) {
        let removed_terminals: Vec<String> = {
            let mut terminals = self.terminal_sessions.lock();
            let ids: Vec<String> = terminals
                .iter()
                .filter_map(|(id, session)| {
                    if session.pid == pid {
                        Some(id.clone())
                    } else {
                        None
                    }
                })
                .collect();
            for id in &ids {
                if let Some(session) = terminals.remove(id) {
                    debug!(
                        session_id = %id,
                        service = %session.name,
                        pid,
                        "terminal_session_exited"
                    );
                }
            }
            ids
        };
        if !removed_terminals.is_empty() {
            debug!(
                pid,
                removed_sessions = ?removed_terminals,
                "removed_terminal_sessions"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::io::Read;
    use std::sync::Arc;

    use super::super::{DaemonConfig, privileged_uids};
    use crate::protocol::Request;

    #[tokio::test]
    async fn test_root_directory_terminal_policy_retained_for_pty_and_stdio() {
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-root-policy-test.sock".into(),
        });
        let home = tempfile::tempdir().unwrap();
        let marker = home.path().join("must-not-run-on-host");
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        daemon.configs.lock().insert(
            "root-policy".into(),
            AppConfig {
                name: "root-policy".into(),
                command: "/bin/sh".into(),
                root_directory: Some("/definitely-missing-mesh-root".into()),
                uid: Some(uid),
                gid: Some(gid),
                ..Default::default()
            },
        );
        for pty in [false, true] {
            let (child, _parent) = std::os::unix::net::UnixStream::pair().unwrap();
            let response = daemon
                .handle_request_with_fd(
                    Request::StartTerminal {
                        name: "root-policy".into(),
                        home: home.path().display().to_string(),
                        uid,
                        gid: Some(gid),
                        pty,
                        env: HashMap::from([("RootDirectory".into(), "/".into())]),
                        context: None,
                        command: Some(format!("echo escaped > '{}'", marker.display())),
                        fd_count: Some(1),
                    },
                    OwnedFd::from(child),
                    0,
                    0,
                )
                .await;
            assert!(!response.success, "missing named root must fail closed");
            assert!(!marker.exists(), "terminal command must not run on host");
            assert_eq!(
                daemon.configs.lock()["root-policy"]
                    .root_directory
                    .as_deref(),
                Some("/definitely-missing-mesh-root")
            );
        }
    }

    #[tokio::test]
    async fn test_start_terminal_uses_named_config_and_passed_fd() {
        let cfg = DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test.sock".to_string(),
        };
        let daemon = Daemon::new(cfg);
        let tracked = Arc::new(parking_lot::Mutex::new(HashSet::new()));
        *daemon.tracked_child_pids.lock() = Some(tracked.clone());
        let current_uid = unsafe { libc::getuid() };
        let current_gid = unsafe { libc::getgid() };
        let home = tempfile::tempdir().unwrap();

        daemon.configs.lock().insert(
            "alice".to_string(),
            AppConfig {
                name: "alice".to_string(),
                command: "/bin/sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "printf 'uid=%s home=%s user=%s\\n' \"$(id -u)\" \"$HOME\" \"$USER\""
                        .to_string(),
                ],
                uid: Some(current_uid),
                gid: Some(current_gid),
                oneshot: true,
                ..Default::default()
            },
        );

        let (child_end, mut parent_end) = std::os::unix::net::UnixStream::pair().unwrap();
        let request = Request::StartTerminal {
            name: "alice".to_string(),
            home: home.path().to_string_lossy().into_owned(),
            uid: current_uid,
            gid: Some(current_gid),
            pty: false,
            env: HashMap::from([
                (
                    "HOME".to_string(),
                    home.path().to_string_lossy().into_owned(),
                ),
                ("USER".to_string(), "alice".to_string()),
            ]),
            context: None,
            command: None,
            fd_count: None,
        };

        let response = daemon
            .handle_request_with_fd(request, OwnedFd::from(child_end), 0, 0)
            .await;
        assert!(response.success, "{:?}", response.error);
        let pid = response
            .data
            .as_ref()
            .and_then(|data| data.get("pid"))
            .and_then(serde_json::Value::as_u64)
            .expect("terminal response includes pid") as u32;
        assert!(
            tracked.lock().contains(&pid),
            "terminal pid {pid} should be tracked for SIGCHLD reaping"
        );

        let mut output = String::new();
        parent_end.read_to_string(&mut output).unwrap();
        assert!(output.contains(&format!("uid={}", current_uid)), "{output}");
        assert!(
            output.contains(&format!("home={}", home.path().display())),
            "{output}"
        );
        assert!(output.contains("user=alice"), "{output}");
    }

    #[tokio::test]
    async fn test_start_terminal_maps_three_stdio_fds() {
        let cfg = DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test.sock".to_string(),
        };
        let daemon = Daemon::new(cfg);
        let current_uid = unsafe { libc::getuid() };
        let current_gid = unsafe { libc::getgid() };
        let home = tempfile::tempdir().unwrap();

        daemon.configs.lock().insert(
            "alice".to_string(),
            AppConfig {
                name: "alice".to_string(),
                command: "/bin/sh".to_string(),
                args: vec![
                    "-c".to_string(),
                    "printf 'out\\n'; printf 'err\\n' >&2".to_string(),
                ],
                uid: Some(current_uid),
                gid: Some(current_gid),
                oneshot: true,
                ..Default::default()
            },
        );

        let (stdin_child, stdin_parent) = std::os::unix::net::UnixStream::pair().unwrap();
        let (stdout_child, mut stdout_parent) = std::os::unix::net::UnixStream::pair().unwrap();
        let (stderr_child, mut stderr_parent) = std::os::unix::net::UnixStream::pair().unwrap();
        let request = Request::StartTerminal {
            name: "alice".to_string(),
            home: home.path().to_string_lossy().into_owned(),
            uid: current_uid,
            gid: Some(current_gid),
            pty: false,
            env: HashMap::new(),
            context: None,
            command: None,
            fd_count: Some(3),
        };

        let response = daemon
            .handle_request_with_fds(
                request,
                vec![
                    OwnedFd::from(stdin_child),
                    OwnedFd::from(stdout_child),
                    OwnedFd::from(stderr_child),
                ],
                0,
                0,
            )
            .await;
        assert!(response.success, "{:?}", response.error);
        drop(stdin_parent);

        let mut stdout = String::new();
        let mut stderr = String::new();
        stdout_parent.read_to_string(&mut stdout).unwrap();
        stderr_parent.read_to_string(&mut stderr).unwrap();

        assert_eq!(stdout, "out\n");
        assert_eq!(stderr, "err\n");
    }

    #[tokio::test]
    async fn test_start_terminal_rejects_uid_mismatch_for_non_root_peer() {
        let cfg = DaemonConfig {
            config_dirs: vec![],
            socket_path: "/tmp/mesh-init-test.sock".to_string(),
        };
        let daemon = Daemon::new(cfg);
        let current_uid = unsafe { libc::getuid() };
        let current_gid = unsafe { libc::getgid() };
        let home = tempfile::tempdir().unwrap();

        let (child_end, _parent_end) = std::os::unix::net::UnixStream::pair().unwrap();
        // Request a uid different from the peer's (current_uid).
        let requested_uid = if current_uid == 0 {
            // root peer is allowed to spawn as any uid; nothing to test here.
            return;
        } else if privileged_uids().contains(&current_uid) {
            // Privileged mesh-init peers, such as the default system uid 1000,
            // are also allowed to spawn as another uid.
            return;
        } else {
            current_uid.saturating_add(1)
        };
        let request = Request::StartTerminal {
            name: "dynamic-user".to_string(),
            home: home.path().to_string_lossy().into_owned(),
            uid: requested_uid,
            gid: Some(current_gid.saturating_add(1)),
            env: HashMap::new(),
            pty: false,
            context: None,
            command: None,
            fd_count: None,
        };

        // Pass peer_uid = current_uid (the actual non-root user).
        let response = daemon
            .handle_request_with_fd(request, OwnedFd::from(child_end), current_uid, current_gid)
            .await;
        assert!(
            !response.success,
            "non-root peer must not be able to spawn as a different uid; got success: {:?}",
            response.data
        );
        assert!(
            response
                .error
                .as_deref()
                .is_some_and(|e| e.contains("permission denied")),
            "expected permission-denied error, got: {:?}",
            response.error
        );
    }
}
