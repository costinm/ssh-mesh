//! Dedicated Linux VT / serial console TTY support and input-triggered activation.
//!
//! All `TTYPath` and `TTYActivateOnInput` policy, device handling, and watcher
//! tasks live here, gated by the `console-tty` feature on Linux.

#[cfg(all(target_os = "linux", feature = "console-tty"))]
mod imp {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::ffi::OsString;
    use std::fs::{File, OpenOptions};
    use std::io::Read;
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
    use std::path::{Component, Path};
    use std::process::Stdio;
    use std::sync::Arc;

    use anyhow::Result;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::{broadcast, mpsc, oneshot, watch};
    use tokio::task::JoinHandle;
    use tracing::{debug, warn};

    use crate::config::{AppConfig, ConfigError, RestartPolicy, ServiceActivationMode};
    use crate::daemon::Daemon;
    use crate::process::ProcessError;

    const MAX_SYMLINK_HOPS: usize = 16;

    enum PathStep {
        Root,
        Parent,
        Normal(OsString),
    }

    /// Validate that a dedicated TTY config is compatible with service launch policy.
    pub(crate) fn validate_config(
        config: &AppConfig,
        raw_toml: Option<&str>,
    ) -> Result<(), ConfigError> {
        if config.tty_activate_on_input {
            if config.tty_path.is_none() {
                return Err(ConfigError::Invalid(
                    "TTYActivateOnInput requires TTYPath".into(),
                ));
            }
            if config.restart != RestartPolicy::No {
                return Err(ConfigError::Invalid(
                    "TTYActivateOnInput requires Restart=no".into(),
                ));
            }
        }
        let Some(path) = &config.tty_path else {
            return Ok(());
        };
        let invalid = |message: &str| ConfigError::Invalid(format!("TTYPath {message}"));
        if let Some(content) = raw_toml {
            let value: toml::Value = toml::from_str(content)?;
            let has_stdin = value
                .get("Service")
                .and_then(toml::Value::as_table)
                .is_some_and(|service| service.contains_key("StandardInput"));
            if has_stdin || value.get("Socket").is_some() {
                return Err(invalid("cannot be combined with StandardInput or [Socket]"));
            }
        }
        if !Path::new(path).is_absolute() || path.contains('\0') {
            return Err(invalid("requires an absolute device path"));
        }
        if config.standard_output.is_some()
            || config.standard_error.is_some()
            || config.ready_match.is_some()
            || config.watchdog_match.is_some()
            || config.watchdog_sec.is_some()
            || config.idle_termination_sec.is_some()
        {
            return Err(invalid(
                "cannot be combined with stdio overrides or stderr monitoring",
            ));
        }
        if !config.activation.is_empty()
            || config.activation_mode != ServiceActivationMode::Stdio
            || config.activation_socket.is_some()
        {
            return Err(invalid("cannot be combined with socket activation"));
        }
        Ok(())
    }

    /// Verify that a privileged daemon's `TTYPath` unit comes from a root-owned,
    /// non-group/world-writable path (allowing root-owned symlinks into trusted
    /// immutable stores such as `/nix/store`).
    pub(crate) fn validate_source_path(path: &Path, content: &str) -> Result<(), ConfigError> {
        let invalid = || {
            ConfigError::Invalid(
                "TTYPath requires an absolute, root-owned config path with no untrusted symlinks \
                 or group/world-writable components"
                    .into(),
            )
        };
        if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(invalid());
        }
        let rel = path.strip_prefix("/").map_err(|_| invalid())?;
        validate_trusted_file_from_root(Path::new("/"), rel, content, 0)
    }

    fn is_trusted_dir_mode(mode: u32) -> bool {
        // Never allow world-writable directories (e.g. /tmp 1777).
        // Allow sticky group-writable directories (e.g. /nix/store 1775).
        mode & 0o002 == 0 && (mode & 0o020 == 0 || mode & 0o1000 != 0)
    }

    fn push_path_steps_front(queue: &mut VecDeque<PathStep>, path: &Path) -> Option<()> {
        let mut steps = Vec::new();
        for component in path.components() {
            match component {
                Component::RootDir => steps.push(PathStep::Root),
                Component::CurDir => {}
                Component::ParentDir => steps.push(PathStep::Parent),
                Component::Normal(seg) => steps.push(PathStep::Normal(seg.to_os_string())),
                Component::Prefix(_) => return None,
            }
        }
        for step in steps.into_iter().rev() {
            queue.push_front(step);
        }
        Some(())
    }

    pub(super) fn validate_trusted_file_from_root(
        trusted_root: &Path,
        rel_path: &Path,
        content: &str,
        expected_uid: u32,
    ) -> Result<(), ConfigError> {
        let invalid = || {
            ConfigError::Invalid(
                "TTYPath requires an absolute, root-owned config path with no untrusted symlinks \
                 or group/world-writable components"
                    .into(),
            )
        };
        let root_meta = std::fs::symlink_metadata(trusted_root)?;
        if root_meta.is_symlink()
            || !root_meta.is_dir()
            || root_meta.uid() != expected_uid
            || !is_trusted_dir_mode(root_meta.mode())
        {
            return Err(invalid());
        }

        let mut queue = VecDeque::new();
        push_path_steps_front(&mut queue, rel_path).ok_or_else(invalid)?;

        let mut current = trusted_root.to_path_buf();
        let mut remaining_hops = MAX_SYMLINK_HOPS;

        while let Some(step) = queue.pop_front() {
            match step {
                PathStep::Root => current = trusted_root.to_path_buf(),
                PathStep::Parent => {
                    if current == trusted_root || !current.pop() {
                        return Err(invalid());
                    }
                }
                PathStep::Normal(seg) => {
                    current.push(seg);
                    let meta = std::fs::symlink_metadata(&current)?;
                    if meta.uid() != expected_uid {
                        return Err(invalid());
                    }
                    if meta.is_symlink() {
                        remaining_hops = remaining_hops.checked_sub(1).ok_or_else(invalid)?;
                        let target = std::fs::read_link(&current)?;
                        current.pop();
                        push_path_steps_front(&mut queue, &target).ok_or_else(invalid)?;
                    } else if meta.is_dir() {
                        if !is_trusted_dir_mode(meta.mode()) {
                            return Err(invalid());
                        }
                    } else if !meta.is_file() || meta.mode() & 0o022 != 0 || !queue.is_empty() {
                        return Err(invalid());
                    }
                }
            }
        }

        let final_meta = std::fs::symlink_metadata(&current)?;
        if final_meta.is_symlink()
            || !final_meta.is_file()
            || final_meta.uid() != expected_uid
            || final_meta.mode() & 0o022 != 0
        {
            return Err(invalid());
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&current)?;
        let opened_meta = file.metadata()?;
        if !opened_meta.is_file()
            || opened_meta.uid() != expected_uid
            || opened_meta.mode() & 0o022 != 0
        {
            return Err(invalid());
        }
        let mut actual = String::new();
        file.read_to_string(&mut actual)?;
        if actual != content {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn is_linux_vt(device: libc::dev_t) -> bool {
        libc::major(device) == 4 && (1..=63).contains(&libc::minor(device))
    }

    /// Open a dedicated terminal without acquiring it in the daemon or waiting for carrier.
    pub(super) fn open_service_tty(
        path: &Path,
        nonblocking: bool,
    ) -> std::io::Result<(File, bool)> {
        let invalid_device = || std::io::Error::from_raw_os_error(libc::ENODEV);
        // Follow symlinks (e.g. /dev/serial/by-id), but reject console aliases,
        // the caller's controlling-terminal alias and PTY master multiplexers.
        let metadata = std::fs::metadata(path)?;
        let device = metadata.rdev();
        if !metadata.file_type().is_char_device()
            || matches!(
                (libc::major(device), libc::minor(device)),
                (4, 0) | (5, 0..=2) | (2, _)
            )
        {
            return Err(invalid_device());
        }
        let tty = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(path)?;
        let opened = tty.metadata()?;
        if !opened.file_type().is_char_device() || opened.rdev() != device {
            return Err(invalid_device());
        }
        let fd = tty.as_raw_fd();
        unsafe {
            if libc::isatty(fd) != 1 {
                return Err(std::io::Error::last_os_error());
            }
            if !nonblocking {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
        Ok((tty, is_linux_vt(opened.rdev())))
    }

    /// Owns the temporary input mode of an idle, dedicated terminal.
    pub(super) struct IdleTty {
        tty: File,
        original: libc::termios,
    }

    impl AsRawFd for IdleTty {
        fn as_raw_fd(&self) -> RawFd {
            self.tty.as_raw_fd()
        }
    }

    impl IdleTty {
        pub(super) fn open(path: &Path) -> std::io::Result<Self> {
            let (tty, is_vt) = open_service_tty(path, true)?;
            let fd = tty.as_raw_fd();
            if is_vt {
                check_linux_vt(fd)?;
            }
            // Cooperate with other mesh-init watchers/spawns on the same device
            // inode. This is advisory; the device must still be reserved.
            lock_activation_tty(fd)?;
            let mut original = std::mem::MaybeUninit::uninit();
            unsafe {
                if libc::tcgetattr(fd, original.as_mut_ptr()) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let original = original.assume_init();
                let mut idle = original;
                idle.c_lflag &=
                    !(libc::ICANON | libc::ECHO | libc::ECHONL | libc::ISIG | libc::IEXTEN);
                idle.c_cc[libc::VMIN] = 1;
                idle.c_cc[libc::VTIME] = 0;
                if libc::tcflush(fd, libc::TCIFLUSH) < 0
                    || libc::tcsetattr(fd, libc::TCSANOW, &idle) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(Self { tty, original })
            }
        }

        pub(super) fn try_consume_wake_byte(&self) -> std::io::Result<bool> {
            let fd = self.tty.as_raw_fd();
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let result = unsafe { libc::poll(&mut poll, 1, 0) };
            if result < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            if poll.revents & libc::POLLIN == 0 {
                return Ok(false);
            }
            let mut byte = 0_u8;
            match unsafe { libc::read(fd, (&mut byte as *mut u8).cast(), 1) } {
                1 => Ok(true),
                0 => Err(std::io::ErrorKind::UnexpectedEof.into()),
                _ => {
                    let error = std::io::Error::last_os_error();
                    match error.kind() {
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => {
                            Ok(false)
                        }
                        _ => Err(error),
                    }
                }
            }
        }

        pub(super) fn drain_pending_bytes(&self) -> std::io::Result<()> {
            let fd = self.tty.as_raw_fd();
            let mut buf = [0_u8; 64];
            loop {
                match unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } {
                    n if n > 0 => continue,
                    0 => return Err(std::io::ErrorKind::BrokenPipe.into()),
                    _ => {
                        let error = std::io::Error::last_os_error();
                        match error.kind() {
                            std::io::ErrorKind::Interrupted => continue,
                            std::io::ErrorKind::WouldBlock => return Ok(()),
                            _ => return Err(error),
                        }
                    }
                }
            }
        }
    }

    impl Drop for IdleTty {
        fn drop(&mut self) {
            let fd = self.tty.as_raw_fd();
            // Restore immediately (do not wait for serial output to drain) and
            // discard any extra input from the wake gesture.
            unsafe {
                if libc::tcsetattr(fd, libc::TCSANOW, &self.original) < 0 {
                    debug!(error = %std::io::Error::last_os_error(), "idle_tty_restore_failed");
                }
                let _ = libc::tcflush(fd, libc::TCIFLUSH);
            }
        }
    }

    fn lock_activation_tty(fd: libc::c_int) -> std::io::Result<()> {
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn check_linux_vt(fd: libc::c_int) -> std::io::Result<()> {
        // Linux VT ioctls, from <linux/kd.h> and <linux/vt.h>.
        const KDGETMODE: libc::c_ulong = 0x4b3b;
        const VT_GETMODE: libc::c_ulong = 0x5601;
        #[repr(C)]
        struct VtMode {
            mode: u8,
            waitv: u8,
            relsig: i16,
            acqsig: i16,
            frsig: i16,
        }
        let mut display_mode: libc::c_int = 0;
        let mut vt_mode = std::mem::MaybeUninit::<VtMode>::uninit();
        unsafe {
            if libc::ioctl(fd, KDGETMODE as _, &mut display_mode) < 0
                || libc::ioctl(fd, VT_GETMODE as _, vt_mode.as_mut_ptr()) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // Refuse graphics mode or userspace-managed VT switching.
            if display_mode != 0 || vt_mode.assume_init().mode != 0 {
                return Err(std::io::Error::from_raw_os_error(libc::EBUSY));
            }
        }
        Ok(())
    }

    pub(super) fn claim_service_tty(is_vt: bool) -> std::io::Result<()> {
        let fd = libc::STDIN_FILENO;
        if is_vt {
            check_linux_vt(fd)?;
        }
        unsafe {
            if libc::setsid() < 0 || libc::ioctl(fd, libc::TIOCSCTTY, 0) < 0 {
                // Never pass 1 (steal): the kernel refuses another session's tty.
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// Pre-opened, locked terminal descriptor ready to wire into `Command` stdio.
    pub(crate) struct PreparedTty {
        tty: File,
        is_vt: bool,
    }

    /// Post-fork child-side action that acquires session + controlling terminal.
    #[derive(Clone, Copy)]
    pub(crate) struct TtyClaim {
        is_vt: bool,
    }

    pub(crate) fn prepare_spawn(
        config: &AppConfig,
        has_passed_fd: bool,
    ) -> Result<Option<PreparedTty>, ProcessError> {
        validate_config(config, None).map_err(|e| ProcessError::SpawnFailed(e.to_string()))?;
        let Some(path) = &config.tty_path else {
            return Ok(None);
        };
        if has_passed_fd {
            return Err(ProcessError::SpawnFailed(
                "TTYPath cannot use passed FDs".into(),
            ));
        }
        let (tty, is_vt) = open_service_tty(Path::new(path), false)
            .map_err(|e| ProcessError::SpawnFailed(format!("cannot open TTYPath {path}: {e}")))?;
        lock_activation_tty(tty.as_raw_fd())
            .map_err(|e| ProcessError::SpawnFailed(format!("cannot lock TTYPath {path}: {e}")))?;
        Ok(Some(PreparedTty { tty, is_vt }))
    }

    impl PreparedTty {
        pub(crate) fn attach_stdio(
            self,
            cmd: &mut std::process::Command,
        ) -> std::io::Result<TtyClaim> {
            cmd.stdin(Stdio::from(self.tty.try_clone()?));
            cmd.stdout(Stdio::from(self.tty.try_clone()?));
            cmd.stderr(Stdio::from(self.tty));
            Ok(TtyClaim { is_vt: self.is_vt })
        }
    }

    impl TtyClaim {
        pub(crate) fn claim_in_child(self) -> std::io::Result<()> {
            claim_service_tty(self.is_vt)
        }
    }

    struct ArmedWatcher {
        config: AppConfig,
        cancel_tx: watch::Sender<bool>,
        rearm_tx: mpsc::Sender<oneshot::Sender<()>>,
        task: JoinHandle<()>,
    }

    impl ArmedWatcher {
        async fn stop(self) {
            let _ = self.cancel_tx.send(true);
            let _ = self.task.await;
        }
    }

    /// Manages per-service async TTY input-activation tasks.
    #[derive(Default)]
    pub(crate) struct TtyWatcherSet {
        shutting_down: bool,
        watchers: HashMap<String, ArmedWatcher>,
    }

    fn should_autostart(cfg: &AppConfig) -> bool {
        cfg.service_type
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
    }

    impl TtyWatcherSet {
        pub(crate) fn is_armed(&self, name: &str) -> bool {
            self.watchers.contains_key(name)
        }

        /// Arm input-triggered activation for `config`, returning `Ok(true)` if
        /// already armed with an identical config (nudging any parked missing-device
        /// watcher to retry opening the device immediately).
        pub(crate) async fn arm(&mut self, daemon: Arc<Daemon>, config: AppConfig) -> Result<bool> {
            if self.shutting_down {
                anyhow::bail!("daemon is shutting down");
            }
            validate_config(&config, None)?;
            if !config.tty_activate_on_input {
                anyhow::bail!(
                    "service '{}' does not enable TTYActivateOnInput",
                    config.name
                );
            }
            if let Some(existing) = self.watchers.get(&config.name)
                && existing.config == config
                && !existing.task.is_finished()
            {
                let (ack_tx, ack_rx) = oneshot::channel();
                if existing.rearm_tx.send(ack_tx).await.is_ok() {
                    let _ = ack_rx.await;
                }
                return Ok(true);
            }
            if let Some(old) = self.watchers.remove(&config.name) {
                old.stop().await;
            }
            let name = config.name.clone();
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let (rearm_tx, rearm_rx) = mpsc::channel(4);
            let (ready_tx, ready_rx) = oneshot::channel();
            let task = tokio::spawn(run_tty_watcher(
                daemon,
                config.clone(),
                cancel_rx,
                rearm_rx,
                ready_tx,
            ));
            self.watchers.insert(
                name,
                ArmedWatcher {
                    config,
                    cancel_tx,
                    rearm_tx,
                    task,
                },
            );
            let _ = ready_rx.await;
            Ok(false)
        }

        pub(crate) async fn disarm(&mut self, name: &str) -> bool {
            if let Some(watcher) = self.watchers.remove(name) {
                watcher.stop().await;
                true
            } else {
                false
            }
        }

        /// Pause watchers for `names` before config/process reload, returning the
        /// subset of names that were armed so callers can re-arm them afterward.
        pub(crate) async fn pause(&mut self, names: &[String]) -> HashSet<String> {
            let mut paused = HashSet::new();
            for name in names {
                if self.disarm(name).await {
                    paused.insert(name.clone());
                }
            }
            paused
        }

        /// Reconcile watchers against `configs` after startup or reload.
        ///
        /// Services with `TTYActivateOnInput = true` auto-arm only when `Type` is
        /// configured (`should_autostart`), or when already/previously armed.
        pub(crate) async fn reconcile(
            &mut self,
            daemon: Arc<Daemon>,
            configs: &[AppConfig],
            preserve_armed: &HashSet<String>,
        ) {
            if self.shutting_down {
                return;
            }
            let desired: HashMap<String, AppConfig> = configs
                .iter()
                .filter(|cfg| cfg.name != "default" && cfg.tty_activate_on_input)
                .filter(|cfg| {
                    should_autostart(cfg)
                        || preserve_armed.contains(&cfg.name)
                        || self.watchers.contains_key(&cfg.name)
                })
                .map(|cfg| (cfg.name.clone(), cfg.clone()))
                .collect();

            let to_remove: Vec<String> = self
                .watchers
                .keys()
                .filter(|name| !desired.contains_key(*name))
                .cloned()
                .collect();
            for name in to_remove {
                self.disarm(&name).await;
            }
            for (_, cfg) in desired {
                let name = cfg.name.clone();
                if self
                    .watchers
                    .get(&name)
                    .is_some_and(|w| w.config == cfg && !w.task.is_finished())
                {
                    continue;
                }
                if let Err(error) = self.arm(daemon.clone(), cfg).await {
                    warn!(service = %name, %error, "tty_reconcile_arm_failed");
                }
            }
        }

        pub(crate) async fn shutdown(&mut self) {
            self.shutting_down = true;
            let watchers: Vec<_> = self.watchers.drain().map(|(_, w)| w).collect();
            for watcher in watchers {
                let _ = watcher.cancel_tx.send(true);
                let _ = watcher.task.await;
            }
        }
    }

    enum WaitWake {
        Cancelled,
        Device,
        Rearm(oneshot::Sender<()>),
    }

    async fn wait_for_rearm_or_device(
        path: &str,
        cancel_rx: &mut watch::Receiver<bool>,
        rearm_rx: &mut mpsc::Receiver<oneshot::Sender<()>>,
        device_rx: &mut broadcast::Receiver<crate::uevent::DeviceEvent>,
        device_open: &mut bool,
    ) -> WaitWake {
        loop {
            if *cancel_rx.borrow() {
                return WaitWake::Cancelled;
            }
            tokio::select! {
                biased;
                res = cancel_rx.changed() => {
                    if res.is_err() || *cancel_rx.borrow() {
                        return WaitWake::Cancelled;
                    }
                }
                msg = rearm_rx.recv() => match msg {
                    Some(ack_tx) => return WaitWake::Rearm(ack_tx),
                    None => return WaitWake::Cancelled,
                },
                res = device_rx.recv(), if *device_open => match res {
                    Ok(event) => {
                        if event.is_arrival() && event.matches_path(path) {
                            return WaitWake::Device;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        debug!(path, skipped, "tty_watcher_uevent_lagged");
                        if Path::new(path).exists() {
                            return WaitWake::Device;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        *device_open = false;
                    }
                }
            }
        }
    }

    async fn run_tty_watcher(
        daemon: Arc<Daemon>,
        config: AppConfig,
        mut cancel_rx: watch::Receiver<bool>,
        mut rearm_rx: mpsc::Receiver<oneshot::Sender<()>>,
        ready_tx: oneshot::Sender<()>,
    ) {
        let name = config.name.clone();
        let Some(path) = config.tty_path.clone() else {
            let _ = ready_tx.send(());
            return;
        };
        let mut exit_rx = daemon.service_exit_tx.subscribe();
        let mut device_rx = daemon.device_event_tx.subscribe();
        let mut device_open = true;
        let mut pending_ack = Some(ready_tx);
        let mut drain_buffered = false;

        loop {
            if *cancel_rx.borrow() {
                return;
            }

            if daemon.is_service_alive(&name) {
                if let Some(tx) = pending_ack.take() {
                    let _ = tx.send(());
                }
                loop {
                    if *cancel_rx.borrow() {
                        return;
                    }
                    if !daemon.is_service_alive(&name) {
                        break;
                    }
                    tokio::select! {
                        biased;
                        res = cancel_rx.changed() => {
                            if res.is_err() || *cancel_rx.borrow() {
                                return;
                            }
                        }
                        msg = rearm_rx.recv() => match msg {
                            Some(ack_tx) => {
                                let _ = ack_tx.send(());
                            }
                            None => return,
                        },
                        res = exit_rx.recv() => {
                            if matches!(res, Err(broadcast::error::RecvError::Closed)) {
                                return;
                            }
                        }
                    }
                }
                continue;
            }

            // Drain any stale device events emitted before we attempt to open so
            // only events arriving during or after this failed open wake us later.
            loop {
                match device_rx.try_recv() {
                    Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                    Err(broadcast::error::TryRecvError::Empty) => break,
                    Err(broadcast::error::TryRecvError::Closed) => {
                        device_open = false;
                        break;
                    }
                }
            }

            let open_res = IdleTty::open(Path::new(&path));
            if let Some(tx) = pending_ack.take() {
                let _ = tx.send(());
            }
            let idle_tty = match open_res {
                Ok(tty) => tty,
                Err(error) => {
                    drain_buffered = false;
                    debug!(service = %name, path = %path, %error, "tty_activation_waiting_for_device");
                    match wait_for_rearm_or_device(
                        &path,
                        &mut cancel_rx,
                        &mut rearm_rx,
                        &mut device_rx,
                        &mut device_open,
                    )
                    .await
                    {
                        WaitWake::Cancelled => return,
                        WaitWake::Device => continue,
                        WaitWake::Rearm(ack_tx) => {
                            pending_ack = Some(ack_tx);
                            continue;
                        }
                    }
                }
            };

            if drain_buffered {
                drain_buffered = false;
                if let Err(error) = idle_tty.drain_pending_bytes() {
                    drop(idle_tty);
                    debug!(service = %name, path = %path, %error, "tty_activation_waiting_for_device");
                    match wait_for_rearm_or_device(
                        &path,
                        &mut cancel_rx,
                        &mut rearm_rx,
                        &mut device_rx,
                        &mut device_open,
                    )
                    .await
                    {
                        WaitWake::Cancelled => return,
                        WaitWake::Device => continue,
                        WaitWake::Rearm(ack_tx) => {
                            pending_ack = Some(ack_tx);
                            continue;
                        }
                    }
                }
            }

            // SAFETY: `IdleTty` owns a `File` whose descriptor stays open and unchanged while owned by `AsyncFd`.
            let async_tty = match unsafe { AsyncFd::register_with_interest(idle_tty, Interest::READABLE) } {
                Ok(afd) => afd,
                Err(error) => {
                    debug!(service = %name, path = %path, %error, "tty_activation_waiting_for_device");
                    match wait_for_rearm_or_device(
                        &path,
                        &mut cancel_rx,
                        &mut rearm_rx,
                        &mut device_rx,
                        &mut device_open,
                    )
                    .await
                    {
                        WaitWake::Cancelled => return,
                        WaitWake::Device => continue,
                        WaitWake::Rearm(ack_tx) => {
                            pending_ack = Some(ack_tx);
                            continue;
                        }
                    }
                }
            };

            let wait_result = loop {
                if *cancel_rx.borrow() {
                    return;
                }
                let mut guard = tokio::select! {
                    biased;
                    res = cancel_rx.changed() => {
                        if res.is_err() || *cancel_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                    msg = rearm_rx.recv() => match msg {
                        Some(ack_tx) => {
                            let _ = ack_tx.send(());
                            continue;
                        }
                        None => return,
                    },
                    res = async_tty.readable() => match res {
                        Ok(guard) => guard,
                        Err(error) => break Err(error),
                    }
                };
                match async_tty.get_ref().try_consume_wake_byte() {
                    Ok(true) => break Ok(true),
                    Ok(false) => guard.clear_ready(),
                    Err(error) => break Err(error),
                }
            };
            // Always restore termios and release flock before spawning or waiting.
            drop(async_tty);

            match wait_result {
                Ok(false) => continue,
                Err(error) => {
                    debug!(service = %name, path = %path, %error, "tty_activation_waiting_for_device");
                    match wait_for_rearm_or_device(
                        &path,
                        &mut cancel_rx,
                        &mut rearm_rx,
                        &mut device_rx,
                        &mut device_open,
                    )
                    .await
                    {
                        WaitWake::Cancelled => return,
                        WaitWake::Device => continue,
                        WaitWake::Rearm(ack_tx) => {
                            pending_ack = Some(ack_tx);
                            continue;
                        }
                    }
                }
                Ok(true) => {}
            }

            if *cancel_rx.borrow() {
                return;
            }

            // Allow immediate cancellation if stopped while CEL hooks are running;
            // the synchronous spawn step itself runs without intermediate awaits.
            let spawn_res = tokio::select! {
                biased;
                res = cancel_rx.changed() => {
                    if res.is_err() || *cancel_rx.borrow() {
                        return;
                    }
                    continue;
                }
                res = daemon.spawn_tty_activated_service(config.clone()) => res,
            };
            if let Err(error) = spawn_res {
                warn!(service = %name, %error, "tty_activation_spawn_failed");
                drain_buffered = true;
            }
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "console-tty")))]
mod imp {
    use std::collections::HashSet;
    use std::path::Path;
    use std::sync::Arc;

    use anyhow::Result;

    use crate::config::{AppConfig, ConfigError};
    use crate::daemon::Daemon;
    use crate::process::ProcessError;

    const DISABLED_MSG: &str =
        "TTYPath requires Linux and mesh-init built with the console-tty feature";

    pub(crate) fn validate_config(
        config: &AppConfig,
        _raw_toml: Option<&str>,
    ) -> Result<(), ConfigError> {
        if config.tty_path.is_some() || config.tty_activate_on_input {
            Err(ConfigError::Invalid(DISABLED_MSG.into()))
        } else {
            Ok(())
        }
    }

    pub(crate) fn validate_source_path(_path: &Path, _content: &str) -> Result<(), ConfigError> {
        Ok(())
    }

    pub(crate) struct PreparedTty;

    #[derive(Clone, Copy)]
    pub(crate) struct TtyClaim;

    pub(crate) fn prepare_spawn(
        config: &AppConfig,
        _has_passed_fd: bool,
    ) -> Result<Option<PreparedTty>, ProcessError> {
        if config.tty_path.is_some() || config.tty_activate_on_input {
            Err(ProcessError::SpawnFailed(DISABLED_MSG.into()))
        } else {
            Ok(None)
        }
    }

    impl PreparedTty {
        pub(crate) fn attach_stdio(
            self,
            _cmd: &mut std::process::Command,
        ) -> std::io::Result<TtyClaim> {
            Ok(TtyClaim)
        }
    }

    impl TtyClaim {
        pub(crate) fn claim_in_child(self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Default)]
    pub(crate) struct TtyWatcherSet;

    impl TtyWatcherSet {
        pub(crate) fn is_armed(&self, _name: &str) -> bool {
            false
        }

        pub(crate) async fn arm(
            &mut self,
            _daemon: Arc<Daemon>,
            _config: AppConfig,
        ) -> Result<bool> {
            anyhow::bail!(
                "TTYActivateOnInput requires Linux and mesh-init built with the console-tty feature"
            )
        }

        pub(crate) async fn disarm(&mut self, _name: &str) -> bool {
            false
        }

        pub(crate) async fn pause(&mut self, _names: &[String]) -> HashSet<String> {
            HashSet::new()
        }

        pub(crate) async fn reconcile(
            &mut self,
            _daemon: Arc<Daemon>,
            _configs: &[AppConfig],
            _preserve_armed: &HashSet<String>,
        ) {
        }

        pub(crate) async fn shutdown(&mut self) {}
    }
}

pub(crate) use imp::*;

#[cfg(all(test, target_os = "linux", feature = "console-tty"))]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    use crate::config::{AppConfig, load_app_config, parse_toml};
    use crate::daemon::{Daemon, DaemonConfig};
    use crate::process::{ActivationFd, spawn_process};
    use crate::protocol::Request;

    // Concurrent forks can keep a PTY master or a flock alive past close(), even
    // with CLOEXEC. Run each PTY test in a process with no other tests forking.
    fn ran_in_subprocess() -> bool {
        const CHILD: &str = "MESH_INIT_PTY_TEST";
        let thread = std::thread::current();
        let name = thread.name().expect("libtest test name");
        if std::env::var(CHILD).as_deref() == Ok(name) {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, name)
            .env_remove("MESH_HOME_BASE")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains(name),
            "{output:?}"
        );
        true
    }

    fn open_test_pty() -> (File, OwnedFd, String) {
        let mut master = -1;
        let mut slave = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        let mut name = [0; 256];
        assert_eq!(
            unsafe { libc::ttyname_r(slave.as_raw_fd(), name.as_mut_ptr(), name.len()) },
            0
        );
        let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_str()
            .unwrap()
            .to_string();
        (master, slave, path)
    }

    fn slave_lflag(slave: &OwnedFd) -> libc::tcflag_t {
        let mut attr = std::mem::MaybeUninit::<libc::termios>::uninit();
        assert_eq!(
            unsafe { libc::tcgetattr(slave.as_raw_fd(), attr.as_mut_ptr()) },
            0
        );
        unsafe { attr.assume_init().c_lflag }
    }

    #[test]
    fn tty_activation_requires_terminal_and_no_restart() {
        let service = "[Service]\nExecStart = '/bin/true'\nUser = '12345'\nGroup = '12345'\n";
        let enabled = format!("{service}TTYActivateOnInput = true\n");
        let cfg = parse_toml(&enabled).unwrap();
        assert!(
            validate_config(&cfg, Some(&enabled))
                .unwrap_err()
                .to_string()
                .contains("TTYPath")
        );
        let with_tty = format!("{enabled}TTYPath = '/dev/tty8'\n");
        let cfg = parse_toml(&with_tty).unwrap();
        assert!(cfg.tty_activate_on_input);
        assert!(validate_config(&cfg, Some(&with_tty)).is_ok());

        let with_restart = format!("{with_tty}Restart = 'on-failure'\n");
        let cfg = parse_toml(&with_restart).unwrap();
        assert!(
            validate_config(&cfg, Some(&with_restart))
                .unwrap_err()
                .to_string()
                .contains("Restart=no")
        );
    }

    #[test]
    fn tty_path_config() {
        let service = "[Service]\nExecStart = '/bin/true'\nUser = '12345'\nGroup = '12345'\n";
        for path in ["/dev/tty8", "/dev/ttyS0", "/dev/serial/by-id/example"] {
            let raw = format!("{service}TTYPath = '{path}'");
            let config = parse_toml(&raw).unwrap();
            assert_eq!(config.tty_path.as_deref(), Some(path));
            assert!(validate_config(&config, Some(&raw)).is_ok());
        }
        for value in ["''", "'dev/tty8'", r#""/dev/tty\u0000S0""#] {
            let raw = format!("{service}TTYPath = {value}");
            let config = parse_toml(&raw).unwrap();
            assert!(validate_config(&config, Some(&raw)).is_err());
        }
        assert!(parse_toml(&format!("{service}TTYPath = 8")).is_err());
        for conflict in [
            "StandardInput = 'null'",
            "StandardOutput = 'inherit'",
            "StandardError = 'inherit'",
            "ReadyMatch = 'ready'",
            "WatchdogMatch = 'ready'",
            "WatchdogSec = 1",
            "IdleTerminationSec = 1",
            "MeshActivationMode = 'hybrid'",
            "\n[Socket]",
        ] {
            let raw = format!("{service}TTYPath = '/dev/tty8'\n{conflict}");
            let config = parse_toml(&raw).unwrap();
            let error = validate_config(&config, Some(&raw)).unwrap_err();
            assert!(error.to_string().contains("TTYPath"), "{error}");
        }
        // PrivateDevices=true is allowed because the TTY is opened pre-fork and
        // claimed before entering PrivateDevices, which still creates /dev/tty.
        let private_dev = format!("{service}TTYPath = '/dev/tty8'\nPrivateDevices = true\n");
        let config = parse_toml(&private_dev).unwrap();
        assert!(validate_config(&config, Some(&private_dev)).is_ok());

        for ids in ["", "User = '12345'", "User = '0'\nGroup = '12345'"] {
            let raw = format!("[Service]\nExecStart = '/bin/true'\nTTYPath = '/dev/tty8'\n{ids}");
            let config = parse_toml(&raw).unwrap();
            assert!(validate_config(&config, Some(&raw)).is_ok());
        }
    }

    #[test]
    fn tty_path_requires_trusted_source_only_for_root() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("locker.toml");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::write(
            &path,
            "[Service]\nExecStart = '/bin/true'\nTTYPath = '/dev/ttyS0'",
        )
        .unwrap();
        let result = load_app_config(&path);
        if unsafe { libc::geteuid() } == 0 {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("root-owned config path"));
        } else {
            assert_eq!(result.unwrap().tty_path.as_deref(), Some("/dev/ttyS0"));
        }
    }

    #[test]
    fn trusted_source_allows_nixos_symlinks_and_rejects_untrusted_paths() {
        let uid = unsafe { libc::geteuid() };
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        let content = "[Service]\nExecStart = '/bin/true'\nTTYPath = '/dev/tty8'\n";
        let etc = root.path().join("etc/mesh-init");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::set_permissions(
            root.path().join("etc"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let direct = etc.join("direct.toml");
        std::fs::write(&direct, content).unwrap();
        std::fs::set_permissions(&direct, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            validate_trusted_file_from_root(
                root.path(),
                Path::new("etc/mesh-init/direct.toml"),
                content,
                uid,
            )
            .is_ok()
        );

        // Simulate /nix/store (sticky + group-writable 1775) and an absolute symlink into it.
        let store = root.path().join("nix/store");
        let pkg = store.join("pkg-hash");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::set_permissions(
            root.path().join("nix"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o1775)).unwrap();
        let store_unit = pkg.join("locker.toml");
        std::fs::write(&store_unit, content).unwrap();
        std::fs::set_permissions(&store_unit, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o555)).unwrap();

        let link = etc.join("locker.toml");
        std::os::unix::fs::symlink("/nix/store/pkg-hash/locker.toml", &link).unwrap();
        let nix_link_res = validate_trusted_file_from_root(
            root.path(),
            Path::new("etc/mesh-init/locker.toml"),
            content,
            uid,
        );
        let _ = std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o755));
        assert!(nix_link_res.is_ok(), "{nix_link_res:?}");

        // World-writable directory (even with sticky bit, like /tmp) must be rejected.
        let world = root.path().join("tmp");
        std::fs::create_dir_all(&world).unwrap();
        std::fs::set_permissions(&world, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let world_file = world.join("unit.toml");
        std::fs::write(&world_file, content).unwrap();
        std::fs::set_permissions(&world_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            validate_trusted_file_from_root(root.path(), Path::new("tmp/unit.toml"), content, uid)
                .is_err()
        );

        // Non-sticky group-writable directory (0775) must be rejected.
        let grp_dir = root.path().join("grp");
        std::fs::create_dir_all(&grp_dir).unwrap();
        std::fs::set_permissions(&grp_dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let grp_file = grp_dir.join("unit.toml");
        std::fs::write(&grp_file, content).unwrap();
        std::fs::set_permissions(&grp_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            validate_trusted_file_from_root(root.path(), Path::new("grp/unit.toml"), content, uid)
                .is_err()
        );

        // Symlink loop must be rejected cleanly.
        let loop_a = etc.join("loop-a.toml");
        let loop_b = etc.join("loop-b.toml");
        std::os::unix::fs::symlink("loop-b.toml", &loop_a).unwrap();
        std::os::unix::fs::symlink("loop-a.toml", &loop_b).unwrap();
        assert!(
            validate_trusted_file_from_root(
                root.path(),
                Path::new("etc/mesh-init/loop-a.toml"),
                content,
                uid,
            )
            .is_err()
        );

        // ParentDir in raw path and mismatched contents must be rejected.
        assert!(validate_source_path(Path::new("/etc/../etc/foo.toml"), content).is_err());
        assert!(
            validate_trusted_file_from_root(
                root.path(),
                Path::new("etc/mesh-init/direct.toml"),
                "different",
                uid,
            )
            .is_err()
        );
    }

    #[test]
    fn tty_path_distinguishes_numbered_vts_from_serial() {
        for (major, minor, is_vt) in [(4, 1, true), (4, 63, true), (4, 64, false), (188, 0, false)]
        {
            assert_eq!(is_linux_vt(libc::makedev(major, minor)), is_vt);
        }
    }

    #[test]
    fn tty_path_opens_symlink_to_non_vt() {
        if ran_in_subprocess() {
            return;
        }
        let (mut master, _slave, name) = open_test_pty();
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("by-id");
        std::os::unix::fs::symlink(&name, &link).unwrap();
        {
            let idle = IdleTty::open(&link).unwrap();
            assert!(!idle.try_consume_wake_byte().unwrap());
            master.write_all(b"x").unwrap();
            let deadline = Instant::now() + Duration::from_secs(1);
            while !idle.try_consume_wake_byte().unwrap() {
                assert!(
                    Instant::now() < deadline,
                    "single byte did not wake idle tty"
                );
                std::thread::yield_now();
            }
            master.write_all(b"stale").unwrap();
        }
        let idle = IdleTty::open(&link).unwrap();
        assert!(
            !idle.try_consume_wake_byte().unwrap(),
            "queued input woke rearmed tty"
        );
        drop(idle);
        let (tty, is_vt) = open_service_tty(&link, false).unwrap();
        assert!(!is_vt);
        let flags = unsafe { libc::fcntl(tty.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::O_NONBLOCK, 0);

        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/bin/sh");
        child.args(["-c", "test -t 0 && : </dev/tty"]);
        child.stdin(Stdio::from(tty));
        unsafe { child.pre_exec(move || claim_service_tty(is_vt)) };
        assert!(child.status().unwrap().success());
        let idle = IdleTty::open(&link).unwrap();
        drop(master);
        assert!(
            idle.try_consume_wake_byte().is_err(),
            "terminal hangup treated as input"
        );
    }

    #[test]
    fn direct_tty_spawn_acquires_advisory_flock() {
        if ran_in_subprocess() {
            return;
        }
        let (_master, _slave, path) = open_test_pty();
        let cfg = AppConfig {
            name: "direct-lock".into(),
            command: "/bin/true".into(),
            tty_path: Some(path.clone()),
            tty_activate_on_input: false,
            ..Default::default()
        };
        let prepared = prepare_spawn(&cfg, false).unwrap().unwrap();
        let err = match IdleTty::open(Path::new(&path)) {
            Ok(_) => panic!("IdleTty::open must fail while direct TTYPath holds flock"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        drop(prepared);
        assert!(IdleTty::open(Path::new(&path)).is_ok());
    }

    #[test]
    fn tty_path_rejects_non_terminal_devices_and_aliases() {
        for path in ["/dev/null", "/dev/tty", "/dev/ptmx"] {
            assert!(open_service_tty(Path::new(path), false).is_err(), "{path}");
        }
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("console-alias");
        std::os::unix::fs::symlink("/dev/tty", &link).unwrap();
        assert!(open_service_tty(&link, false).is_err());
    }

    #[test]
    fn tty_path_rejects_passed_stdio_before_spawn() {
        let config = AppConfig {
            name: "dedicated-vt".into(),
            command: "/bin/true".into(),
            uid: Some(12345),
            gid: Some(12345),
            tty_path: Some("/dev/tty8".into()),
            ..Default::default()
        };
        let fd = File::open("/dev/null").unwrap().into();
        let error = spawn_process(
            &config,
            "/nonexistent-cgroup",
            Some(ActivationFd::Stdio(fd)),
        )
        .unwrap_err();
        assert!(error.to_string().contains("cannot use passed FDs"));
    }

    async fn wait_for_termios(slave: &OwnedFd, predicate: impl Fn(libc::tcflag_t) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !predicate(slave_lflag(slave)) {
            assert!(Instant::now() < deadline, "timed out waiting for termios");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn tty_activation_waits_for_input_and_restores_on_stop() {
        if ran_in_subprocess() {
            return;
        }
        let (mut master, slave, path) = open_test_pty();
        let original = slave_lflag(&slave);
        let name = "tty-input-test";
        let mut cfg = AppConfig {
            name: name.into(),
            command: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "test -t 0 && test -t 1 && test -t 2 && exit 7".into(),
            ],
            tty_path: Some(path),
            tty_activate_on_input: true,
            ..Default::default()
        };
        cfg.env.insert("NOTIFY_SOCKET".into(), "none".into());
        let daemon = Daemon::new(DaemonConfig {
            config_dirs: Vec::new(),
            socket_path: String::new(),
        });
        daemon.configs.lock().insert(name.into(), cfg);

        let resp = daemon
            .handle_request(
                Request::Start {
                    name: name.into(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                },
                0,
                0,
            )
            .await;
        assert!(resp.success, "{resp:?}");
        assert_eq!(resp.data.as_ref().unwrap()["armed"], true);
        assert!(daemon.services.lock().is_empty());
        assert_eq!(
            slave_lflag(&slave) & (libc::ICANON | libc::ECHO | libc::ISIG),
            0
        );
        assert_ne!(slave_lflag(&slave), original);

        for _ in 0..2 {
            master.write_all(b"x").unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let pid = loop {
                if let Some(pid) = daemon.services.lock().get(name).and_then(|p| p.pid) {
                    break pid;
                }
                assert!(
                    Instant::now() < deadline,
                    "single byte did not spawn service"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            };
            assert_eq!(slave_lflag(&slave), original);
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid as i32, &mut status, 0) },
                pid as i32
            );
            assert!(libc::WIFEXITED(status));
            assert_eq!(libc::WEXITSTATUS(status), 7);
            daemon.handle_child_exit(pid, 7);
            wait_for_termios(&slave, |mode| mode != original).await;
            assert_eq!(daemon.services.lock()[name].pid, None);
        }

        assert!(
            daemon
                .handle_request(
                    Request::Stop {
                        name: name.into(),
                        signal: None,
                    },
                    0,
                    0,
                )
                .await
                .success
        );
        assert_eq!(slave_lflag(&slave), original);
        assert!(!daemon.tty_watchers.lock().await.is_armed(name));

        master.write_all(b"x").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            daemon
                .services
                .lock()
                .get(name)
                .is_none_or(|p| p.pid.is_none())
        );

        let resp = daemon
            .handle_request(
                Request::Start {
                    name: name.into(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                },
                0,
                0,
            )
            .await;
        assert!(resp.success, "{resp:?}");
        assert_ne!(slave_lflag(&slave), original);

        daemon.prepare_for_exec(false).await;
        assert_eq!(slave_lflag(&slave), original);
        assert!(!daemon.tty_watchers.lock().await.is_armed(name));
    }

    #[tokio::test]
    async fn tty_autostart_respects_type_and_supports_on_demand_start() {
        if ran_in_subprocess() {
            return;
        }
        let (mut master, slave, tty_path) = open_test_pty();
        let original = slave_lflag(&slave);

        let dir = tempfile::tempdir().unwrap();
        let delayed_link = dir.path().join("ttyUSB0");
        let cfg_dir = dir.path().join("etc");
        std::fs::create_dir_all(&cfg_dir).unwrap();

        // 1. TTYActivateOnInput without Type: dormant on startup/reload; start arms even before device exists.
        std::fs::write(
            cfg_dir.join("usb-on-demand.toml"),
            format!(
                "[Service]\nExecStart = '/bin/sh -c \"exit 0\"'\nTTYPath = '{}'\nTTYActivateOnInput = true\nRestart = 'no'\n[Environment]\nNOTIFY_SOCKET = 'none'\n",
                delayed_link.display()
            ),
        )
        .unwrap();

        // 2. TTYActivateOnInput with Type = "exec": auto-armed on reconcile.
        let (mut exec_master, exec_slave, exec_path) = open_test_pty();
        let exec_original = slave_lflag(&exec_slave);
        std::fs::write(
            cfg_dir.join("vt-autostart.toml"),
            format!(
                "[Service]\nType = 'exec'\nExecStart = '/bin/true'\nTTYPath = '{exec_path}'\nTTYActivateOnInput = true\nRestart = 'no'\n[Environment]\nNOTIFY_SOCKET = 'none'\n",
            ),
        )
        .unwrap();

        // 3. Direct TTYPath without Type: dormant on reconcile, launches immediately on Request::Start.
        let (_direct_master, _direct_slave, direct_path) = open_test_pty();
        std::fs::write(
            cfg_dir.join("usb-direct.toml"),
            format!(
                "[Service]\nExecStart = '/bin/sh -c \"test -t 0 && exit 0\"'\nTTYPath = '{direct_path}'\nRestart = 'no'\n[Environment]\nNOTIFY_SOCKET = 'none'\n",
            ),
        )
        .unwrap();

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![cfg_dir.to_string_lossy().into_owned()],
            socket_path: String::new(),
        });
        assert!(daemon.handle_request(Request::Reload, 0, 0).await.success);

        assert!(!daemon.tty_watchers.lock().await.is_armed("usb-on-demand"));
        assert!(daemon.tty_watchers.lock().await.is_armed("vt-autostart"));
        assert_ne!(slave_lflag(&exec_slave), exec_original);
        assert!(!daemon.tty_watchers.lock().await.is_armed("usb-direct"));
        assert!(daemon.services.lock().is_empty());

        // Trigger the Type=exec input-activated unit by sending a wake byte.
        exec_master.write_all(b"\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let exec_pid = loop {
            if let Some(pid) = daemon
                .services
                .lock()
                .get("vt-autostart")
                .and_then(|p| p.pid)
            {
                break pid;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        let mut status = 0;
        unsafe { libc::waitpid(exec_pid as i32, &mut status, 0) };
        daemon.handle_child_exit(exec_pid, 0);

        // Start the direct on-demand TTYPath unit: launches immediately without input waiting.
        let direct_resp = daemon
            .handle_request(
                Request::Start {
                    name: "usb-direct".into(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                },
                0,
                0,
            )
            .await;
        assert!(direct_resp.success, "{direct_resp:?}");
        let direct_pid = direct_resp.data.unwrap()["pid"].as_u64().unwrap() as u32;
        unsafe { libc::waitpid(direct_pid as i32, &mut status, 0) };
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        daemon.handle_child_exit(direct_pid, 0);

        // Arm usb-on-demand BEFORE the device node exists (e.g. USB attach pending).
        let arm_resp = daemon
            .handle_request(
                Request::Start {
                    name: "usb-on-demand".into(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                },
                0,
                0,
            )
            .await;
        assert!(arm_resp.success, "{arm_resp:?}");
        assert_eq!(arm_resp.data.as_ref().unwrap()["armed"], true);
        assert!(daemon.tty_watchers.lock().await.is_armed("usb-on-demand"));

        // Simulate USB serial device attachment without notifying: watcher must NOT poll every second.
        std::os::unix::fs::symlink(&tty_path, &delayed_link).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            slave_lflag(&slave),
            original,
            "missing TTY watcher must stay parked rather than polling before uevent/start"
        );

        // Inject a device arrival event to wake the parked watcher immediately.
        let event_resp = daemon
            .handle_request(
                Request::Event {
                    name: Some("device.event".into()),
                    source: Some("udev".into()),
                    data: Some(serde_json::json!({
                        "action": "add",
                        "subsystem": "tty",
                        "devname": delayed_link.display().to_string(),
                    })),
                    event: None,
                },
                0,
                0,
            )
            .await;
        assert!(event_resp.success, "{event_resp:?}");
        assert_eq!(event_resp.data.as_ref().unwrap()["device_dispatched"], true);
        wait_for_termios(&slave, |mode| mode != original).await;

        master.write_all(b"k").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let usb_pid = loop {
            if let Some(pid) = daemon
                .services
                .lock()
                .get("usb-on-demand")
                .and_then(|p| p.pid)
            {
                break pid;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        unsafe { libc::waitpid(usb_pid as i32, &mut status, 0) };
        daemon.handle_child_exit(usb_pid, 0);

        assert!(
            daemon
                .handle_request(
                    Request::Stop {
                        name: "usb-on-demand".into(),
                        signal: None,
                    },
                    0,
                    0,
                )
                .await
                .success
        );
        assert!(!daemon.tty_watchers.lock().await.is_armed("usb-on-demand"));
        daemon.prepare_for_exec(false).await;
    }

    #[tokio::test]
    async fn missing_tty_rearms_via_explicit_start_without_polling() {
        if ran_in_subprocess() {
            return;
        }
        let (_master, slave, tty_path) = open_test_pty();
        let original = slave_lflag(&slave);

        let dir = tempfile::tempdir().unwrap();
        let delayed_link = dir.path().join("ttyUSB1");
        let cfg_dir = dir.path().join("etc");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(
            cfg_dir.join("usb-manual.toml"),
            format!(
                "[Service]\nExecStart = '/bin/true'\nTTYPath = '{}'\nTTYActivateOnInput = true\nRestart = 'no'\n[Environment]\nNOTIFY_SOCKET = 'none'\n",
                delayed_link.display()
            ),
        )
        .unwrap();

        let daemon = Daemon::new(DaemonConfig {
            config_dirs: vec![cfg_dir.to_string_lossy().into_owned()],
            socket_path: String::new(),
        });
        assert!(daemon.handle_request(Request::Reload, 0, 0).await.success);

        let first = daemon
            .handle_request(
                Request::Start {
                    name: "usb-manual".into(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                },
                0,
                0,
            )
            .await;
        assert!(first.success, "{first:?}");
        assert_eq!(first.data.as_ref().unwrap()["armed"], true);
        assert_eq!(first.data.as_ref().unwrap()["already_armed"], false);

        std::os::unix::fs::symlink(&tty_path, &delayed_link).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(slave_lflag(&slave), original);

        // Explicit `start` wakes a parked watcher immediately and configures raw idle mode.
        let second = daemon
            .handle_request(
                Request::Start {
                    name: "usb-manual".into(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                },
                0,
                0,
            )
            .await;
        assert!(second.success, "{second:?}");
        assert_eq!(second.data.as_ref().unwrap()["armed"], true);
        assert_eq!(second.data.as_ref().unwrap()["already_armed"], true);
        assert_ne!(slave_lflag(&slave), original);

        // Repeated `start` on an already-open idle watcher must return immediately without hanging.
        let third = daemon
            .handle_request(
                Request::Start {
                    name: "usb-manual".into(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                },
                0,
                0,
            )
            .await;
        assert!(third.success, "{third:?}");
        assert_eq!(third.data.as_ref().unwrap()["already_armed"], true);

        daemon.prepare_for_exec(false).await;
    }
}

#[cfg(all(test, not(all(target_os = "linux", feature = "console-tty"))))]
mod stub_tests {
    use super::*;
    use crate::config::{AppConfig, parse_toml};

    #[test]
    fn console_tty_stub_rejects_tty_configs_clearly() {
        let mut cfg = AppConfig::default();
        assert!(validate_config(&cfg, None).is_ok());
        assert!(prepare_spawn(&cfg, false).unwrap().is_none());

        cfg.tty_path = Some("/dev/tty8".into());
        let err = validate_config(&cfg, None).unwrap_err();
        assert!(err.to_string().contains("console-tty"), "{err}");

        let err = prepare_spawn(&cfg, false).err().unwrap();
        assert!(err.to_string().contains("console-tty"), "{err}");

        let parsed =
            parse_toml("[Service]\nExecStart = '/bin/true'\nTTYPath = '/dev/tty8'\n").unwrap();
        assert!(validate_config(&parsed, None).is_err());
    }
}
