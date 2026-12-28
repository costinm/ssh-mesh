//! Built-in Linux `NETLINK_KOBJECT_UEVENT` watcher and device event model.
//!
//! Subscribes asynchronously to kernel uevents (`UDEV_MONITOR_KERNEL`, group 1,
//! default — standard kernel ABI compatible with BusyBox `mdev`, initrd, and
//! multiple concurrent listeners; optional `MESH_INIT_UEVENT_GROUP=udev|auto|off`),
//! broadcasts parsed [`DeviceEvent`] updates to internal consumers (such as
//! `console_tty`), and feeds configured `device.event` CEL triggers. Netlink
//! setup fails soft when unsupported or unpermitted by the environment so
//! `mesh-init` continues operating normally.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const MAX_HOOK_DEVLINKS: usize = 16;
const MAX_HOOK_DEVLINKS_BYTES: usize = 1_024;
const MAX_HOOK_PROPERTIES: usize = 64;
const MAX_HOOK_PROPERTIES_BYTES: usize = 2_048;

const PRIORITY_PROPERTY_KEYS: &[&str] = &[
    "ACTION",
    "SUBSYSTEM",
    "DEVNAME",
    "DEVPATH",
    "DEVTYPE",
    "DRIVER",
    "PRODUCT",
    "INTERFACE",
    "MODALIAS",
    "TAGS",
    "MAJOR",
    "MINOR",
];

fn default_injected_source() -> String {
    "injected".to_owned()
}

/// Normalized hardware device event emitted by netlink (`udev`/`kernel`) or
/// injected via control RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEvent {
    /// Device lifecycle action (`"add"`, `"remove"`, `"change"`, `"bind"`, `"unbind"`, etc.).
    pub action: String,
    /// Kernel subsystem (for example `"tty"`, `"usb"`, `"block"`, `"net"`).
    pub subsystem: String,
    /// Normalized `/dev/...` device node path when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devname: Option<String>,
    /// Sysfs device path (`DEVPATH`), if present.
    #[serde(default)]
    pub devpath: String,
    /// Kernel `DEVTYPE` (`"usb_device"`, `"partition"`, etc.), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devtype: Option<String>,
    /// Normalized `/dev/...` symlink paths from `DEVLINKS` (`udevd` events).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devlinks: Vec<String>,
    /// Character/block major number when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub major: Option<u32>,
    /// Character/block minor number when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minor: Option<u32>,
    /// Raw `KEY=VALUE` properties carried by the event.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, String>,
    /// Origin of this event (`"udev"`, `"kernel"`, or `"injected"`).
    #[serde(default = "default_injected_source")]
    pub source: String,
}

/// Normalize a device path (`ttyUSB0` -> `/dev/ttyUSB0`, preserving `/dev/...` or
/// other absolute paths unchanged).
pub fn normalize_dev_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/dev/{trimmed}")
    }
}

fn build_device_event(
    properties: BTreeMap<String, String>,
    fallback_action: &str,
    fallback_devpath: &str,
    source: &str,
) -> Option<DeviceEvent> {
    let action = properties
        .get("ACTION")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_action)
        .to_owned();
    let subsystem = properties
        .get("SUBSYSTEM")
        .map(|s| s.trim())
        .unwrap_or("")
        .to_owned();
    let devpath = properties
        .get("DEVPATH")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_devpath)
        .to_owned();
    let devname = properties
        .get("DEVNAME")
        .map(|s| normalize_dev_path(s))
        .filter(|s| !s.is_empty());
    let devtype = properties
        .get("DEVTYPE")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let devlinks = properties
        .get("DEVLINKS")
        .map(|s| {
            s.split_whitespace()
                .map(normalize_dev_path)
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let major = properties
        .get("MAJOR")
        .and_then(|s| s.trim().parse::<u32>().ok());
    let minor = properties
        .get("MINOR")
        .and_then(|s| s.trim().parse::<u32>().ok());

    if action.is_empty() || (subsystem.is_empty() && devpath.is_empty() && devname.is_none()) {
        return None;
    }

    Some(DeviceEvent {
        action,
        subsystem,
        devname,
        devpath,
        devtype,
        devlinks,
        major,
        minor,
        properties,
        source: source.to_owned(),
    })
}

fn parse_nul_properties(bytes: &[u8]) -> (BTreeMap<String, String>, String, String) {
    let mut properties = BTreeMap::new();
    let mut fallback_action = String::new();
    let mut fallback_devpath = String::new();
    let mut seen_first = false;

    for raw_tok in bytes.split(|&b| b == 0) {
        if raw_tok.is_empty() {
            continue;
        }
        let token = String::from_utf8_lossy(raw_tok);
        if !seen_first {
            seen_first = true;
            if !token.contains('=') {
                if let Some((act, path)) = token.split_once('@') {
                    fallback_action = act.trim().to_owned();
                    fallback_devpath = path.trim().to_owned();
                }
                continue;
            }
        }
        if let Some((key, val)) = token.split_once('=')
            && !key.is_empty()
        {
            properties.insert(key.to_owned(), val.to_owned());
        }
    }

    (properties, fallback_action, fallback_devpath)
}

/// Parse a raw kernel uevent netlink datagram (`<action>@<devpath>\0KEY=VAL\0...`).
pub fn parse_kernel_uevent(buf: &[u8]) -> Option<DeviceEvent> {
    let (properties, fallback_action, fallback_devpath) = parse_nul_properties(buf);
    build_device_event(properties, &fallback_action, &fallback_devpath, "kernel")
}

/// Parse a `libudev` monitor netlink datagram (40-byte header + NUL-delimited properties).
pub fn parse_udev_uevent(buf: &[u8]) -> Option<DeviceEvent> {
    if buf.len() < 40 || &buf[0..8] != b"libudev\0" {
        return None;
    }
    let magic = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if magic != 0xfeed_cafe {
        return None;
    }
    let header_size = u32::from_ne_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    let properties_off = u32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]) as usize;
    let properties_len = u32::from_ne_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
    if header_size < 40 || properties_off < header_size {
        return None;
    }
    let end = properties_off.checked_add(properties_len)?;
    if end > buf.len() {
        return None;
    }
    let (properties, fallback_action, fallback_devpath) =
        parse_nul_properties(&buf[properties_off..end]);
    build_device_event(properties, &fallback_action, &fallback_devpath, "udev")
}

/// Parse either a `libudev` or kernel `NETLINK_KOBJECT_UEVENT` packet.
pub fn parse_uevent_packet(buf: &[u8]) -> Option<DeviceEvent> {
    if buf.starts_with(b"libudev\0") {
        parse_udev_uevent(buf)
    } else {
        parse_kernel_uevent(buf)
    }
}

impl DeviceEvent {
    /// Return whether this action represents a device appearing or becoming ready.
    pub fn is_arrival(&self) -> bool {
        matches!(
            self.action.as_str(),
            "add" | "bind" | "change" | "move" | "online"
        )
    }

    /// Return whether `target` (for example `/dev/ttyUSB0` or a `/dev/serial/by-id/...`
    /// symlink) refers to this event's device node or symlinks.
    pub fn matches_path(&self, target: &str) -> bool {
        let target = target.trim();
        if target.is_empty() {
            return false;
        }
        if self.devname.as_deref() == Some(target) {
            return true;
        }
        if self.devlinks.iter().any(|link| link == target) {
            return true;
        }
        if let Some(devname) = &self.devname
            && let Ok(canon_target) = std::fs::canonicalize(target)
        {
            let canon_dev =
                std::fs::canonicalize(devname).unwrap_or_else(|_| PathBuf::from(devname));
            if canon_target == canon_dev {
                return true;
            }
        }
        false
    }

    /// Parse a structured external `device.event` / `uevent` payload injected over
    /// the control socket into a [`DeviceEvent`].
    pub fn from_injected(data: &Value, source: &str) -> std::result::Result<Self, String> {
        let obj = data
            .as_object()
            .ok_or_else(|| "device event data must be a JSON object".to_owned())?;
        let action = obj
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "device event requires non-empty `action`".to_owned())?
            .to_owned();
        let subsystem = obj
            .get("subsystem")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        let devname = obj
            .get("devname")
            .and_then(Value::as_str)
            .map(normalize_dev_path)
            .filter(|s| !s.is_empty());
        let devpath = obj
            .get("devpath")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_owned();
        let devtype = obj
            .get("devtype")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let devlinks = match obj.get("devlinks") {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(normalize_dev_path)
                .filter(|s| !s.is_empty())
                .collect(),
            Some(Value::String(s)) => s
                .split_whitespace()
                .map(normalize_dev_path)
                .filter(|s| !s.is_empty())
                .collect(),
            _ => Vec::new(),
        };

        let major = obj
            .get("major")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        let minor = obj
            .get("minor")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());

        let mut properties = BTreeMap::new();
        if let Some(Value::Object(props)) = obj.get("properties") {
            for (k, v) in props {
                if k.is_empty() {
                    continue;
                }
                let formatted = match v {
                    Value::String(s) => s.clone(),
                    Value::Bool(b) => b.to_string(),
                    Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                properties.insert(k.clone(), formatted);
            }
        }

        if subsystem.is_empty() && devname.is_none() && devpath.is_empty() {
            return Err(
                "device event requires at least one of `subsystem`, `devname`, or `devpath`"
                    .to_owned(),
            );
        }

        let resolved_source = if source.trim().is_empty() || source == "external" {
            default_injected_source()
        } else {
            source.to_owned()
        };

        Ok(Self {
            action,
            subsystem,
            devname,
            devpath,
            devtype,
            devlinks,
            major,
            minor,
            properties,
            source: resolved_source,
        })
    }

    /// Encode bounded context fields for the `device.event` CEL trigger, ensuring
    /// large udev property dictionaries fit cleanly inside `HookLimits::default().max_context_bytes`.
    pub fn to_hook_fields(&self) -> BTreeMap<String, Value> {
        let mut bounded_links = Vec::new();
        let mut link_bytes = 0usize;
        for link in &self.devlinks {
            if bounded_links.len() >= MAX_HOOK_DEVLINKS {
                break;
            }
            if link_bytes + link.len() > MAX_HOOK_DEVLINKS_BYTES {
                break;
            }
            link_bytes += link.len();
            bounded_links.push(Value::String(link.clone()));
        }

        let mut bounded_props = Map::new();
        let mut seen = HashSet::new();
        let mut prop_bytes = 0usize;

        let mut push_prop = |k: &str, v: &str| {
            if bounded_props.len() >= MAX_HOOK_PROPERTIES || seen.contains(k) {
                return;
            }
            let entry_bytes = k.len() + v.len();
            if prop_bytes + entry_bytes > MAX_HOOK_PROPERTIES_BYTES {
                return;
            }
            seen.insert(k.to_owned());
            prop_bytes += entry_bytes;
            bounded_props.insert(k.to_owned(), Value::String(v.to_owned()));
        };

        for &key in PRIORITY_PROPERTY_KEYS {
            if let Some(val) = self.properties.get(key) {
                push_prop(key, val);
            }
        }
        for (key, val) in &self.properties {
            if key.starts_with("ID_") || key.starts_with("DEV") {
                push_prop(key, val);
            }
        }
        for (key, val) in &self.properties {
            push_prop(key, val);
        }

        let mut fields = BTreeMap::new();
        fields.insert("action".into(), Value::String(self.action.clone()));
        fields.insert("subsystem".into(), Value::String(self.subsystem.clone()));
        fields.insert(
            "devname".into(),
            self.devname
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.clone())),
        );
        fields.insert("devpath".into(), Value::String(self.devpath.clone()));
        fields.insert(
            "devtype".into(),
            self.devtype
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.clone())),
        );
        fields.insert("devlinks".into(), Value::Array(bounded_links));
        fields.insert("major".into(), self.major.map_or(Value::Null, Value::from));
        fields.insert("minor".into(), self.minor.map_or(Value::Null, Value::from));
        fields.insert("source".into(), Value::String(self.source.clone()));
        fields.insert("properties".into(), Value::Object(bounded_props));
        fields
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io::{self, IoSliceMut};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::sync::Arc;

    use nix::cmsg_space;
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, NetlinkAddr, recvmsg};
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    #[cfg(feature = "advanced-hooks")]
    use tokio::sync::mpsc;
    use tracing::{debug, info, warn};

    #[cfg(feature = "advanced-hooks")]
    use super::DeviceEvent;
    use super::parse_uevent_packet;
    use crate::daemon::Daemon;

    const UDEV_MONITOR_KERNEL: u32 = 1;
    const UDEV_MONITOR_UDEV: u32 = 2;
    const UDEV_CONTROL_PATH: &str = "/run/udev/control";
    const UEVENT_RECV_BUF_BYTES: usize = 16 * 1024;
    #[cfg(feature = "advanced-hooks")]
    const HOOK_QUEUE_CAPACITY: usize = 256;

    enum GroupMode {
        Off,
        Udev,
        Kernel,
        Auto,
    }

    fn configured_group_mode() -> GroupMode {
        match std::env::var("MESH_INIT_UEVENT_GROUP")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("off" | "none" | "disabled") => GroupMode::Off,
            Some("udev") => GroupMode::Udev,
            Some("auto") => GroupMode::Auto,
            _ => GroupMode::Kernel,
        }
    }

    fn open_netlink_group(group: u32) -> io::Result<(OwnedFd, bool)> {
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_KOBJECT_UEVENT,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a valid freshly created netlink socket descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let rcvbuf: libc::c_int = 512 * 1024;
        unsafe {
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const rcvbuf).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        let passcred: libc::c_int = 1;
        let passcred_ok = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&raw const passcred).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        };

        // Always bind with `nl_pid = 0` so the kernel assigns a unique port ID
        // and concurrent watchers or tests never collide with EADDRINUSE.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = group;

        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }

        Ok((fd, passcred_ok))
    }

    pub(super) fn open_uevent_socket() -> io::Result<(OwnedFd, u32, bool)> {
        match configured_group_mode() {
            GroupMode::Off => Err(io::Error::other("disabled by MESH_INIT_UEVENT_GROUP")),
            GroupMode::Udev => {
                let (fd, passcred_ok) = open_netlink_group(UDEV_MONITOR_UDEV)?;
                Ok((fd, UDEV_MONITOR_UDEV, passcred_ok))
            }
            GroupMode::Kernel => {
                let (fd, passcred_ok) = open_netlink_group(UDEV_MONITOR_KERNEL)?;
                Ok((fd, UDEV_MONITOR_KERNEL, passcred_ok))
            }
            GroupMode::Auto => {
                if Path::new(UDEV_CONTROL_PATH).exists() {
                    match open_netlink_group(UDEV_MONITOR_UDEV) {
                        Ok((fd, passcred_ok)) => return Ok((fd, UDEV_MONITOR_UDEV, passcred_ok)),
                        Err(error) => {
                            debug!(%error, "udev_uevent_bind_failed_falling_back_to_kernel");
                        }
                    }
                }
                let (fd, passcred_ok) = open_netlink_group(UDEV_MONITOR_KERNEL)?;
                Ok((fd, UDEV_MONITOR_KERNEL, passcred_ok))
            }
        }
    }

    fn verify_sender_trusted(
        group: u32,
        passcred_ok: bool,
        address: Option<NetlinkAddr>,
        cmsgs: impl Iterator<Item = ControlMessageOwned>,
    ) -> bool {
        let Some(addr) = address else {
            return false;
        };
        if addr.groups() == 0 {
            return false;
        }
        if group == UDEV_MONITOR_KERNEL && addr.pid() != 0 {
            return false;
        }
        if group == UDEV_MONITOR_UDEV && unsafe { libc::geteuid() } == 0 && passcred_ok {
            let mut saw_uid_zero = false;
            for cmsg in cmsgs {
                if let ControlMessageOwned::ScmCredentials(cred) = cmsg
                    && cred.uid() == 0
                {
                    saw_uid_zero = true;
                    break;
                }
            }
            if !saw_uid_zero {
                return false;
            }
        }
        true
    }

    /// Spawn the asynchronous Linux netlink uevent watcher if permitted.
    ///
    /// Fails soft by logging a warning and returning cleanly if opening, binding,
    /// or registering the netlink socket fails.
    pub(crate) fn spawn_uevent_watcher(daemon: Arc<Daemon>) {
        if matches!(configured_group_mode(), GroupMode::Off) {
            debug!("uevent_watcher_disabled");
            return;
        }

        let (fd, group, passcred_ok) = match open_uevent_socket() {
            Ok(sock) => sock,
            Err(error) => {
                warn!(%error, "uevent_watcher_unavailable_continuing");
                return;
            }
        };

        // SAFETY: `OwnedFd` keeps the valid netlink descriptor open and unchanged while owned by `AsyncFd`.
        let async_fd = match unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) } {
            Ok(afd) => afd,
            Err(error) => {
                warn!(%error, "uevent_watcher_asyncfd_failed_continuing");
                return;
            }
        };

        let source_label = if group == UDEV_MONITOR_UDEV {
            "udev"
        } else {
            "kernel"
        };
        info!(group, source = source_label, "uevent_watcher_started");

        #[cfg(feature = "advanced-hooks")]
        let hook_tx = {
            let (hook_tx, mut hook_rx) = mpsc::channel::<DeviceEvent>(HOOK_QUEUE_CAPACITY);

            let hook_daemon = daemon.clone();
            let mut hook_shutdown_rx = daemon.shutdown_tx.subscribe();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = hook_shutdown_rx.changed() => {
                            if res.is_err() || *hook_shutdown_rx.borrow() {
                                break;
                            }
                        }
                        maybe_event = hook_rx.recv() => {
                            let Some(event) = maybe_event else {
                                break;
                            };
                            if hook_daemon.hooks.has_triggers("device.event") {
                                let _ = hook_daemon
                                    .hooks
                                    .fire("device.event", &event.to_hook_fields())
                                    .await;
                            }
                        }
                    }
                }
            });
            hook_tx
        };

        let mut shutdown_rx = daemon.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut buf = vec![0u8; UEVENT_RECV_BUF_BYTES];
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let mut guard = tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = async_fd.readable() => match res {
                        Ok(guard) => guard,
                        Err(error) => {
                            warn!(%error, "uevent_watcher_poll_failed_stopping");
                            break;
                        }
                    }
                };

                let raw_fd = guard.get_inner().as_raw_fd();
                loop {
                    let mut iov = [IoSliceMut::new(&mut buf)];
                    let mut cmsg_buf = cmsg_space!(libc::ucred);
                    match recvmsg::<NetlinkAddr>(
                        raw_fd,
                        &mut iov,
                        Some(&mut cmsg_buf),
                        MsgFlags::empty(),
                    ) {
                        Ok(msg) => {
                            let n = msg.bytes;
                            let trusted = match msg.cmsgs() {
                                Ok(cmsgs) => {
                                    verify_sender_trusted(group, passcred_ok, msg.address, cmsgs)
                                }
                                Err(_) => false,
                            };
                            if !trusted || n == 0 {
                                continue;
                            }
                            if let Some(event) = parse_uevent_packet(&buf[..n]) {
                                #[cfg(feature = "advanced-hooks")]
                                {
                                    daemon.broadcast_device_event(event.clone());
                                    if daemon.hooks.has_triggers("device.event")
                                        && let Err(error) = hook_tx.try_send(event)
                                    {
                                        warn!(%error, "device_event_hook_queue_full");
                                    }
                                }
                                #[cfg(not(feature = "advanced-hooks"))]
                                daemon.broadcast_device_event(event);
                            }
                        }
                        Err(nix::errno::Errno::EAGAIN) => {
                            guard.clear_ready();
                            break;
                        }
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(nix::errno::Errno::ENOBUFS) => {
                            warn!("uevent_watcher_netlink_enobufs");
                            guard.clear_ready();
                            break;
                        }
                        Err(error) => {
                            warn!(%error, "uevent_watcher_recv_failed_stopping");
                            return;
                        }
                    }
                }
            }
            debug!("uevent_watcher_stopped");
        });
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::sync::Arc;
    use tracing::debug;

    use crate::daemon::Daemon;

    /// No-op uevent watcher stub on non-Linux platforms.
    pub(crate) fn spawn_uevent_watcher(_daemon: Arc<Daemon>) {
        debug!("uevent_watcher_unsupported_platform");
    }
}

pub(crate) use imp::spawn_uevent_watcher;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::MESH_INIT_TRIGGERS;
    #[cfg(feature = "advanced-hooks")]
    use mesh::hooks::encode_trigger_context;
    use mesh::hooks::find_trigger;

    #[test]
    fn parse_kernel_uevent_normalizes_tty_devname_and_major_minor() {
        let raw = b"add@/devices/pci0000:00/tty/ttyUSB0\0\
            ACTION=add\0\
            DEVPATH=/devices/pci0000:00/tty/ttyUSB0\0\
            SUBSYSTEM=tty\0\
            DEVNAME=ttyUSB0\0\
            MAJOR=188\0\
            MINOR=0\0";

        let ev = parse_uevent_packet(raw).expect("valid kernel uevent");
        assert_eq!(ev.source, "kernel");
        assert_eq!(ev.action, "add");
        assert_eq!(ev.subsystem, "tty");
        assert_eq!(ev.devname.as_deref(), Some("/dev/ttyUSB0"));
        assert_eq!(ev.devpath, "/devices/pci0000:00/tty/ttyUSB0");
        assert_eq!(ev.major, Some(188));
        assert_eq!(ev.minor, Some(0));
        assert!(ev.is_arrival());
        assert!(ev.matches_path("/dev/ttyUSB0"));
        assert!(!ev.matches_path("/dev/ttyUSB1"));
    }

    #[test]
    fn parse_udev_uevent_decodes_libudev_header_and_devlinks() {
        let props = b"ACTION=add\0\
            SUBSYSTEM=tty\0\
            DEVNAME=/dev/ttyUSB1\0\
            DEVPATH=/devices/platform/usb/ttyUSB1\0\
            DEVTYPE=usb-serial\0\
            DEVLINKS=/dev/serial/by-id/usb-Silicon_Labs-if00 serial/by-path/pci-0\0\
            ID_VENDOR_ID=10c4\0";

        let header_size = 40u32;
        let properties_off = 40u32;
        let properties_len = props.len() as u32;

        let mut pkt = Vec::new();
        pkt.extend_from_slice(b"libudev\0");
        pkt.extend_from_slice(&0xfeed_cafeu32.to_be_bytes());
        pkt.extend_from_slice(&header_size.to_ne_bytes());
        pkt.extend_from_slice(&properties_off.to_ne_bytes());
        pkt.extend_from_slice(&properties_len.to_ne_bytes());
        pkt.resize(40, 0);
        pkt.extend_from_slice(props);

        let ev = parse_uevent_packet(&pkt).expect("valid libudev uevent");
        assert_eq!(ev.source, "udev");
        assert_eq!(ev.action, "add");
        assert_eq!(ev.subsystem, "tty");
        assert_eq!(ev.devname.as_deref(), Some("/dev/ttyUSB1"));
        assert_eq!(ev.devtype.as_deref(), Some("usb-serial"));
        assert_eq!(
            ev.devlinks,
            vec![
                "/dev/serial/by-id/usb-Silicon_Labs-if00",
                "/dev/serial/by-path/pci-0"
            ]
        );
        assert_eq!(
            ev.properties.get("ID_VENDOR_ID").map(String::as_str),
            Some("10c4")
        );
        assert!(ev.matches_path("/dev/serial/by-id/usb-Silicon_Labs-if00"));

        // Reject bad magic
        let mut bad_magic = pkt.clone();
        bad_magic[8] = 0xde;
        assert!(parse_udev_uevent(&bad_magic).is_none());

        // Reject truncated header
        assert!(parse_udev_uevent(&pkt[..24]).is_none());

        // Reject out-of-bounds properties length
        let mut bad_len = pkt.clone();
        bad_len[20..24].copy_from_slice(&9999u32.to_ne_bytes());
        assert!(parse_udev_uevent(&bad_len).is_none());
    }

    #[test]
    fn device_event_matches_direct_devlink_and_canonical_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target_node = dir.path().join("real_tty");
        std::fs::write(&target_node, b"").unwrap();
        let symlink_node = dir.path().join("by_id_tty");
        std::os::unix::fs::symlink(&target_node, &symlink_node).unwrap();

        let ev = DeviceEvent {
            action: "add".into(),
            subsystem: "tty".into(),
            devname: Some(target_node.to_string_lossy().into_owned()),
            devpath: "/devices/virtual/tty/real_tty".into(),
            devtype: None,
            devlinks: Vec::new(),
            major: None,
            minor: None,
            properties: BTreeMap::new(),
            source: "injected".into(),
        };

        assert!(ev.matches_path(&symlink_node.to_string_lossy()));
        assert!(ev.matches_path(&target_node.to_string_lossy()));
        assert!(!ev.matches_path("/dev/does_not_exist"));
    }

    #[test]
    fn to_hook_fields_caps_large_udev_properties_within_cel_context_limit() {
        let mut properties = BTreeMap::new();
        properties.insert("ID_VENDOR_ID".into(), "10c4".into());
        properties.insert("ID_SERIAL".into(), "CP2102N_0001".into());
        for i in 0..200 {
            properties.insert(format!("Z_EXTRA_PROP_{i:03}"), "x".repeat(32));
        }

        let ev = DeviceEvent {
            action: "add".into(),
            subsystem: "tty".into(),
            devname: Some("/dev/ttyUSB0".into()),
            devpath: "/devices/usb/ttyUSB0".into(),
            devtype: Some("usb_interface".into()),
            devlinks: (0..32)
                .map(|i| format!("/dev/serial/by-id/link-{i:02}"))
                .collect(),
            major: Some(188),
            minor: Some(0),
            properties,
            source: "udev".into(),
        };

        let fields = ev.to_hook_fields();
        let props_obj = fields["properties"].as_object().unwrap();
        assert!(props_obj.len() <= MAX_HOOK_PROPERTIES);
        assert_eq!(
            props_obj.get("ID_VENDOR_ID"),
            Some(&Value::String("10c4".into()))
        );
        assert_eq!(
            props_obj.get("ID_SERIAL"),
            Some(&Value::String("CP2102N_0001".into()))
        );
        assert!(fields["devlinks"].as_array().unwrap().len() <= MAX_HOOK_DEVLINKS);

        #[cfg(feature = "advanced-hooks")]
        {
            let spec = find_trigger(MESH_INIT_TRIGGERS, "device.event").unwrap();
            let encoded = encode_trigger_context(spec, &fields).unwrap();
            assert!(
                encoded.len() <= 4096,
                "encoded context {} bytes exceeds micro-cel default 4096 limit",
                encoded.len()
            );
        }
        #[cfg(not(feature = "advanced-hooks"))]
        assert!(find_trigger(MESH_INIT_TRIGGERS, "device.event").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_uevent_socket_succeeds_or_fails_soft() {
        match imp::open_uevent_socket() {
            Ok((_fd, group, _passcred)) => {
                assert!(group == 1 || group == 2);
            }
            Err(error) => {
                // Restricted containers / permissions must produce a normal I/O error rather than panic.
                assert!(
                    error.raw_os_error().is_some(),
                    "unexpected non-OS error: {error}"
                );
            }
        }
    }
}
