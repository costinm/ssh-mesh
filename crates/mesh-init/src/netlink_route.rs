//! Built-in Linux `NETLINK_ROUTE` watcher and normalized network/namespace events.
//!
//! Subscribes asynchronously to kernel route-netlink multicast groups
//! (`RTNLGRP_LINK`, `RTNLGRP_IPV4_IFADDR`, `RTNLGRP_IPV6_IFADDR`, and
//! `RTNLGRP_NSID` when permitted), broadcasts [`NetEvent`] updates on
//! `Daemon::net_event_tx`, and dispatches configured `net.event` CEL triggers.
//! Per-group subscriptions and socket creation fail soft so `mesh-init` works
//! both as root (with full `RTNLGRP_NSID` support) and unprivileged.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const NLMSG_HDRLEN: usize = 16;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWNSID: u16 = 88;
const RTM_DELNSID: u16 = 89;

const NLA_TYPE_MASK: u16 = 0x3fff;

const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_INFO_KIND: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;

const NETNSA_NSID: u16 = 1;

const IFF_UP: u32 = 0x1;
const AF_INET_U8: u8 = 2;
const AF_INET6_U8: u8 = 10;

fn default_injected_source() -> String {
    "injected".to_owned()
}

/// Normalized network link, address, netns ID, or `register_namespace` event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetEvent {
    /// Action (`"new_link"`, `"del_link"`, `"new_addr"`, `"del_addr"`,
    /// `"new_nsid"`, `"del_nsid"`, `"register_netns"`, `"register_userns"`).
    pub action: String,
    /// Category (`"link"`, `"addr"`, `"nsid"`, `"namespace"`).
    pub kind: String,
    /// Network interface name (for example `"tap0"`, `"veth0"`, `"eth0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifname: Option<String>,
    /// Interface index (`ifi_index` / `ifa_index`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    /// Interface kind from `IFLA_LINKINFO -> IFLA_INFO_KIND` (`"tun"`, `"veth"`, `"bridge"`, `"wireguard"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_kind: Option<String>,
    /// Whether `IFF_UP` is set on the interface (for link events).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up: Option<bool>,
    /// CIDR address string (for example `"10.5.0.2/24"` or `"fd00::1/64"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Address family (`"inet"` or `"inet6"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// Kernel network namespace ID (`NETNSA_NSID` or `IFLA_LINK_NETNSID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsid: Option<i32>,
    /// Managed service name (for `register_namespace`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Target PID (for `register_namespace`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Namespace path (for example `"/proc/1234/ns/net"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns: Option<String>,
    /// Event origin (`"rtnetlink"`, `"register_namespace"`, or `"injected"`).
    #[serde(default = "default_injected_source")]
    pub source: String,
}

impl NetEvent {
    /// Construct a `NetEvent` for a `register_namespace` control RPC call.
    pub fn from_registered_namespace(
        service: &str,
        kind: crate::protocol::NamespaceKind,
        pid: u32,
    ) -> Self {
        let (action, ns_file) = match kind {
            crate::protocol::NamespaceKind::Net => ("register_netns", "net"),
            crate::protocol::NamespaceKind::User => ("register_userns", "user"),
        };
        Self {
            action: action.to_owned(),
            kind: "namespace".to_owned(),
            ifname: None,
            ifindex: None,
            link_kind: None,
            up: None,
            address: None,
            family: None,
            nsid: None,
            service: Some(service.to_owned()),
            pid: Some(pid),
            netns: Some(format!("/proc/{pid}/ns/{ns_file}")),
            source: "register_namespace".to_owned(),
        }
    }

    /// Parse a structured external `net.event` payload injected over the control socket.
    pub fn from_injected(data: &Value, source: &str) -> std::result::Result<Self, String> {
        let obj = data
            .as_object()
            .ok_or_else(|| "net event data must be a JSON object".to_owned())?;
        let action = obj
            .get("action")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "net event requires non-empty `action`".to_owned())?
            .to_owned();
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| infer_kind_from_action(&action).to_owned());

        let get_str = |k: &str| {
            obj.get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        };
        let get_u32 = |k: &str| {
            obj.get(k)
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
        };
        let get_i32 = |k: &str| {
            obj.get(k)
                .and_then(Value::as_i64)
                .and_then(|n| i32::try_from(n).ok())
        };

        let resolved_source = if source.trim().is_empty() || source == "external" {
            default_injected_source()
        } else {
            source.to_owned()
        };

        Ok(Self {
            action,
            kind,
            ifname: get_str("ifname"),
            ifindex: get_u32("ifindex"),
            link_kind: get_str("link_kind"),
            up: obj.get("up").and_then(Value::as_bool),
            address: get_str("address"),
            family: get_str("family"),
            nsid: get_i32("nsid"),
            service: get_str("service"),
            pid: get_u32("pid"),
            netns: get_str("netns"),
            source: resolved_source,
        })
    }

    /// Project this event into the `net.event` CEL trigger context map.
    pub fn to_hook_fields(&self) -> BTreeMap<String, Value> {
        let mut fields = BTreeMap::new();
        fields.insert("action".into(), Value::String(self.action.clone()));
        fields.insert("kind".into(), Value::String(self.kind.clone()));
        fields.insert(
            "ifname".into(),
            self.ifname
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.clone())),
        );
        fields.insert(
            "ifindex".into(),
            self.ifindex.map_or(Value::Null, Value::from),
        );
        fields.insert(
            "link_kind".into(),
            self.link_kind
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.clone())),
        );
        fields.insert("up".into(), self.up.map_or(Value::Null, Value::Bool));
        fields.insert(
            "address".into(),
            self.address
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.clone())),
        );
        fields.insert(
            "family".into(),
            self.family
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.clone())),
        );
        fields.insert("nsid".into(), self.nsid.map_or(Value::Null, Value::from));
        fields.insert(
            "service".into(),
            self.service
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.clone())),
        );
        fields.insert("pid".into(), self.pid.map_or(Value::Null, Value::from));
        fields.insert(
            "netns".into(),
            self.netns
                .as_ref()
                .map_or(Value::Null, |s| Value::String(s.clone())),
        );
        fields.insert("source".into(), Value::String(self.source.clone()));
        fields
    }
}

fn infer_kind_from_action(action: &str) -> &'static str {
    if action.contains("link") {
        "link"
    } else if action.contains("addr") {
        "addr"
    } else if action.contains("nsid") {
        "nsid"
    } else {
        "namespace"
    }
}

fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

fn parse_cstr(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = std::str::from_utf8(&bytes[..end]).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

struct NlattrIter<'a> {
    buf: &'a [u8],
}

impl<'a> Iterator for NlattrIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([self.buf[0], self.buf[1]]) as usize;
        let attr_type = u16::from_ne_bytes([self.buf[2], self.buf[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > self.buf.len() {
            self.buf = &[];
            return None;
        }
        let payload = &self.buf[4..len];
        let step = nlmsg_align(len);
        if step >= self.buf.len() {
            self.buf = &[];
        } else {
            self.buf = &self.buf[step..];
        }
        Some((attr_type, payload))
    }
}

fn parse_linkinfo_kind(nested: &[u8]) -> Option<String> {
    for (attr_type, payload) in (NlattrIter { buf: nested }) {
        if attr_type == IFLA_INFO_KIND {
            return parse_cstr(payload);
        }
    }
    None
}

fn parse_link_msg(action: &str, payload: &[u8]) -> Option<NetEvent> {
    // struct ifinfomsg is 16 bytes.
    if payload.len() < 16 {
        return None;
    }
    let ifindex_raw = i32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ifindex = u32::try_from(ifindex_raw).ok();
    let flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);

    let mut ifname = None;
    let mut link_kind = None;
    let mut nsid = None;

    for (attr_type, attr_val) in (NlattrIter {
        buf: &payload[16..],
    }) {
        match attr_type {
            IFLA_IFNAME => ifname = parse_cstr(attr_val),
            IFLA_LINKINFO => link_kind = parse_linkinfo_kind(attr_val),
            IFLA_LINK_NETNSID if attr_val.len() >= 4 => {
                let id = i32::from_ne_bytes([attr_val[0], attr_val[1], attr_val[2], attr_val[3]]);
                if id >= 0 {
                    nsid = Some(id);
                }
            }
            _ => {}
        }
    }

    Some(NetEvent {
        action: action.to_owned(),
        kind: "link".to_owned(),
        ifname,
        ifindex,
        link_kind,
        up: Some((flags & IFF_UP) != 0),
        address: None,
        family: None,
        nsid,
        service: None,
        pid: None,
        netns: None,
        source: "rtnetlink".to_owned(),
    })
}

fn format_ip_attr(family: u8, bytes: &[u8], prefixlen: u8) -> Option<String> {
    match family {
        AF_INET_U8 if bytes.len() >= 4 => {
            let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
            Some(format!("{ip}/{prefixlen}"))
        }
        AF_INET6_U8 if bytes.len() >= 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[..16]);
            let ip = Ipv6Addr::from(octets);
            Some(format!("{ip}/{prefixlen}"))
        }
        _ => None,
    }
}

fn parse_addr_msg(action: &str, payload: &[u8]) -> Option<NetEvent> {
    // struct ifaddrmsg is 8 bytes.
    if payload.len() < 8 {
        return None;
    }
    let family_u8 = payload[0];
    let prefixlen = payload[1];
    let ifindex = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let family = match family_u8 {
        AF_INET_U8 => Some("inet".to_owned()),
        AF_INET6_U8 => Some("inet6".to_owned()),
        _ => None,
    };

    let mut addr_local = None;
    let mut addr_peer = None;
    let mut ifname = None;

    for (attr_type, attr_val) in (NlattrIter { buf: &payload[8..] }) {
        match attr_type {
            IFA_LOCAL => addr_local = format_ip_attr(family_u8, attr_val, prefixlen),
            IFA_ADDRESS => addr_peer = format_ip_attr(family_u8, attr_val, prefixlen),
            IFA_LABEL => ifname = parse_cstr(attr_val),
            _ => {}
        }
    }

    if ifname.is_none() {
        ifname = imp::resolve_ifname(ifindex);
    }

    Some(NetEvent {
        action: action.to_owned(),
        kind: "addr".to_owned(),
        ifname,
        ifindex: Some(ifindex),
        link_kind: None,
        up: None,
        address: addr_local.or(addr_peer),
        family,
        nsid: None,
        service: None,
        pid: None,
        netns: None,
        source: "rtnetlink".to_owned(),
    })
}

fn parse_nsid_msg(action: &str, payload: &[u8]) -> Option<NetEvent> {
    // struct rtgenmsg is 1 byte, aligned to 4 bytes before nlattr entries.
    if payload.len() < 4 {
        return None;
    }
    let mut nsid = None;
    for (attr_type, attr_val) in (NlattrIter { buf: &payload[4..] }) {
        if attr_type == NETNSA_NSID && attr_val.len() >= 4 {
            nsid = Some(i32::from_ne_bytes([
                attr_val[0],
                attr_val[1],
                attr_val[2],
                attr_val[3],
            ]));
        }
    }
    let nsid = nsid?;
    Some(NetEvent {
        action: action.to_owned(),
        kind: "nsid".to_owned(),
        ifname: None,
        ifindex: None,
        link_kind: None,
        up: None,
        address: None,
        family: None,
        nsid: Some(nsid),
        service: None,
        pid: None,
        netns: None,
        source: "rtnetlink".to_owned(),
    })
}

/// Parse one or more concatenated `NETLINK_ROUTE` messages in a raw netlink datagram.
pub fn parse_rtnetlink_datagram(mut buf: &[u8]) -> Vec<NetEvent> {
    let mut events = Vec::new();
    while buf.len() >= NLMSG_HDRLEN {
        let nlmsg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > buf.len() {
            break;
        }
        let payload = &buf[NLMSG_HDRLEN..nlmsg_len];
        let parsed = match nlmsg_type {
            RTM_NEWLINK => parse_link_msg("new_link", payload),
            RTM_DELLINK => parse_link_msg("del_link", payload),
            RTM_NEWADDR => parse_addr_msg("new_addr", payload),
            RTM_DELADDR => parse_addr_msg("del_addr", payload),
            RTM_NEWNSID => parse_nsid_msg("new_nsid", payload),
            RTM_DELNSID => parse_nsid_msg("del_nsid", payload),
            _ => None,
        };
        if let Some(ev) = parsed {
            events.push(ev);
        }
        let step = nlmsg_align(nlmsg_len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    events
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::CStr;
    use std::io::{self, IoSliceMut};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::Arc;

    use nix::sys::socket::{MsgFlags, NetlinkAddr, recvmsg};
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    #[cfg(feature = "advanced-hooks")]
    use tokio::sync::mpsc;
    use tracing::{debug, info, warn};

    #[cfg(feature = "advanced-hooks")]
    use super::NetEvent;
    use super::parse_rtnetlink_datagram;
    use crate::daemon::Daemon;

    const SOL_NETLINK: libc::c_int = 270;
    const NETLINK_ADD_MEMBERSHIP: libc::c_int = 1;

    const RTNLGRP_LINK: libc::c_uint = 1;
    const RTNLGRP_IPV4_IFADDR: libc::c_uint = 5;
    const RTNLGRP_IPV6_IFADDR: libc::c_uint = 9;
    const RTNLGRP_NSID: libc::c_uint = 30;

    const RTNETLINK_RECV_BUF_BYTES: usize = 32 * 1024;
    #[cfg(feature = "advanced-hooks")]
    const HOOK_QUEUE_CAPACITY: usize = 256;

    pub(super) fn resolve_ifname(ifindex: u32) -> Option<String> {
        let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
        let ptr = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr()) };
        if ptr.is_null() {
            return None;
        }
        // SAFETY: `if_indextoname` NUL-terminates `buf` on success.
        let name = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_str()
            .ok()?
            .trim();
        if name.is_empty() {
            None
        } else {
            Some(name.to_owned())
        }
    }

    fn is_disabled_by_env() -> bool {
        matches!(
            std::env::var("MESH_INIT_RTNETLINK")
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref(),
            Some("off" | "none" | "disabled")
        )
    }

    pub(super) fn open_rtnetlink_socket() -> io::Result<(OwnedFd, Vec<&'static str>)> {
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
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

        // Bind with `nl_pid = 0` and `nl_groups = 0`; subscribe per group below so
        // privileged groups like RTNLGRP_NSID fail soft without blocking unprivileged groups.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0;
        addr.nl_groups = 0;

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

        let candidates = [
            ("link", RTNLGRP_LINK),
            ("ipv4_ifaddr", RTNLGRP_IPV4_IFADDR),
            ("ipv6_ifaddr", RTNLGRP_IPV6_IFADDR),
            ("nsid", RTNLGRP_NSID),
        ];
        let mut subscribed = Vec::new();
        let mut last_err = None;
        for (label, grp) in candidates {
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    SOL_NETLINK,
                    NETLINK_ADD_MEMBERSHIP,
                    (&raw const grp).cast(),
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                subscribed.push(label);
            } else {
                let error = io::Error::last_os_error();
                debug!(group = label, %error, "rtnetlink_group_unavailable");
                last_err = Some(error);
            }
        }

        if subscribed.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "no rtnetlink groups available",
                )
            }));
        }

        Ok((fd, subscribed))
    }

    /// Spawn the asynchronous Linux `NETLINK_ROUTE` watcher if permitted.
    ///
    /// Fails soft if netlink or all requested multicast groups are unavailable.
    pub(crate) fn spawn_rtnetlink_watcher(daemon: Arc<Daemon>) {
        if is_disabled_by_env() {
            debug!("rtnetlink_watcher_disabled");
            return;
        }

        let (fd, groups) = match open_rtnetlink_socket() {
            Ok(sock) => sock,
            Err(error) => {
                warn!(%error, "rtnetlink_watcher_unavailable_continuing");
                return;
            }
        };

        // SAFETY: `OwnedFd` keeps the valid netlink descriptor open and unchanged while owned by `AsyncFd`.
        let async_fd = match unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) } {
            Ok(afd) => afd,
            Err(error) => {
                warn!(%error, "rtnetlink_watcher_asyncfd_failed_continuing");
                return;
            }
        };

        info!(?groups, "rtnetlink_watcher_started");

        #[cfg(feature = "advanced-hooks")]
        let hook_tx = {
            let (hook_tx, mut hook_rx) = mpsc::channel::<NetEvent>(HOOK_QUEUE_CAPACITY);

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
                            if hook_daemon.hooks.has_triggers("net.event") {
                                let _ = hook_daemon
                                    .hooks
                                    .fire("net.event", &event.to_hook_fields())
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
            let mut buf = vec![0u8; RTNETLINK_RECV_BUF_BYTES];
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
                            warn!(%error, "rtnetlink_watcher_poll_failed_stopping");
                            break;
                        }
                    }
                };

                let raw_fd = guard.get_inner().as_raw_fd();
                loop {
                    let mut iov = [IoSliceMut::new(&mut buf)];
                    match recvmsg::<NetlinkAddr>(raw_fd, &mut iov, None, MsgFlags::empty()) {
                        Ok(msg) => {
                            let n = msg.bytes;
                            let from_kernel = msg
                                .address
                                .is_some_and(|addr| addr.pid() == 0 && addr.groups() != 0);
                            if !from_kernel || n == 0 {
                                continue;
                            }
                            for event in parse_rtnetlink_datagram(&buf[..n]) {
                                #[cfg(feature = "advanced-hooks")]
                                {
                                    daemon.broadcast_net_event(event.clone());
                                    if daemon.hooks.has_triggers("net.event")
                                        && let Err(error) = hook_tx.try_send(event)
                                    {
                                        warn!(%error, "net_event_hook_queue_full");
                                    }
                                }
                                #[cfg(not(feature = "advanced-hooks"))]
                                daemon.broadcast_net_event(event);
                            }
                        }
                        Err(nix::errno::Errno::EAGAIN) => {
                            guard.clear_ready();
                            break;
                        }
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(nix::errno::Errno::ENOBUFS) => {
                            warn!("rtnetlink_watcher_netlink_enobufs");
                            guard.clear_ready();
                            break;
                        }
                        Err(error) => {
                            warn!(%error, "rtnetlink_watcher_recv_failed_stopping");
                            return;
                        }
                    }
                }
            }
            debug!("rtnetlink_watcher_stopped");
        });
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::sync::Arc;
    use tracing::debug;

    use crate::daemon::Daemon;

    pub(super) fn resolve_ifname(_ifindex: u32) -> Option<String> {
        None
    }

    pub(crate) fn spawn_rtnetlink_watcher(_daemon: Arc<Daemon>) {
        debug!("rtnetlink_watcher_unsupported_platform");
    }
}

pub(crate) use imp::spawn_rtnetlink_watcher;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hooks::MESH_INIT_TRIGGERS;
    #[cfg(feature = "advanced-hooks")]
    use mesh::hooks::encode_trigger_context;
    use mesh::hooks::find_trigger;

    fn push_nlattr(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&attr_type.to_ne_bytes());
        out.extend_from_slice(payload);
        let pad = nlmsg_align(len as usize) - len as usize;
        out.resize(out.len() + pad, 0);
    }

    fn build_nlmsg(msg_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = (NLMSG_HDRLEN + payload.len()) as u32;
        let mut msg = Vec::new();
        msg.extend_from_slice(&len.to_ne_bytes());
        msg.extend_from_slice(&msg_type.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(payload);
        let pad = nlmsg_align(msg.len()) - msg.len();
        msg.resize(msg.len() + pad, 0);
        msg
    }

    #[test]
    fn parse_rtm_newlink_with_kind_and_netnsid() {
        let mut payload = vec![0u8; 16];
        payload[4..8].copy_from_slice(&7i32.to_ne_bytes()); // ifi_index = 7
        payload[8..12].copy_from_slice(&IFF_UP.to_ne_bytes()); // IFF_UP

        push_nlattr(&mut payload, IFLA_IFNAME, b"tap-vm0\0");
        let mut linkinfo = Vec::new();
        push_nlattr(&mut linkinfo, IFLA_INFO_KIND, b"tun\0");
        push_nlattr(&mut payload, IFLA_LINKINFO | 0x8000, &linkinfo);
        push_nlattr(&mut payload, IFLA_LINK_NETNSID, &3i32.to_ne_bytes());

        let pkt = build_nlmsg(RTM_NEWLINK, &payload);
        let events = parse_rtnetlink_datagram(&pkt);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.action, "new_link");
        assert_eq!(ev.kind, "link");
        assert_eq!(ev.ifname.as_deref(), Some("tap-vm0"));
        assert_eq!(ev.ifindex, Some(7));
        assert_eq!(ev.link_kind.as_deref(), Some("tun"));
        assert_eq!(ev.up, Some(true));
        assert_eq!(ev.nsid, Some(3));
        assert_eq!(ev.source, "rtnetlink");

        #[cfg(feature = "advanced-hooks")]
        {
            let spec = find_trigger(MESH_INIT_TRIGGERS, "net.event").unwrap();
            let encoded = encode_trigger_context(spec, &ev.to_hook_fields()).unwrap();
            assert!(encoded.len() < 512);
        }
        #[cfg(not(feature = "advanced-hooks"))]
        assert!(find_trigger(MESH_INIT_TRIGGERS, "net.event").is_none());
    }

    #[test]
    fn parse_rtm_newaddr_and_newnsid_concatenated() {
        // 1. RTM_NEWADDR IPv6
        let mut addr_payload = vec![0u8; 8];
        addr_payload[0] = AF_INET6_U8;
        addr_payload[1] = 64;
        addr_payload[4..8].copy_from_slice(&4u32.to_ne_bytes());
        let ip6 = Ipv6Addr::new(0xfd00, 0, 0, 1, 0, 0, 0, 2);
        push_nlattr(&mut addr_payload, IFA_ADDRESS, &ip6.octets());
        push_nlattr(&mut addr_payload, IFA_LABEL, b"mesh0\0");

        // 2. RTM_NEWNSID
        let mut nsid_payload = vec![0u8; 4]; // rtgenmsg padded to 4 bytes
        push_nlattr(&mut nsid_payload, NETNSA_NSID, &12i32.to_ne_bytes());

        let mut pkt = build_nlmsg(RTM_NEWADDR, &addr_payload);
        pkt.extend_from_slice(&build_nlmsg(RTM_NEWNSID, &nsid_payload));

        let events = parse_rtnetlink_datagram(&pkt);
        assert_eq!(events.len(), 2);

        assert_eq!(events[0].action, "new_addr");
        assert_eq!(events[0].kind, "addr");
        assert_eq!(events[0].ifname.as_deref(), Some("mesh0"));
        assert_eq!(events[0].family.as_deref(), Some("inet6"));
        assert_eq!(events[0].address.as_deref(), Some("fd00:0:0:1::2/64"));

        assert_eq!(events[1].action, "new_nsid");
        assert_eq!(events[1].kind, "nsid");
        assert_eq!(events[1].nsid, Some(12));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_rtnetlink_socket_succeeds_or_fails_soft() {
        match imp::open_rtnetlink_socket() {
            Ok((_fd, groups)) => {
                assert!(!groups.is_empty());
            }
            Err(error) => {
                assert!(
                    error.raw_os_error().is_some(),
                    "unexpected non-OS error: {error}"
                );
            }
        }
    }
}
