//! QUIC-over-UDP listener (`quic-link`/`quic-mux` and raw `0x444d_0002` datagram
//! transport), outbound QUIC routing, and UDP socket activation for `ssh-mesh`.

use std::collections::HashSet;
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::Value;
use tracing::{debug, error, info, warn};

use crate::MeshNode;
use mesh::{
    client::{MeshClient, MeshStream, MeshTarget},
    route::Route,
    server::{activated_listener_fds, activated_listener_names},
};
use quic_link::AssocCryptoConfig;
use quic_link::mux::{QuicUdpClient, QuicUdpListener};

/// Version word for `0x444d_0002` tagged-CBOR long-header datagrams.
///
/// Kept intentionally (encryption planned separately) because on ESP32 these direct datagrams
/// have lower overhead and are simpler than QUIC datagrams inside a framed QUIC payload.
pub const VERSION_CBOR_DGRAM: u32 = 0x444d_0002;

static TAKEN_UDP_FDS: OnceLock<Mutex<HashSet<i32>>> = OnceLock::new();

fn taken_udp_fds() -> &'static Mutex<HashSet<i32>> {
    TAKEN_UDP_FDS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn mark_udp_fd_taken(fd: i32) {
    if let Ok(mut taken) = taken_udp_fds().lock() {
        taken.insert(fd);
    }
}

fn set_cloexec(fd: i32) {
    // SAFETY: fd is a valid open descriptor; F_GETFD/F_SETFD cannot cause UB on valid fds.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
        // SAFETY: as above.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    }
}

fn is_udp_socket_fd(fd: i32) -> std::io::Result<bool> {
    let mut socket_type: libc::c_int = 0;
    let mut socket_type_len = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    // SAFETY: socket_type points to writable storage of socket_type_len bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut libc::c_int).cast(),
            &mut socket_type_len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if socket_type != libc::SOCK_DGRAM {
        return Ok(false);
    }
    // SAFETY: sockaddr_storage is POD zero-initialized before getsockname populates it.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut addr_len = std::mem::size_of_val(&addr) as libc::socklen_t;
    // SAFETY: addr points to writable storage of addr_len bytes.
    let rc = unsafe {
        libc::getsockname(
            fd,
            (&mut addr as *mut libc::sockaddr_storage).cast(),
            &mut addr_len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let family = addr.ss_family as libc::c_int;
    Ok(family == libc::AF_INET || family == libc::AF_INET6)
}

fn adopt_activated_udp_fd(fd: i32, name: Option<&str>) -> Result<std::net::UdpSocket> {
    mark_udp_fd_taken(fd);
    match name {
        Some(name) => info!("Using activated UDP socket FD {} ({})", fd, name),
        None => info!("Using activated UDP socket FD {}", fd),
    }
    // SAFETY: caller verified via is_udp_socket_fd that fd is an open AF_INET/AF_INET6 SOCK_DGRAM socket.
    let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
    socket.set_nonblocking(true)?;
    set_cloexec(socket.as_raw_fd());
    Ok(socket)
}

/// Take the first activated UDP datagram socket from `LISTEN_FDS`, if present.
pub fn take_activated_udp_socket() -> Result<Option<std::net::UdpSocket>> {
    let fds = activated_listener_fds().map_err(|e| anyhow::anyhow!("{e}"))?;
    for fd in fds {
        if taken_udp_fds()
            .lock()
            .map(|taken| taken.contains(&fd))
            .unwrap_or(false)
        {
            continue;
        }
        match is_udp_socket_fd(fd) {
            Ok(true) => return Ok(Some(adopt_activated_udp_fd(fd, None)?)),
            Ok(false) => debug!(fd, "skipping non-UDP activated fd"),
            Err(e) => debug!(fd, error = %e, "skipping unusable activated fd"),
        }
    }
    Ok(None)
}

/// Take an activated UDP datagram socket matching `name` in `LISTEN_FDNAMES`.
pub fn take_activated_udp_socket_by_name(name: &str) -> Result<Option<std::net::UdpSocket>> {
    let names = activated_listener_names();
    if names.is_empty() {
        return Ok(None);
    }
    let fds = activated_listener_fds().map_err(|e| anyhow::anyhow!("{e}"))?;
    for (idx, fd_name) in names.iter().enumerate() {
        if fd_name != name {
            continue;
        }
        let Some(&fd) = fds.get(idx) else {
            continue;
        };
        if taken_udp_fds()
            .lock()
            .map(|taken| taken.contains(&fd))
            .unwrap_or(false)
        {
            continue;
        }
        match is_udp_socket_fd(fd) {
            Ok(true) => return Ok(Some(adopt_activated_udp_fd(fd, Some(name))?)),
            Ok(false) => debug!(fd, name, "skipping non-UDP named activated fd"),
            Err(e) => debug!(fd, name, error = %e, "skipping unusable named activated fd"),
        }
    }
    Ok(None)
}

/// Extract a QUIC-over-UDP destination (`quic://...` or `udp://...`) from a `to` value.
pub fn quic_destination(to: &Value) -> Option<String> {
    let raw = to.as_str()?.trim();
    let rest = raw
        .strip_prefix("quic://")
        .or_else(|| raw.strip_prefix("udp://"))?;
    if rest.is_empty() || rest.starts_with('/') {
        return None;
    }
    Some(rest.to_owned())
}

/// Route `quic://` and `udp://` destinations to [`QuicUdpRouteClient`].
pub struct QuicUdpRoute;

impl Route for QuicUdpRoute {
    fn accepts(&self, to: &Value) -> bool {
        quic_destination(to).is_some()
    }

    fn client(&self) -> Arc<dyn MeshClient> {
        Arc::new(QuicUdpRouteClient)
    }
}

/// [`MeshClient`] opening `quic-mux` over `quic-link` UDP streams to a target
/// addressed as `quic://...` or `udp://...` (or bare `host:port`).
pub struct QuicUdpRouteClient;

#[async_trait]
impl MeshClient for QuicUdpRouteClient {
    async fn open_stream(&self, target: &MeshTarget) -> Result<Box<dyn MeshStream>> {
        let raw = target.path.clone().unwrap_or_else(|| target.node.clone());
        let addr = quic_destination(&Value::String(raw.clone())).unwrap_or(raw);
        let (client, _acceptor) = QuicUdpClient::connect(&addr)
            .await
            .with_context(|| format!("connect QUIC UDP peer {addr:?}"))?;
        let stream = client
            .open_owned_stream()
            .await
            .with_context(|| format!("open QUIC mux stream to {addr:?}"))?;
        Ok(Box::new(stream))
    }
}

pub(crate) async fn send_cbor_datagram_bytes(addr: &str, wire: &[u8]) -> Result<()> {
    quic_link::send_version_datagram(addr, VERSION_CBOR_DGRAM, wire)
        .await
        .with_context(|| format!("send CBOR datagram to {addr:?}"))
}

pub(crate) async fn exchange_cbor_datagram_bytes<F>(
    addr: &str,
    wire: &[u8],
    timeout: Duration,
    accept: F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> bool,
{
    quic_link::exchange_version_datagram(addr, VERSION_CBOR_DGRAM, wire, timeout, accept)
        .await
        .with_context(|| format!("exchange CBOR datagram with {addr:?}"))?;
    Ok(())
}

pub(crate) async fn connect_quic_udp(
    addr: &str,
    crypto: Option<AssocCryptoConfig>,
) -> Result<(QuicUdpClient, quic_link::mux::TokioMuxAcceptor)> {
    match crypto {
        Some(cfg) => QuicUdpClient::connect_encrypted(addr, cfg)
            .await
            .with_context(|| format!("connect authenticated QUIC UDP {addr}")),
        None => QuicUdpClient::connect(addr)
            .await
            .with_context(|| format!("connect QUIC UDP {addr}")),
    }
}

pub(crate) async fn connect_quic_circuit(
    spec: &str,
    crypto: Option<AssocCryptoConfig>,
) -> Result<(quic_link::QuicCircuitClient, quic_link::mux::TokioMuxAcceptor)> {
    match crypto {
        Some(cfg) => quic_link::QuicCircuitClient::connect_encrypted(spec, cfg)
            .await
            .with_context(|| format!("connect authenticated QUIC circuit {spec}")),
        None => quic_link::QuicCircuitClient::connect(spec)
            .await
            .with_context(|| format!("connect QUIC circuit {spec}")),
    }
}

async fn serve_qmux_connection<S>(
    node: MeshNode,
    transport_stream: S,
    peer: String,
    ingress: crate::router::Ingress,
    local: bool,
    caller: Option<mesh::auth::PeerIdentity>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin + 'static,
{
    let handler = Arc::new(
        crate::gateway::GatewayHandler::new(node.clone())
            .with_caller(caller)
            .with_ingress(ingress, local),
    );
    let (mux, mut acceptor) =
        quic_mux::TokioMux::server(transport_stream, quic_mux::TokioMuxConfig::default());
    while let Some(mux_stream) = acceptor.accept().await {
        let stream_node = node.clone();
        let stream_handler = handler.clone();
        let peer_label = peer.clone();
        tokio::spawn(async move {
            if let Err(error) =
                crate::gateway::serve_node_mux_stream(stream_node, stream_handler, mux_stream).await
            {
                warn!(%error, peer = %peer_label, "qmux_stream_session_failed");
            }
        });
    }
    drop(mux);
}

/// Accept `quic-mux` connections over TCP and dispatch streams via the gateway adapter.
pub async fn serve_qmux_tcp_listener(
    node: MeshNode,
    listener: tokio::net::TcpListener,
) -> Result<()> {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let node = node.clone();
                tokio::spawn(serve_qmux_connection(
                    node,
                    stream,
                    peer.to_string(),
                    crate::router::Ingress::Quic,
                    false,
                    None,
                ));
            }
            Err(error) => {
                warn!(%error, "qmux_tcp_accept_failed");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// Spawn [`serve_qmux_tcp_listener`] on the current Tokio runtime.
pub fn spawn_qmux_tcp_listener(
    node: MeshNode,
    listener: tokio::net::TcpListener,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(error) = serve_qmux_tcp_listener(node, listener).await {
            warn!(%error, "qmux_tcp_listener_stopped");
        }
    })
}

/// Accept `quic-mux` connections over AF_UNIX and dispatch streams via the gateway adapter.
pub async fn serve_qmux_uds_listener(
    node: MeshNode,
    listener: tokio::net::UnixListener,
) -> Result<()> {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let peer_label = peer
                    .as_pathname()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "uds".to_owned());
                let caller = stream.peer_cred().ok().map(|cred| mesh::auth::PeerIdentity {
                    id: Some(format!("local-uid:{}", cred.uid())),
                    uid: Some(cred.uid()),
                    ..Default::default()
                });
                let node = node.clone();
                tokio::spawn(serve_qmux_connection(
                    node,
                    stream,
                    peer_label,
                    crate::router::Ingress::Uds,
                    true,
                    caller,
                ));
            }
            Err(error) => {
                warn!(%error, "qmux_uds_accept_failed");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// Spawn [`serve_qmux_uds_listener`] on the current Tokio runtime.
pub fn spawn_qmux_uds_listener(
    node: MeshNode,
    listener: tokio::net::UnixListener,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(error) = serve_qmux_uds_listener(node, listener).await {
            warn!(%error, "qmux_uds_listener_stopped");
        }
    })
}

/// Run the QUIC-over-UDP listener until cancelled or an unrecoverable error occurs.
pub async fn serve_quic_listener(node: MeshNode, listener: QuicUdpListener) -> Result<()> {
    match listener.local_addr() {
        Ok(addr) => info!("ssh-mesh QUIC UDP listener listening on {addr}"),
        Err(err) => warn!("ssh-mesh QUIC UDP listener local_addr unavailable: {err}"),
    }
    let listener = listener.with_crypto(node.peers.identity().server_crypto());
    let handler = Arc::new(
        crate::gateway::GatewayHandler::new(node)
            .with_ingress(crate::router::Ingress::Quic, false),
    );
    crate::gateway::serve_records_listener(listener, handler).await
}

/// Spawn [`serve_quic_listener`] in the background and log any terminal error.
pub fn spawn_quic_listener(
    node: MeshNode,
    listener: QuicUdpListener,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(err) = serve_quic_listener(node, listener).await {
            error!("QUIC UDP listener failed: {err:#}");
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{call_cbor_datagram, call_quic_stream, serve_records_listener};
    use crate::mesh_rest::{MeshService, MeshServiceBackend, MeshServiceEncoding};
    use mesh::rpc::RpcEncoding;
    use mesh::tagged::{NameOrTag, TaggedRecord};
    use mesh::wire::{TaggedRecordHandler, response_ok};
    use serde_json::json;

    struct DirectEcho;

    #[async_trait]
    impl TaggedRecordHandler for DirectEcho {
        async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
            Ok(Some(response_ok(
                record.id.unwrap_or_else(|| json!(0)),
                json!({
                    "component": record.component.text(),
                    "method": record.method.text(),
                    "echo": record.env.get(&NameOrTag::Name("msg".to_owned())).cloned().unwrap_or(Value::Null),
                }),
            )))
        }
    }

    #[test]
    fn is_udp_socket_fd_recognizes_udp_and_rejects_tcp() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind UDP socket");
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind TCP socket");
        assert!(is_udp_socket_fd(udp.as_raw_fd()).unwrap());
        assert!(!is_udp_socket_fd(tcp.as_raw_fd()).unwrap());
    }

    #[tokio::test]
    async fn quic_listener_dispatches_local_services_and_forwards_remote_records() {
        let dir = tempfile::tempdir().unwrap();
        let node = MeshNode::new(Some(dir.path().to_path_buf()), None);
        node.mesh_services.register(
            "echo",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(DirectEcho)),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "echo".to_owned(),
            },
        );

        let listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server_task = spawn_quic_listener(node.clone(), listener);

        // Local direct dispatch over quic-mux/UDP stream
        let reply = call_quic_stream(
            &addr,
            &TaggedRecord {
                component: NameOrTag::Name("echo".to_owned()),
                method: NameOrTag::Name("ping".to_owned()),
                id: Some(json!(1)),
                env: [(NameOrTag::Name("msg".to_owned()), json!("hello"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            None,
            &RpcEncoding::TaggedCbor,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            reply.result,
            Some(json!({"component": "echo", "method": "ping", "echo": "hello"}))
        );

        // Second peer for forwarding (`to = quic://<peer_addr>`) via 0x444d_0002 CBOR datagram
        let peer_listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer_addr = peer_listener.local_addr().unwrap().to_string();
        let peer_task = tokio::spawn(serve_records_listener(peer_listener, Arc::new(DirectEcho)));

        let forwarded_reply = call_cbor_datagram(
            &addr,
            &TaggedRecord {
                component: NameOrTag::Name("echo".to_owned()),
                method: NameOrTag::Name("hop".to_owned()),
                id: Some(json!(2)),
                to: Some(json!(format!("quic://{peer_addr}"))),
                env: [(NameOrTag::Name("msg".to_owned()), json!("relayed"))]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            forwarded_reply.result,
            Some(json!({"component": "echo", "method": "hop", "echo": "relayed"}))
        );

        server_task.abort();
        peer_task.abort();
    }

    #[tokio::test]
    async fn qmux_tcp_and_uds_listeners_serve_rpc_and_gateway_forwards() {
        let dir = tempfile::tempdir().unwrap();
        let node = MeshNode::new(Some(dir.path().to_path_buf()), None);
        node.mesh_services.register(
            "echo",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(DirectEcho)),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "echo".to_owned(),
            },
        );

        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let tcp_task = spawn_qmux_tcp_listener(node.clone(), tcp_listener);

        let uds_path = dir.path().join("peer.mux.sock");
        let uds_listener = tokio::net::UnixListener::bind(&uds_path).unwrap();
        let uds_task = spawn_qmux_uds_listener(node.clone(), uds_listener);

        let gw_path = dir.path().join("gw.sock");
        let gw_listener = tokio::net::UnixListener::bind(&gw_path).unwrap();
        let gw_node = node.clone();
        let gw_task = tokio::spawn(async move {
            loop {
                let (stream, _) = gw_listener.accept().await.unwrap();
                let n = gw_node.clone();
                tokio::spawn(async move {
                    let _ = crate::gateway::handle_gateway_cbor_stream(n, stream).await;
                });
            }
        });

        let mut registry = mesh::rpc::RpcRegistry::default();
        registry.register_gateway_links(Some(gw_path));

        for (target, expected) in [
            (format!("qmux://{tcp_addr}"), "via-qmux-tcp"),
            (format!("mux+unix://{}", uds_path.display()), "via-mux-unix"),
        ] {
            let endpoint = registry.resolve_destination(&target, None).unwrap().unwrap();
            let reply = registry
                .call(
                    &endpoint,
                    &TaggedRecord {
                        component: NameOrTag::Name("echo".to_owned()),
                        method: NameOrTag::Name("ping".to_owned()),
                        id: Some(json!(11)),
                        env: [(NameOrTag::Name("msg".to_owned()), json!(expected))]
                            .into_iter()
                            .collect(),
                        ..Default::default()
                    },
                    None,
                    Duration::from_secs(3),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                reply.result,
                Some(json!({"component": "echo", "method": "ping", "echo": expected}))
            );
        }

        // Also exercise gateway forwarding to qmux:// and mux+unix:// via `to`.
        for (to, msg) in [
            (format!("qmux://{tcp_addr}"), "gw-qmux-tcp"),
            (format!("mux+unix://{}", uds_path.display()), "gw-mux-unix"),
        ] {
            let endpoint = registry
                .resolve_destination("quic://ignored", None)
                .unwrap()
                .unwrap();
            let reply = registry
                .call(
                    &endpoint,
                    &TaggedRecord {
                        component: NameOrTag::Name("echo".to_owned()),
                        method: NameOrTag::Name("ping".to_owned()),
                        id: Some(json!(12)),
                        to: Some(json!(to)),
                        env: [(NameOrTag::Name("msg".to_owned()), json!(msg))]
                            .into_iter()
                            .collect(),
                        ..Default::default()
                    },
                    None,
                    Duration::from_secs(3),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                reply.result,
                Some(json!({"component": "echo", "method": "ping", "echo": msg}))
            );
        }

        gw_task.abort();
        tcp_task.abort();
        uds_task.abort();
    }
}
