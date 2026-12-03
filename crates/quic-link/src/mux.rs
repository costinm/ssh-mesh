//! Host `quic-mux` over `quic-link` UDP client and listener (`feature = "mux"`).
//!
//! Keeps QUIC long-header packet framing and `QuicLinkAssoc` state internal to
//! `quic-link` while allowing callers to open multiplexed streams
//! ([`QuicUdpClient`]) and serve incoming streams plus registered long-header
//! packet versions ([`QuicUdpListener::on_version`]).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use core::task::{Context as TaskContext, Poll};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use quic_base::{
    AssociationEgress, DEFAULT_HEADROOM, DEFAULT_MAX_PAYLOAD, PacketPool, PoolPacket,
    StreamPriority, TxPacketMeta, XipLazyPacket, XipLazyPool,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use crate::{
    AssocConfig, CongestionMode, ConnectionId, DEFAULT_QUIC_UDP_PORT, LinkId, LinkProfile,
    LinkTxOutcome, PacingConfig, QuicLinkAssoc, ShortHeader, TokioAssocDriver, TokioUdpLink,
    parse_udp_peer, wildcard_bind,
};

pub use quic_mux::tokio_mux::{MuxStream, TokioMux, TokioMuxAcceptor, TokioMuxConfig};

struct DriverGuard(tokio::task::JoinHandle<()>);

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Owned bidirectional stream opened through [`QuicUdpClient`].
///
/// Retains the association driver and `TokioMux` session for as long as the
/// stream lives, even if callers drop the client handle immediately after
/// opening the stream.
pub struct QuicUdpStream {
    stream: MuxStream,
    _mux: TokioMux,
    _driver: Arc<DriverGuard>,
}

impl AsyncRead for QuicUdpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicUdpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Client opening `quic-mux` bidirectional streams over a UDP [`TokioAssocDriver`] link.
#[derive(Clone)]
pub struct QuicUdpClient {
    mux: TokioMux,
    driver: Arc<DriverGuard>,
}

impl QuicUdpClient {
    /// Bind an ephemeral local UDP socket and initialize a `quic-mux` over `quic-link`
    /// association targeting `addr` (`host:port`, `[fe80::1%iface]:port`, `quic://...`, or `udp://...`).
    pub async fn connect(addr: &str) -> io::Result<(Self, TokioMuxAcceptor)> {
        let stripped = addr.strip_prefix("quic://").unwrap_or(addr);
        let peer = parse_udp_peer(stripped, DEFAULT_QUIC_UDP_PORT)?;
        let bind_addr = wildcard_bind(peer, 0);
        let udp_link = TokioUdpLink::bind(bind_addr).await?;
        let (mux, acceptor) = TokioMux::spawn(true, TokioMuxConfig::default());
        let cid = ConnectionId::new(1).expect("non-zero CID");
        let assoc_config = AssocConfig {
            local_cid: None,
            default_peer_cid: cid,
            ..AssocConfig::default()
        };
        let mut driver = TokioAssocDriver::new(assoc_config, 64);
        let mut profile = LinkProfile::udp_datagram(1, DEFAULT_MAX_PAYLOAD, cid);
        if let CongestionMode::NewRenoPaced {
            initial_window_bytes,
            ..
        } = profile.congestion_mode
        {
            profile.congestion_mode = CongestionMode::NewRenoPaced {
                initial_window_bytes: initial_window_bytes.max(64 * 1024),
                pacing: PacingConfig::disabled(profile.mtu),
            };
        }
        driver.add_udp_link(LinkId(1), udp_link, peer, profile);
        let (mux_to_link_tx, link_to_mux_rx, driver_task) = driver.spawn();
        let mux_mtu = DEFAULT_MAX_PAYLOAD
            .saturating_sub(QuicLinkAssoc::<XipLazyPacket>::MAX_OUTER_HEADER_OVERHEAD);
        mux.add_packet_link(mux_to_link_tx, link_to_mux_rx, mux_mtu, 10);
        Ok((
            Self {
                mux,
                driver: Arc::new(DriverGuard(driver_task)),
            },
            acceptor,
        ))
    }

    /// Borrow the underlying [`TokioMux`] handle.
    pub fn mux(&self) -> &TokioMux {
        &self.mux
    }

    /// Open a bidirectional [`QuicUdpStream`] that retains the driver task.
    pub async fn open_owned_stream(&self) -> io::Result<QuicUdpStream> {
        let stream = self
            .mux
            .open_bidi()
            .await
            .map_err(|err| io::Error::other(std::format!("open quic-mux bidi stream: {err}")))?;
        Ok(QuicUdpStream {
            stream,
            _mux: self.mux.clone(),
            _driver: self.driver.clone(),
        })
    }
}

/// Boxed future returned by a registered [`VersionPacketHandler`].
pub type VersionPacketFuture = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;

/// Handler invoked by [`QuicUdpListener`] when an inbound QUIC long-header packet
/// carries a matching version word.
///
/// Receives `(peer_addr, inner_payload)` and optionally returns a reply payload
/// that `quic-link` wraps in a matching QUIC long-header packet back to `peer_addr`.
pub type VersionPacketHandler = Arc<dyn Fn(SocketAddr, Vec<u8>) -> VersionPacketFuture + Send + Sync>;

const MAX_UDP_PEER_SESSIONS: usize = 64;
const UDP_PEER_CHANNEL_CAPACITY: usize = 64;
const UDP_REINJECT_MIN_QUIET_MS: u64 = 20;

struct UdpPeerSession {
    inbound_tx: mpsc::Sender<Vec<u8>>,
    active_streams: Arc<AtomicUsize>,
    handled_streams: Arc<AtomicU64>,
    last_finished_ms: Arc<AtomicU64>,
    last_activity_ms: u64,
    first_pkt: Vec<u8>,
    started: Instant,
    mux: TokioMux,
    driver_task: tokio::task::JoinHandle<()>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpPeerSession {
    fn drop(&mut self) {
        self.mux.close();
        self.driver_task.abort();
        self.accept_task.abort();
    }
}

impl UdpPeerSession {
    fn should_reset_on_packet(&self, data: &[u8]) -> bool {
        if self.driver_task.is_finished() || self.accept_task.is_finished() {
            return true;
        }
        if self.active_streams.load(Ordering::Acquire) > 0
            || self.handled_streams.load(Ordering::Acquire) == 0
        {
            return false;
        }
        let Ok((hdr, hdr_len)) = ShortHeader::decode_with_expected(data, 1) else {
            return false;
        };
        if hdr.packet_number != 1 || hdr_len >= data.len() {
            return false;
        }
        if self.first_pkt.as_slice() != data {
            return true;
        }
        let last_done = self.last_finished_ms.load(Ordering::Acquire);
        let now_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        now_ms.saturating_sub(last_done) >= UDP_REINJECT_MIN_QUIET_MS
    }
}

fn spawn_udp_peer_session<F, Fut>(
    udp_link: TokioUdpLink,
    peer: SocketAddr,
    first_pkt: Vec<u8>,
    created_at_ms: u64,
    handle_stream: F,
) -> UdpPeerSession
where
    F: Fn(MuxStream, SocketAddr) -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (mux, mut acceptor) = TokioMux::spawn(false, TokioMuxConfig::default());
    let (mux_to_link_tx, mut mux_to_link_rx) = mpsc::channel::<Vec<u8>>(UDP_PEER_CHANNEL_CAPACITY);
    let (link_to_mux_tx, link_to_mux_rx) = mpsc::channel::<Vec<u8>>(UDP_PEER_CHANNEL_CAPACITY);
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Vec<u8>>(UDP_PEER_CHANNEL_CAPACITY);

    let mux_mtu =
        DEFAULT_MAX_PAYLOAD.saturating_sub(QuicLinkAssoc::<XipLazyPacket>::MAX_OUTER_HEADER_OVERHEAD);
    mux.add_packet_link(mux_to_link_tx, link_to_mux_rx, mux_mtu, 10);

    let active_streams = Arc::new(AtomicUsize::new(0));
    let handled_streams = Arc::new(AtomicU64::new(0));
    let last_finished_ms = Arc::new(AtomicU64::new(0));
    let session_started = Instant::now();

    let driver_task = tokio::spawn(async move {
        let pool = XipLazyPool::with_default_geometry(256);
        let cid = ConnectionId::new(1).expect("non-zero CID");
        let assoc_config = AssocConfig {
            local_cid: None,
            default_peer_cid: cid,
            ..AssocConfig::default()
        };
        let mut assoc = QuicLinkAssoc::<XipLazyPacket>::new(assoc_config);
        let link_id = LinkId(1);
        let mut profile = LinkProfile::udp_datagram(1, DEFAULT_MAX_PAYLOAD, cid);
        if let CongestionMode::NewRenoPaced {
            initial_window_bytes,
            ..
        } = profile.congestion_mode
        {
            profile.congestion_mode = CongestionMode::NewRenoPaced {
                initial_window_bytes: initial_window_bytes.max(64 * 1024),
                pacing: PacingConfig::disabled(profile.mtu),
            };
        }
        assoc.upsert_link(link_id, profile);
        let mut pending_mux_frames: VecDeque<Vec<u8>> = VecDeque::new();

        loop {
            let now_us = u64::try_from(session_started.elapsed().as_micros()).unwrap_or(u64::MAX);
            assoc.set_now_us(now_us);

            while let Some(raw) = pending_mux_frames.pop_front() {
                let Ok(mut pkt) = pool.alloc() else {
                    pending_mux_frames.push_front(raw);
                    break;
                };
                if pkt.append(&raw).is_err() {
                    continue;
                }
                let meta = TxPacketMeta {
                    association: assoc.config().assoc_id,
                    stream_id: None,
                    priority: StreamPriority::NORMAL,
                    retransmittable: true,
                };
                if assoc.send_packet(meta, pkt).is_err() {
                    pending_mux_frames.push_front(raw);
                    break;
                }
            }

            let mut pool_clone = pool.clone();
            assoc.poll_timers(&mut pool_clone, now_us);

            while let Some(out) = assoc.pop_outbound_packet() {
                let outcome = loop {
                    match udp_link.try_send_packet(&out.packet, peer) {
                        Ok(o) => break o,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if udp_link.socket().writable().await.is_err() {
                                break LinkTxOutcome::Failed;
                            }
                        }
                        Err(_) => break LinkTxOutcome::Failed,
                    }
                };
                let done_us =
                    u64::try_from(session_started.elapsed().as_micros()).unwrap_or(u64::MAX);
                assoc.on_driver_complete(out.link_id, out.packet_number, outcome, done_us);
            }

            let now_us = u64::try_from(session_started.elapsed().as_micros()).unwrap_or(u64::MAX);
            let sleep_dur = match assoc.next_deadline_us() {
                Some(dl) => Duration::from_micros(dl.saturating_sub(now_us).max(500)),
                None if !pending_mux_frames.is_empty() => Duration::from_millis(2),
                None => Duration::from_millis(25),
            };

            tokio::select! {
                biased;
                maybe_in = inbound_rx.recv() => {
                    let Some(raw_in) = maybe_in else {
                        break;
                    };
                    if let Ok(mut pkt) = pool.alloc_with_headroom(DEFAULT_HEADROOM)
                        && pkt.append(&raw_in).is_ok()
                    {
                        let rx_us = u64::try_from(session_started.elapsed().as_micros())
                            .unwrap_or(u64::MAX);
                        if let Ok(outcome) = assoc.receive_packet(link_id, pkt, rx_us)
                            && let Some(mux_pkt) = outcome.mux_packet
                        {
                            let bytes = mux_pkt.bytes().to_vec();
                            drop(mux_pkt);
                            if link_to_mux_tx.send(bytes).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                maybe_raw = mux_to_link_rx.recv(),
                    if pending_mux_frames.len() < UDP_PEER_CHANNEL_CAPACITY =>
                {
                    match maybe_raw {
                        Some(raw) => {
                            pending_mux_frames.push_back(raw);
                            while pending_mux_frames.len() < UDP_PEER_CHANNEL_CAPACITY {
                                match mux_to_link_rx.try_recv() {
                                    Ok(next) => pending_mux_frames.push_back(next),
                                    Err(_) => break,
                                }
                            }
                        }
                        None => {
                            if pending_mux_frames.is_empty() {
                                break;
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
    });

    let active_clone = active_streams.clone();
    let handled_clone = handled_streams.clone();
    let finished_clone = last_finished_ms.clone();
    let accept_task = tokio::spawn(async move {
        while let Some(mux_stream) = acceptor.accept().await {
            let active = active_clone.clone();
            let handled = handled_clone.clone();
            let finished = finished_clone.clone();
            let handler = handle_stream.clone();
            active.fetch_add(1, Ordering::AcqRel);
            tokio::spawn(async move {
                handler(mux_stream, peer).await;
                finished.store(
                    u64::try_from(session_started.elapsed().as_millis())
                        .unwrap_or(u64::MAX)
                        .max(1),
                    Ordering::Release,
                );
                handled.fetch_add(1, Ordering::AcqRel);
                active.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });

    UdpPeerSession {
        inbound_tx,
        active_streams,
        handled_streams,
        last_finished_ms,
        last_activity_ms: created_at_ms,
        first_pkt,
        started: session_started,
        mux,
        driver_task,
        accept_task,
    }
}

/// UDP server demultiplexing incoming QUIC-over-UDP peers onto `quic-mux` streams
/// and dispatching registered QUIC long-header version handlers on the same socket.
pub struct QuicUdpListener {
    udp_link: TokioUdpLink,
    version_handlers: HashMap<u32, VersionPacketHandler>,
}

impl QuicUdpListener {
    /// Bind a listener on `addr`.
    pub async fn bind(addr: SocketAddr) -> io::Result<Self> {
        let udp_link = TokioUdpLink::bind(addr).await?;
        Ok(Self {
            udp_link,
            version_handlers: HashMap::new(),
        })
    }

    /// Bind `[::]:port` when available, falling back to `0.0.0.0:port`.
    pub async fn bind_wildcard(port: u16) -> io::Result<Self> {
        let v6 = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port));
        match TokioUdpLink::bind(v6).await {
            Ok(udp_link) => Ok(Self {
                udp_link,
                version_handlers: HashMap::new(),
            }),
            Err(err) => {
                let v4 = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
                let udp_link = TokioUdpLink::bind(v4).await.map_err(|v4_err| {
                    io::Error::new(
                        v4_err.kind(),
                        std::format!("bind QUIC UDP listener on {v6} ({err}) and {v4} ({v4_err})"),
                    )
                })?;
                Ok(Self {
                    udp_link,
                    version_handlers: HashMap::new(),
                })
            }
        }
    }

    /// Adopt an existing non-blocking [`std::net::UdpSocket`].
    pub fn from_std(socket: std::net::UdpSocket) -> io::Result<Self> {
        let udp_link = TokioUdpLink::from_std(socket)?;
        Ok(Self {
            udp_link,
            version_handlers: HashMap::new(),
        })
    }

    /// Local bound socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp_link.local_addr()
    }

    /// Register a handler for QUIC long-header packets matching `version`.
    ///
    /// Long-header framing stays inside `quic-link`; `handler` receives only the
    /// peer address and inner payload bytes, and any returned `Some(reply)` is
    /// re-wrapped with `version` (with DCID/SCID swapped) back to the peer.
    pub fn on_version<F, Fut>(mut self, version: u32, handler: F) -> Self
    where
        F: Fn(SocketAddr, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        self.version_handlers.insert(
            version,
            Arc::new(move |peer, payload| Box::pin(handler(peer, payload))),
        );
        self
    }

    /// Serve incoming `quic-mux` bidirectional streams via `handle_stream` and any
    /// long-header packet versions registered via [`Self::on_version`].
    pub async fn serve_streams<F, Fut>(self, handle_stream: F) -> io::Result<()>
    where
        F: Fn(MuxStream, SocketAddr) -> Fut + Send + Sync + Clone + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let udp_link = self.udp_link;
        let version_handlers = self.version_handlers;
        let mut buf = vec![0_u8; DEFAULT_MAX_PAYLOAD + 64];
        let mut peers: HashMap<SocketAddr, UdpPeerSession> = HashMap::new();
        let started = Instant::now();

        loop {
            let (len, from) = match udp_link.socket().recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => {
                    tracing::warn!(error = %err, "quic_udp_recv_failed");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    continue;
                }
            };
            if len == 0 {
                continue;
            }
            let data = &buf[..len];

            if !version_handlers.is_empty()
                && let Some((version, dcid, scid, payload)) =
                    crate::udp::decode_long_header_packet(data)
                && let Some(handler) = version_handlers.get(&version).cloned()
            {
                let reply_dcid = scid.to_vec();
                let reply_scid = dcid.to_vec();
                let payload = payload.to_vec();
                let reply_link = udp_link.clone();
                tokio::spawn(async move {
                    if let Some(reply_payload) = handler(from, payload).await {
                        let pkt = crate::udp::encode_long_header_packet(
                            version,
                            &reply_dcid,
                            &reply_scid,
                            &reply_payload,
                        );
                        let _ = reply_link.socket().send_to(&pkt, from).await;
                    }
                });
                continue;
            }

            let now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let need_new = peers
                .get(&from)
                .is_some_and(|session| session.should_reset_on_packet(data));
            if need_new {
                peers.remove(&from);
            }
            if !peers.contains_key(&from) {
                if peers.len() >= MAX_UDP_PEER_SESSIONS {
                    let expired = peers
                        .iter()
                        .find(|(_, s)| s.driver_task.is_finished() || s.accept_task.is_finished())
                        .map(|(&addr, _)| addr)
                        .or_else(|| {
                            peers
                                .iter()
                                .min_by_key(|(_, s)| s.last_activity_ms)
                                .map(|(&addr, _)| addr)
                        });
                    if let Some(evict_addr) = expired {
                        peers.remove(&evict_addr);
                    }
                }
                let session = spawn_udp_peer_session(
                    udp_link.clone(),
                    from,
                    data.to_vec(),
                    now_ms,
                    handle_stream.clone(),
                );
                peers.insert(from, session);
            }
            if let Some(session) = peers.get_mut(&from) {
                session.last_activity_ms = now_ms;
                let _ = session.inbound_tx.try_send(data.to_vec());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use core::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn quic_udp_listener_serves_mux_streams_and_registered_version_handlers() {
        const TEST_VERSION: u32 = 0x444d_0002;
        const UNREGISTERED_VERSION: u32 = 0x444d_0099;

        let unregistered_hits = Arc::new(AtomicUsize::new(0));
        let version_hits = Arc::new(AtomicUsize::new(0));
        let version_hits_cb = version_hits.clone();

        let listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind QUIC UDP listener")
            .on_version(TEST_VERSION, move |_peer, payload| {
                let hits = version_hits_cb.clone();
                async move {
                    hits.fetch_add(1, Ordering::AcqRel);
                    let mut out = b"ack:".to_vec();
                    out.extend_from_slice(&payload);
                    Some(out)
                }
            });
        let addr = listener.local_addr().unwrap().to_string();

        let server_task = tokio::spawn(listener.serve_streams(|mut stream, _peer| async move {
            let mut buf = [0_u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
            stream.shutdown().await.unwrap();
        }));

        // 1. Reliable mux stream echo.
        let (client, _acceptor) = QuicUdpClient::connect(&addr).await.unwrap();
        let mut stream = client.open_owned_stream().await.unwrap();
        stream.write_all(b"ping-stream").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"ping-stream");

        // 2. Unregistered long-header version must not trigger the TEST_VERSION handler.
        crate::udp::send_version_datagram(&addr, UNREGISTERED_VERSION, b"ignored")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            version_hits.load(Ordering::Acquire) + unregistered_hits.load(Ordering::Acquire),
            0
        );

        // 3. Registered long-header version datagram exchange.
        let reply = crate::udp::exchange_version_datagram(
            &addr,
            TEST_VERSION,
            b"ping-dgram",
            Duration::from_secs(2),
            |bytes| bytes.starts_with(b"ack:"),
        )
        .await
        .unwrap();
        assert_eq!(reply, b"ack:ping-dgram");
        assert_eq!(version_hits.load(Ordering::Acquire), 1);

        server_task.abort();
    }
}
