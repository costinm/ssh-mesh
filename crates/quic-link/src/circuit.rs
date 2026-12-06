//! Explicit-DCID QUIC relay circuit parsing and host client (`via://first-hop:cid`).
//!
//! Each relayed wire packet carries a short outer header `[0x40, dcid..., 0x00]`
//! prepended before the inner QUIC packet, where the variable-length `dcid` uses
//! QUIC-base self-delimiting CID length encoding (`1`, `2`, `4`, or `8` bytes).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ConnectionId;

/// Default maximum inner packet payload carried inside a relay circuit packet.
pub const CIRCUIT_MAX_PACKET_SIZE: usize = 1100;

/// Decode the wire length in bytes (`1`, `2`, `4`, or `8`) of a self-delimiting
/// circuit destination connection ID from its leading byte.
#[inline]
pub const fn circuit_cid_len(first_byte: u8) -> Option<usize> {
    match first_byte {
        0x00..=0x7f => Some(1),
        0x80..=0x9f => Some(2),
        0xa0..=0xbf => Some(4),
        0xc0..=0xdf => Some(8),
        _ => None,
    }
}

/// Error returned when parsing a `via://` relay circuit specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViaParseError(&'static str);

impl fmt::Display for ViaParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ViaParseError {}

#[cfg(feature = "std")]
impl From<ViaParseError> for std::io::Error {
    fn from(err: ViaParseError) -> Self {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, err.0)
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Parsed explicit-route QUIC relay specification (`<first-hop>[:hex]:<dcid>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViaSpec {
    /// First-hop UDP endpoint or serial device path before the trailing `:dcid`.
    pub first_hop: String,
    /// Self-delimiting relay destination connection ID bytes (`1`, `2`, `4`, or `8` bytes).
    pub dcid: Vec<u8>,
}

impl ViaSpec {
    /// Parse a relay specification (`via://127.0.0.1:3339:02`, `192.0.2.1:02`,
    /// `[::1]:02`, `udp://[::1]:3339:hex:02`, or `/dev/ttyUSB0:02`).
    pub fn parse(spec: &str) -> Result<Self, ViaParseError> {
        let raw = spec.strip_prefix("via://").unwrap_or(spec);
        let (mut first_hop, dcid_hex) = raw
            .rsplit_once(':')
            .ok_or(ViaParseError("via spec requires trailing :dcid"))?;
        if let Some(stripped) = first_hop.strip_suffix(":hex") {
            first_hop = stripped;
        }
        if first_hop.is_empty() {
            return Err(ViaParseError("via spec has empty first hop"));
        }
        let dcid = decode_hex(dcid_hex).ok_or(ViaParseError("via spec has invalid hex dcid"))?;
        let expected_len = dcid
            .first()
            .copied()
            .and_then(circuit_cid_len)
            .ok_or(ViaParseError("via spec dcid has unsupported leading byte"))?;
        if dcid.len() != expected_len {
            return Err(ViaParseError(
                "via spec dcid length does not match leading byte encoding",
            ));
        }
        Ok(Self {
            first_hop: first_hop.to_string(),
            dcid,
        })
    }

    /// Borrow the first-hop address or device path.
    #[inline]
    pub fn first_hop(&self) -> &str {
        &self.first_hop
    }

    /// Borrow the destination connection ID bytes.
    #[inline]
    pub fn dcid(&self) -> &[u8] {
        &self.dcid
    }

    /// Decode `dcid` into a [`ConnectionId`] when valid.
    pub fn dcid_connection_id(&self) -> Option<ConnectionId> {
        ConnectionId::decode(&self.dcid)
            .ok()
            .and_then(|(cid, used)| (used == self.dcid.len()).then_some(cid))
    }

    /// Return the 3+ byte relay packet prefix `[0x40, dcid..., 0x00]`.
    pub fn prefix(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.dcid.len() + 2);
        out.push(0x40);
        out.extend_from_slice(&self.dcid);
        out.push(0x00);
        out
    }

    /// Prepend `[0x40, dcid..., 0x00]` before `inner`.
    pub fn wrap(&self, inner: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.dcid.len() + 2 + inner.len());
        out.push(0x40);
        out.extend_from_slice(&self.dcid);
        out.push(0x00);
        out.extend_from_slice(inner);
        out
    }

    /// Strip a relay `[0x40, cid..., 0x00]` prefix from an inbound wire packet,
    /// returning `None` if malformed or empty inner payload.
    pub fn unwrap_packet(packet: &[u8]) -> Option<&[u8]> {
        if packet.first().copied() != Some(0x40) {
            return None;
        }
        let cid_len = circuit_cid_len(*packet.get(1)?)?;
        if packet.get(1 + cid_len).copied() != Some(0) {
            return None;
        }
        let inner = packet.get(2 + cid_len..)?;
        if inner.is_empty() {
            return None;
        }
        Some(inner)
    }

    /// Instance wrapper around [`Self::unwrap_packet`].
    #[inline]
    pub fn unwrap<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        Self::unwrap_packet(packet)
    }

    /// Format this circuit as a canonical `via://<first_hop>:<hex_dcid>` string.
    pub fn to_via_url(&self) -> String {
        let mut hex = String::with_capacity(self.dcid.len() * 2);
        for byte in &self.dcid {
            hex.push_str(&format!("{byte:02x}"));
        }
        format!("via://{}:{hex}", self.first_hop)
    }
}

#[cfg(feature = "tokio")]
mod tokio_circuit {
    use std::io;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    use super::*;
    use crate::udp::{
        DEFAULT_QUIC_UDP_PORT, decode_long_header_packet, encode_long_header_packet,
        parse_udp_peer, wildcard_bind,
    };
    use quic_base::DEFAULT_MAX_PAYLOAD;

    /// Send a single fire-and-forget long-header packet over a `via` UDP circuit.
    pub async fn send_circuit_datagram(
        via: &ViaSpec,
        version: u32,
        payload: &[u8],
    ) -> io::Result<()> {
        let peer = parse_udp_peer(via.first_hop(), DEFAULT_QUIC_UDP_PORT)?;
        let socket = UdpSocket::bind(wildcard_bind(peer, 0)).await?;
        let inner = encode_long_header_packet(version, &[1], &[2], payload);
        let wire = via.wrap(&inner);
        socket.send_to(&wire, peer).await?;
        Ok(())
    }

    /// Send `payload` inside a QUIC long-header packet wrapped in `via`'s circuit header,
    /// and wait up to `timeout` for the first matching relayed reply.
    pub async fn exchange_circuit_datagram<F>(
        via: &ViaSpec,
        version: u32,
        payload: &[u8],
        timeout: Duration,
        mut accept: F,
    ) -> io::Result<Vec<u8>>
    where
        F: FnMut(&[u8]) -> bool,
    {
        let peer = parse_udp_peer(via.first_hop(), DEFAULT_QUIC_UDP_PORT)?;
        let socket = UdpSocket::bind(wildcard_bind(peer, 0)).await?;
        let inner = encode_long_header_packet(version, &[1], &[2], payload);
        let wire = via.wrap(&inner);
        socket.send_to(&wire, peer).await?;

        let deadline = tokio::time::Instant::now() + timeout;
        let mut buf = alloc::vec![0_u8; DEFAULT_MAX_PAYLOAD + 64];
        loop {
            let recv = tokio::time::timeout_at(deadline, socket.recv_from(&mut buf)).await;
            let Ok(Ok((len, _from))) = recv else {
                return match recv {
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        std::format!(
                            "via UDP circuit version {version:#010x} datagram to {peer} timed out"
                        ),
                    )),
                    Ok(Err(error)) => Err(error),
                    Ok(Ok(_)) => unreachable!(),
                };
            };
            let Some(inner_reply) = ViaSpec::unwrap_packet(&buf[..len]) else {
                continue;
            };
            let Some((resp_version, _dcid, _scid, reply_payload)) =
                decode_long_header_packet(inner_reply)
            else {
                continue;
            };
            if resp_version == version && accept(reply_payload) {
                return Ok(reply_payload.to_vec());
            }
        }
    }

    #[cfg(feature = "mux")]
    mod mux_circuit {
        use core::pin::Pin;
        use core::task::{Context, Poll};
        use std::net::SocketAddr;
        use std::sync::Arc;
        use super::*;
        use crate::assoc::{AssocConfig, AssocCryptoConfig, HandshakeMode, QuicLinkAssoc};
        use crate::congestion::{CongestionMode, LinkId, LinkProfile, LinkTxOutcome, PacingConfig};
        use crate::tokio_driver::TokioAssocDriver;
        use crate::udp::TokioUdpLink;
        use mesh_api::link::{
            LinkInfo, LinkIngress, LinkMeta, LinkName, PacketLink, PeerL2Address,
        };
        use quic_base::{
            AEAD_TAG_LEN, DEFAULT_HEADROOM, PacketPool, PoolPacket, XipLazyPacket, XipLazyPool,
        };
        use quic_mux::{MuxStream, TokioMux, TokioMuxAcceptor, TokioMuxConfig};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
        use tokio::task::JoinHandle;

        struct CircuitDriverGuard {
            task: JoinHandle<()>,
        }

        impl Drop for CircuitDriverGuard {
            fn drop(&mut self) {
                self.task.abort();
            }
        }

        struct UdpCircuitLink {
            udp: Arc<TokioUdpLink>,
            peer: SocketAddr,
            prefix: Vec<u8>,
            info: LinkInfo,
            rx_task: JoinHandle<()>,
        }

        impl Drop for UdpCircuitLink {
            fn drop(&mut self) {
                self.rx_task.abort();
            }
        }

        impl PacketLink<XipLazyPacket> for UdpCircuitLink {
            fn info(&self) -> &LinkInfo {
                &self.info
            }

            fn send_packet(
                &mut self,
                _peer: PeerL2Address,
                packet: XipLazyPacket,
            ) -> Result<LinkTxOutcome, XipLazyPacket> {
                let payload = packet.bytes();
                let total = self.prefix.len() + payload.len();
                if total > 1500 {
                    return Ok(LinkTxOutcome::Failed);
                }
                let mut frame = [0_u8; 1500];
                frame[..self.prefix.len()].copy_from_slice(&self.prefix);
                frame[self.prefix.len()..total].copy_from_slice(payload);
                match self.udp.socket().try_send_to(&frame[..total], self.peer) {
                    Ok(sent) if sent == total => Ok(LinkTxOutcome::Sent),
                    Ok(_) => Ok(LinkTxOutcome::Failed),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => Err(packet),
                    Err(_) => Ok(LinkTxOutcome::Failed),
                }
            }
        }

        fn build_udp_circuit_link(
            udp: TokioUdpLink,
            peer: SocketAddr,
            via: &ViaSpec,
            pool: XipLazyPool,
            ingress: Arc<dyn LinkIngress<XipLazyPacket>>,
        ) -> UdpCircuitLink {
            let udp = Arc::new(udp);
            let rx_udp = udp.clone();
            let prefix = via.prefix();
            let prefix_len = prefix.len();
            let l2_peer = PeerL2Address::new(1).expect("non-zero");
            let rx_task = tokio::spawn(async move {
                let mut buf = [0_u8; DEFAULT_MAX_PAYLOAD + 64];
                loop {
                    match rx_udp.socket().recv_from(&mut buf).await {
                        Ok((len, from)) if from == peer => {
                            let Some(inner) = ViaSpec::unwrap_packet(&buf[..len]) else {
                                continue;
                            };
                            let Ok(mut pkt) = pool.alloc_with_headroom(DEFAULT_HEADROOM) else {
                                tokio::time::sleep(Duration::from_millis(2)).await;
                                continue;
                            };
                            if pkt.append(inner).is_ok() {
                                ingress.on_packet(
                                    LinkMeta {
                                        peer: l2_peer,
                                        received_at_us: 0,
                                        rssi_dbm: None,
                                    },
                                    pkt,
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::Interrupted
                                    | io::ErrorKind::ConnectionRefused
                                    | io::ErrorKind::ConnectionReset
                            ) => {}
                        Err(err) => {
                            tracing::debug!(error = %err, %peer, "udp circuit rx exiting");
                            break;
                        }
                    }
                }
            });

            UdpCircuitLink {
                udp,
                peer,
                prefix,
                info: LinkInfo {
                    name: LinkName::new("via-udp").expect("static name"),
                    max_packet_size: CIRCUIT_MAX_PACKET_SIZE,
                    prefix_required: prefix_len,
                    suffix_required: 0,
                    requires_packet_encryption: true,
                    secure_link: false,
                    nominal_bitrate_bps: 0,
                    local_mac: None,
                },
                rx_task,
            }
        }

        /// Client session running `quic-mux` over a `QuicLinkAssoc` relay circuit (`via://`).
        pub struct QuicCircuitClient {
            mux: TokioMux,
            driver: Arc<CircuitDriverGuard>,
            via: ViaSpec,
            peer: SocketAddr,
        }

        /// Bidirectional reliable stream over a [`QuicCircuitClient`] that keeps the underlying
        /// association driver and `TokioMux` alive until dropped.
        pub struct QuicCircuitStream {
            stream: MuxStream,
            _mux: TokioMux,
            _driver: Arc<CircuitDriverGuard>,
        }

        impl QuicCircuitClient {
            /// Parse `spec` (`via://first-hop:dcid` or `first-hop:dcid`) and open a `quic-mux`
            /// session routed through the relay hop with default association and mux configs.
            pub async fn connect(spec: &str) -> io::Result<(Self, TokioMuxAcceptor)> {
                let via = ViaSpec::parse(spec)?;
                Self::connect_via(&via).await
            }

            /// Connect using a pre-parsed [`ViaSpec`] and default configs.
            pub async fn connect_via(via: &ViaSpec) -> io::Result<(Self, TokioMuxAcceptor)> {
                let cid = ConnectionId::new(1).expect("non-zero");
                let assoc_config = AssocConfig {
                    local_cid: Some(cid),
                    default_peer_cid: cid,
                    ..AssocConfig::default()
                };
                Self::connect_via_with_config(via, assoc_config, TokioMuxConfig::default()).await
            }

            /// Connect using a circuit spec with per-association authentication and encryption
            /// ([`AssocCryptoConfig`]).
            pub async fn connect_encrypted(
                spec: &str,
                crypto: AssocCryptoConfig,
            ) -> io::Result<(Self, TokioMuxAcceptor)> {
                let via = ViaSpec::parse(spec)?;
                let cid = ConnectionId::new(1).expect("non-zero");
                let handshake_mode = if crypto.local_public_key.is_some() {
                    HandshakeMode::Client
                } else {
                    HandshakeMode::None
                };
                let assoc_config = AssocConfig {
                    local_cid: Some(cid),
                    default_peer_cid: cid,
                    handshake_mode,
                    ..AssocConfig::default()
                };
                Self::connect_via_with_crypto(
                    &via,
                    assoc_config,
                    Some(crypto),
                    TokioMuxConfig::default(),
                )
                .await
            }

            /// Connect using a pre-parsed [`ViaSpec`] with explicit [`AssocConfig`] and [`TokioMuxConfig`].
            pub async fn connect_via_with_config(
                via: &ViaSpec,
                assoc_config: AssocConfig,
                mux_config: TokioMuxConfig,
            ) -> io::Result<(Self, TokioMuxAcceptor)> {
                Self::connect_via_with_crypto(via, assoc_config, None, mux_config).await
            }

            /// Connect using a pre-parsed [`ViaSpec`] with explicit [`AssocConfig`], optional
            /// [`AssocCryptoConfig`], and [`TokioMuxConfig`].
            pub async fn connect_via_with_crypto(
                via: &ViaSpec,
                assoc_config: AssocConfig,
                crypto: Option<AssocCryptoConfig>,
                mux_config: TokioMuxConfig,
            ) -> io::Result<(Self, TokioMuxAcceptor)> {
                let peer = parse_udp_peer(via.first_hop(), DEFAULT_QUIC_UDP_PORT)?;
                let udp_link = TokioUdpLink::bind(wildcard_bind(peer, 0)).await?;
                let encrypted = crypto.is_some();
                let mut profile = LinkProfile::udp_datagram(
                    0,
                    CIRCUIT_MAX_PACKET_SIZE,
                    assoc_config.default_peer_cid,
                );
                profile.encrypt = encrypted;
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

                let mut driver =
                    TokioAssocDriver::new(assoc_config, 128).with_crypto_config(crypto);
                let l2_peer = PeerL2Address::new(1).expect("non-zero");
                driver.add_link_with(LinkId(1), l2_peer, profile, |pool, ingress| {
                    Ok::<_, io::Error>(build_udp_circuit_link(
                        udp_link, peer, via, pool, ingress,
                    ))
                })?;
                let (tx, rx, task) = driver.spawn();
                let (mux, acceptor) = TokioMux::spawn(true, mux_config);
                let overhead = QuicLinkAssoc::<XipLazyPacket>::MAX_OUTER_HEADER_OVERHEAD
                    + if encrypted { AEAD_TAG_LEN } else { 0 };
                let mux_mtu = CIRCUIT_MAX_PACKET_SIZE.saturating_sub(overhead);
                mux.add_packet_link(tx, rx, mux_mtu, 0);

                Ok((
                    Self {
                        mux,
                        driver: Arc::new(CircuitDriverGuard { task }),
                        via: via.clone(),
                        peer,
                    },
                    acceptor,
                ))
            }

            /// Borrow the underlying [`TokioMux`] session.
            #[inline]
            pub fn mux(&self) -> &TokioMux {
                &self.mux
            }

            /// Borrow the parsed [`ViaSpec`].
            #[inline]
            pub fn via(&self) -> &ViaSpec {
                &self.via
            }

            /// Resolved first-hop UDP socket address.
            #[inline]
            pub fn peer_addr(&self) -> SocketAddr {
                self.peer
            }

            /// Open a bidirectional [`MuxStream`] tied to this client handle's lifetime.
            pub async fn open_stream(&self) -> io::Result<MuxStream> {
                self.mux.open_bidi().await
            }

            /// Open a standalone bidirectional [`QuicCircuitStream`] that keeps the circuit driver
            /// and `TokioMux` alive until dropped.
            pub async fn open_owned_stream(&self) -> io::Result<QuicCircuitStream> {
                let stream = self.mux.open_bidi().await?;
                Ok(QuicCircuitStream {
                    stream,
                    _mux: self.mux.clone(),
                    _driver: self.driver.clone(),
                })
            }

            /// Close the underlying `TokioMux` session.
            pub fn close(&self) {
                self.mux.close();
            }
        }

        impl AsyncRead for QuicCircuitStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.stream).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for QuicCircuitStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.stream).poll_write(cx, buf)
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.stream).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.stream).poll_shutdown(cx)
            }
        }
    }

    #[cfg(feature = "mux")]
    pub use mux_circuit::{QuicCircuitClient, QuicCircuitStream};
}

#[cfg(feature = "tokio")]
pub use tokio_circuit::{exchange_circuit_datagram, send_circuit_datagram};

#[cfg(all(feature = "tokio", feature = "mux"))]
pub use tokio_circuit::{QuicCircuitClient, QuicCircuitStream};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn via_is_a_first_hop_and_one_dcid() {
        for bad in ["R1#02/01", "R1", "R1:0102", "R1:e0", ":02", "via://:02", ""] {
            assert!(ViaSpec::parse(bad).is_err(), "{bad}");
        }
        for spec in [
            "R1:02",
            "via://R1:02",
            "192.0.2.1:02",
            "[::1]:02",
            "/dev/serial/by-id/chip:02",
            "udp://127.0.0.1:3339:02",
            "udp://[::1]:3339:hex:02",
            "via://udp://[::1]:3339:hex:02",
        ] {
            let v = ViaSpec::parse(spec).unwrap();
            assert_eq!(v.prefix(), [0x40, 2, 0]);
            assert_eq!(v.unwrap(&[0x40, 1, 0, 0xc0, 9]), Some(&[0xc0, 9][..]));
            assert_eq!(v.unwrap(&[0x40, 7, 0, 0xc0, 9]), Some(&[0xc0, 9][..]));
            assert!(v.unwrap(&[0x40, 1, 0]).is_none());
        }

        let v2 = ViaSpec::parse("via://127.0.0.1:3339:8005").unwrap();
        assert_eq!(v2.dcid(), [0x80, 0x05]);
        assert_eq!(v2.prefix(), [0x40, 0x80, 0x05, 0x00]);
        assert_eq!(v2.unwrap(&[0x40, 0x80, 0x01, 0x00, 0xaa]), Some(&[0xaa][..]));
    }

    #[cfg(feature = "mux")]
    #[tokio::test]
    async fn circuit_client_relays_stream_and_version_datagram() {
        use crate::mux::QuicUdpListener;
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UdpSocket;

        const TEST_VERSION: u32 = 0x444d_0003;

        let listener = QuicUdpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind QUIC UDP listener")
            .on_version(TEST_VERSION, |_peer, payload| async move {
                let mut out = b"ack:".to_vec();
                out.extend_from_slice(&payload);
                Some(out)
            });
        let dst_addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(listener.serve_streams(|mut stream, _peer| async move {
            let mut buf = [0_u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
            stream.shutdown().await.unwrap();
        }));

        // Mock relay hop expecting prefix [0x40, 0x02, 0x00] from client and wrapping
        // replies with return prefix [0x40, 0x07, 0x00].
        let relay_client_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_client_sock.local_addr().unwrap();
        let relay_dst_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        relay_dst_sock.connect(dst_addr).await.unwrap();

        let client_peer: Arc<tokio::sync::Mutex<Option<std::net::SocketAddr>>> =
            Arc::new(tokio::sync::Mutex::new(None));

        let r_in = relay_client_sock.clone();
        let r_out = relay_dst_sock.clone();
        let r_peer = client_peer.clone();
        let up_task = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            while let Ok((len, from)) = r_in.recv_from(&mut buf).await {
                if len > 3 && buf[..3] == [0x40, 0x02, 0x00] {
                    *r_peer.lock().await = Some(from);
                    let _ = r_out.send(&buf[3..len]).await;
                }
            }
        });

        let d_in = relay_dst_sock.clone();
        let d_out = relay_client_sock.clone();
        let d_peer = client_peer.clone();
        let down_task = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            while let Ok(len) = d_in.recv(&mut buf).await {
                if let Some(peer) = *d_peer.lock().await {
                    let mut wrapped = alloc::vec![0x40, 0x07, 0x00];
                    wrapped.extend_from_slice(&buf[..len]);
                    let _ = d_out.send_to(&wrapped, peer).await;
                }
            }
        });

        // 1. Reliable mux stream through relay circuit.
        let via_url = format!("via://{relay_addr}:02");
        let (client, _acceptor) = QuicCircuitClient::connect(&via_url).await.unwrap();
        let mut stream = client.open_owned_stream().await.unwrap();
        stream.write_all(b"ping-circuit").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"ping-circuit");
        drop(stream);
        drop(client);

        // 2. Long-header version datagram through relay circuit.
        let via = ViaSpec::parse(&via_url).unwrap();
        let reply = exchange_circuit_datagram(
            &via,
            TEST_VERSION,
            b"ping-dgram",
            Duration::from_secs(2),
            |bytes| bytes.starts_with(b"ack:"),
        )
        .await
        .unwrap();
        assert_eq!(reply, b"ack:ping-dgram");

        up_task.abort();
        down_task.abort();
        server_task.abort();
    }
}
