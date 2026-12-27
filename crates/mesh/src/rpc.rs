//! Shared RPC transport and encoding detection, registration, and dispatch.
//!
//! `crates/mesh` owns common URL parsing, built-in local/application RPC
//! transports (`UdsSeqpacket`, `UdsStream`, `QuicMuxUds`, `QuicMuxTcp`, `Tcp`,
//! `Http`), and built-in wire encodings (`TaggedCbor`, `JsonRpc`, `Text`).
//! Protocol-specific links that require extra dependencies or credentials
//! (such as `quic://`, `udp://`, or `dgram://`) register themselves via
//! [`RpcRegistry::register_link`] without adding dependencies to `crates/mesh`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
#[cfg(feature = "jsonl")]
use serde_json::Map;
use serde_json::{Value, json};
#[cfg(any(feature = "jsonl", test))]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    catalog::service_catalog_resolver,
    client::MeshStream,
    resolve::{
        Address, ExplicitResolver, LocalServiceResolver, PortMap, Protocol, Resolver, Resolvers,
        Trail,
    },
    tagged::{RecordKind, TaggedCatalog, TaggedRecord},
    wire::{read_cbor_record, write_cbor_record},
};
#[cfg(feature = "jsonl")]
use crate::{
    tagged::to_json,
    wire::{format_text_request_line, parse_text_response_line},
};

#[cfg(unix)]
use std::os::fd::{OwnedFd, RawFd};

/// Wire encoding spoken over a resolved RPC transport.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RpcEncoding {
    TaggedCbor,
    JsonRpc,
    Text,
    Custom(String),
}

impl RpcEncoding {
    /// Parse an explicit built-in encoding name from configuration or CLI flags.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "cbor" | "tagged-cbor" | "fval" | "fval2" | "fval4" => Ok(Self::TaggedCbor),
            "json-rpc" | "jsonl" | "json" => Ok(Self::JsonRpc),
            "text" => Ok(Self::Text),
            "dgram" | "cbor-dgram" | "cbor_dgram" => bail!(
                "{value:?} selects a datagram transport, not an RPC encoding; use a dgram:// URL with encoding cbor"
            ),
            "mux" => bail!("mux selects a transport, not an RPC encoding"),
            other => bail!(
                "unsupported RPC encoding {other:?}; use auto, cbor, json-rpc, jsonl, or text"
            ),
        }
    }

    /// Canonical kebab-case identifier used in diagnostics and REST metadata.
    pub fn as_str(&self) -> &str {
        match self {
            Self::TaggedCbor => "tagged-cbor",
            Self::JsonRpc => "json-rpc",
            Self::Text => "text",
            Self::Custom(name) => name.as_str(),
        }
    }
}

/// Parsed `<scheme>://<target>` RPC destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RpcUrl<'a> {
    pub scheme: &'a str,
    pub target: &'a str,
}

/// Parse `<scheme>://<target>` without restricting allowed URL schemes.
///
/// Validates RFC 3986 scheme syntax (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`)
/// and requires a non-empty `target`.
pub fn parse_rpc_url(destination: &str) -> Option<RpcUrl<'_>> {
    let (scheme, target) = destination.split_once("://")?;
    let mut bytes = scheme.bytes();
    let first = bytes.next()?;
    if !first.is_ascii_alphabetic()
        || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        || target.is_empty()
    {
        return None;
    }
    Some(RpcUrl { scheme, target })
}

/// Concrete transport endpoint for an RPC exchange.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RpcTransport {
    UdsSeqpacket(PathBuf),
    UdsStream(PathBuf),
    QuicMuxUds(PathBuf),
    QuicMuxTcp(String),
    Tcp(String),
    Http(String),
    Custom { scheme: String, target: String },
}

/// Extensible protocol link registered in [`RpcRegistry`].
///
/// Stream-oriented links implement [`RpcLink::open_stream`]; packet/datagram or
/// request-response links keep `open_stream` returning `Ok(None)` and override
/// [`RpcLink::call`].
#[async_trait::async_trait]
pub trait RpcLink: Send + Sync {
    /// Default wire encoding when callers pass `auto` or omit an override.
    fn default_encoding(&self) -> RpcEncoding {
        RpcEncoding::TaggedCbor
    }

    /// Validate whether `encoding` is supported by this transport.
    fn validate_encoding(&self, _encoding: &RpcEncoding) -> Result<()> {
        Ok(())
    }

    /// Open a reliable bidirectional [`MeshStream`] when this link is stream-oriented.
    async fn open_stream(&self, _target: &str) -> Result<Option<Box<dyn MeshStream>>> {
        Ok(None)
    }

    /// Open a `SOCK_SEQPACKET` connection when this link speaks FVal4 over seqpacket.
    #[cfg(unix)]
    async fn open_seqpacket(
        &self,
        _target: &str,
    ) -> Result<Option<crate::seqpacket::UnixSeqpacket>> {
        Ok(None)
    }

    /// Mutate an outgoing request envelope before opening/sending over this link
    /// (for example, gateway-forwarding links populate `record.to`).
    fn prepare_request(&self, _target: &str, _record: &mut TaggedRecord) {}

    /// Execute one RPC request/reply exchange directly when not handled via a stream.
    async fn call(
        &self,
        target: &str,
        record: &TaggedRecord,
        catalog: Option<&TaggedCatalog>,
        encoding: &RpcEncoding,
        timeout: Duration,
    ) -> Result<Option<TaggedRecord>> {
        let _ = (record, catalog, encoding, timeout);
        bail!("RPC link for target {target:?} supports neither streams nor direct calls")
    }
}

/// Extensible stream encoding codec registered in [`RpcRegistry`].
#[async_trait::async_trait]
pub trait RpcEncodingCodec: Send + Sync {
    /// Execute one request/reply exchange over a reliable stream using this codec.
    async fn call_stream(
        &self,
        stream: Box<dyn MeshStream>,
        record: &TaggedRecord,
        catalog: Option<&TaggedCatalog>,
    ) -> Result<Option<TaggedRecord>>;
}

/// Registry for external protocol links (`<scheme>://...`) and stream codecs.
///
/// `crates/mesh` includes built-in local/application transports (Unix sockets,
/// `qmux://`, `tcp://`, `http://`, `https://`) and built-in encodings
/// (`cbor`, `json-rpc`, `text`). Privileged CLI tools and gateways register
/// additional links (such as `quic://`, `udp://`, `dgram://`) and custom codecs
/// without adding those dependencies to `crates/mesh`.
#[derive(Clone, Default)]
pub struct RpcRegistry {
    links: HashMap<String, Arc<dyn RpcLink>>,
    encodings: HashMap<String, Arc<dyn RpcEncodingCodec>>,
}

impl RpcRegistry {
    /// Create an empty registry (supporting built-in local transports and codecs).
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a protocol link handler for URL scheme `scheme` (case-insensitive).
    pub fn register_link(
        &mut self,
        scheme: impl Into<String>,
        link: Arc<dyn RpcLink>,
    ) -> &mut Self {
        self.links
            .insert(scheme.into().to_ascii_lowercase(), link);
        self
    }

    /// Register a named stream encoding codec (case-insensitive).
    pub fn register_encoding(
        &mut self,
        name: impl Into<String>,
        codec: Arc<dyn RpcEncodingCodec>,
    ) -> &mut Self {
        self.encodings
            .insert(name.into().to_ascii_lowercase(), codec);
        self
    }

    /// Look up a registered link handler by URL scheme.
    pub fn link(&self, scheme: &str) -> Option<&Arc<dyn RpcLink>> {
        self.links.get(&scheme.to_ascii_lowercase())
    }

    /// Look up a registered stream encoding codec by name.
    pub fn encoding(&self, name: &str) -> Option<&Arc<dyn RpcEncodingCodec>> {
        self.encodings.get(&name.to_ascii_lowercase())
    }

    /// Parse an explicit encoding override using both registered custom codecs and
    /// built-in encodings.
    pub fn parse_encoding(&self, value: &str) -> Result<RpcEncoding> {
        let normalized = value.to_ascii_lowercase();
        if self.encodings.contains_key(&normalized) {
            return Ok(RpcEncoding::Custom(normalized));
        }
        RpcEncoding::parse(value)
    }

    /// Parse an explicit destination URL or filesystem path and validate any
    /// requested encoding override without falling back to another transport.
    pub fn detect_destination(
        &self,
        destination: &str,
        format_override: Option<&str>,
    ) -> Result<RpcEndpoint> {
        let url = parse_rpc_url(destination);
        if let Some(parsed) = url {
            let scheme = parsed.scheme.to_ascii_lowercase();
            if let Some(link) = self.links.get(&scheme) {
                let encoding = match format_override.filter(|value| !value.is_empty()) {
                    None | Some("auto") => link.default_encoding(),
                    Some(value) => self.parse_encoding(value)?,
                };
                link.validate_encoding(&encoding)?;
                return Ok(RpcEndpoint {
                    transport: RpcTransport::Custom {
                        scheme,
                        target: parsed.target.to_owned(),
                    },
                    encoding,
                });
            }
        }

        let (transport, default_encoding) = match url {
            Some(RpcUrl {
                scheme: "http" | "https",
                ..
            }) => (
                RpcTransport::Http(destination.to_owned()),
                RpcEncoding::JsonRpc,
            ),
            Some(RpcUrl {
                scheme: "qmux",
                target,
            }) => {
                if target.starts_with('/') || target.starts_with("./") {
                    (
                        RpcTransport::QuicMuxUds(PathBuf::from(target)),
                        RpcEncoding::TaggedCbor,
                    )
                } else {
                    (
                        RpcTransport::QuicMuxTcp(default_qmux_tcp_target(target)),
                        RpcEncoding::TaggedCbor,
                    )
                }
            }
            Some(RpcUrl {
                scheme: "mux+unix",
                target,
            }) => (
                RpcTransport::QuicMuxUds(PathBuf::from(target)),
                RpcEncoding::TaggedCbor,
            ),
            Some(RpcUrl {
                scheme: "tcp",
                target,
            }) => (RpcTransport::Tcp(target.to_owned()), RpcEncoding::JsonRpc),
            Some(RpcUrl {
                scheme: "unix",
                target,
            }) => {
                let detected = RpcEndpoint::detect_unix(target);
                (detected.transport, detected.encoding)
            }
            Some(RpcUrl { scheme, .. }) => {
                bail!("no RPC transport registered for scheme {scheme:?} in {destination:?}")
            }
            None if destination.starts_with('/') || destination.starts_with("./") => {
                let detected = RpcEndpoint::detect_unix(destination);
                (detected.transport, detected.encoding)
            }
            None => bail!("unsupported RPC destination {destination:?}"),
        };

        let encoding = match format_override.filter(|value| !value.is_empty()) {
            None | Some("auto") => default_encoding,
            Some(value) => self.parse_encoding(value)?,
        };

        match (&transport, &encoding) {
            (RpcTransport::UdsSeqpacket(_), encoding) if *encoding != RpcEncoding::TaggedCbor => {
                bail!("SOCK_SEQPACKET endpoint requires tagged-CBOR encoding")
            }
            (RpcTransport::Http(_), encoding) if *encoding != RpcEncoding::JsonRpc => {
                bail!("HTTP RPC currently uses JSON-RPC encoding")
            }
            _ => {}
        }

        Ok(RpcEndpoint {
            transport,
            encoding,
        })
    }

    /// Resolve a CLI/gateway destination (logical service name or explicit URL)
    /// into an [`RpcEndpoint`], returning `Ok(None)` when the target is an SSH host.
    pub fn resolve_destination(
        &self,
        destination: &str,
        format_override: Option<&str>,
    ) -> Result<Option<RpcEndpoint>> {
        if let Some(url) = parse_rpc_url(destination) {
            let scheme = url.scheme.to_ascii_lowercase();
            if matches!(scheme.as_str(), "ssh" | "mux") {
                return Ok(None);
            }
            if self.links.contains_key(&scheme)
                || matches!(scheme.as_str(), "qmux" | "mux+unix" | "http" | "https")
            {
                return self.detect_destination(destination, format_override).map(Some);
            }
        }
        if destination.starts_with('/') || destination.starts_with("./") {
            return self.detect_destination(destination, format_override).map(Some);
        }
        // Local service names have no dots, colons, slashes, or `@`; resolve them
        // directly against local runtime sockets without going through ssh-mesh.
        if !destination.contains('.')
            && !destination.contains(':')
            && !destination.contains('@')
            && !destination.contains("://")
        {
            let resolvers = Resolvers::new()
                .push(LocalServiceResolver {
                    ports: PortMap::default(),
                })
                .push(ExplicitResolver {
                    ports: PortMap::default(),
                });
            let endpoints = resolvers.resolve(destination)?;
            if let Some(trail) = endpoints.first()
                && matches!(trail.address(), Address::Unix(_))
            {
                return match trail.protocol() {
                    Protocol::Ssh => Ok(None),
                    Protocol::Quic
                    | Protocol::Jsonl
                    | Protocol::Cbor
                    | Protocol::Http
                    | Protocol::Https => self.from_trail(trail, format_override).map(Some),
                };
            }
            return Ok(None);
        }
        // Non-local destinations (FQDNs with dots, IPv4, IPv6/VIP6) route through
        // the ssh-mesh egress gateway when registered so ssh-mesh resolves the peer,
        // transport, encoding, and credentials centrally.
        if !destination.contains('@')
            && !destination.contains("://")
            && self.links.contains_key(GATEWAY_EGRESS_SCHEME)
        {
            return self.egress_endpoint(destination, format_override).map(Some);
        }
        let resolvers = Resolvers::new()
            .push(LocalServiceResolver {
                ports: PortMap::default(),
            })
            .push(ExplicitResolver {
                ports: PortMap::default(),
            });
        let endpoints = resolvers.resolve(destination)?;
        let Some(trail) = endpoints.first() else {
            return Ok(None);
        };
        if !matches!(trail.address(), Address::Unix(_)) && !destination.contains("://") {
            return Ok(None);
        }
        match trail.protocol() {
            Protocol::Ssh => Ok(None),
            Protocol::Quic | Protocol::Jsonl | Protocol::Cbor | Protocol::Http | Protocol::Https => {
                self.from_trail(trail, format_override).map(Some)
            }
        }
    }

    /// Build an egress-gateway [`RpcEndpoint`] that forwards `destination` verbatim
    /// in `record.to` over `ssh-mesh`'s local UDS gateway socket.
    pub fn egress_endpoint(
        &self,
        destination: &str,
        format_override: Option<&str>,
    ) -> Result<RpcEndpoint> {
        let link = self
            .links
            .get(GATEWAY_EGRESS_SCHEME)
            .context("no ssh-mesh egress gateway link registered")?;
        let encoding = match format_override.filter(|value| !value.is_empty()) {
            None | Some("auto") => link.default_encoding(),
            Some(value) => self.parse_encoding(value)?,
        };
        link.validate_encoding(&encoding)?;
        Ok(RpcEndpoint {
            transport: RpcTransport::Custom {
                scheme: GATEWAY_EGRESS_SCHEME.to_owned(),
                target: destination.to_owned(),
            },
            encoding,
        })
    }

    fn from_trail(&self, trail: &Trail, format_override: Option<&str>) -> Result<RpcEndpoint> {
        let explicit_override = match format_override {
            None | Some("") | Some("auto") => None,
            other => other,
        };
        let meta_format = trail
            .first_hop()
            .metadata
            .get("format")
            .map(String::as_str);
        let default_tag =
            matches!(trail.protocol(), Protocol::Cbor | Protocol::Quic).then_some("cbor");
        let effective = explicit_override.or(meta_format).or(default_tag);
        self.detect_destination(&trail.url(), effective)
    }

    /// Open a bidirectional stream for `endpoint` when its transport supports streams.
    pub async fn open_stream(&self, endpoint: &RpcEndpoint) -> Result<Option<Box<dyn MeshStream>>> {
        match &endpoint.transport {
            RpcTransport::UdsStream(path) => {
                #[cfg(unix)]
                {
                    let stream = tokio::net::UnixStream::connect(path)
                        .await
                        .with_context(|| format!("connect UDS stream {}", path.display()))?;
                    Ok(Some(Box::new(stream)))
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    bail!("AF_UNIX SOCK_STREAM is unsupported on this platform")
                }
            }
            RpcTransport::QuicMuxUds(path) => {
                let (client, _acceptor) = crate::client::QuicMuxClient::connect_uds(path).await?;
                let stream = client.open_mux_stream().await?;
                Ok(Some(Box::new(stream)))
            }
            RpcTransport::QuicMuxTcp(addr) => {
                let (client, _acceptor) = crate::client::QuicMuxClient::connect_tcp(addr).await?;
                let stream = client.open_mux_stream().await?;
                Ok(Some(Box::new(stream)))
            }
            RpcTransport::Tcp(addr) => {
                let stream = tokio::net::TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("connect TCP {addr}"))?;
                Ok(Some(Box::new(stream)))
            }
            RpcTransport::Custom { scheme, target } => {
                let link = self
                    .links
                    .get(scheme)
                    .with_context(|| format!("no RPC transport registered for scheme {scheme:?}"))?;
                link.open_stream(target).await
            }
            RpcTransport::UdsSeqpacket(_) | RpcTransport::Http(_) => Ok(None),
        }
    }

    /// Execute one request/reply exchange over `stream` using a built-in or
    /// registered [`RpcEncodingCodec`].
    pub async fn call_stream_with_encoding(
        &self,
        stream: Box<dyn MeshStream>,
        record: &TaggedRecord,
        catalog: Option<&TaggedCatalog>,
        encoding: &RpcEncoding,
    ) -> Result<Option<TaggedRecord>> {
        if let RpcEncoding::Custom(name) = encoding {
            let codec = self
                .encoding(name)
                .with_context(|| format!("no RPC encoding codec registered for {name:?}"))?;
            return codec.call_stream(stream, record, catalog).await;
        }
        call_stream(stream, record, catalog, encoding).await
    }

    /// Connect to and invoke an already-detected [`RpcEndpoint`].
    pub async fn call(
        &self,
        endpoint: &RpcEndpoint,
        record: &TaggedRecord,
        catalog: Option<&TaggedCatalog>,
        timeout: Duration,
    ) -> Result<Option<TaggedRecord>> {
        match &endpoint.transport {
            RpcTransport::UdsSeqpacket(path) => {
                anyhow::ensure!(
                    endpoint.encoding == RpcEncoding::TaggedCbor,
                    "SOCK_SEQPACKET endpoint requires tagged-CBOR encoding"
                );
                #[cfg(unix)]
                {
                    let _ = timeout;
                    let wire_record = catalog
                        .map(|cat| cat.prepare_cbor_record(record))
                        .unwrap_or_else(|| record.clone());
                    call_seqpacket_record(path, &wire_record).await
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, timeout);
                    bail!("AF_UNIX SOCK_SEQPACKET is unsupported on this platform")
                }
            }
            RpcTransport::Http(url) => {
                let _ = timeout;
                bail!("HTTP endpoint {url} requires an HTTP client")
            }
            RpcTransport::Custom { scheme, target } => {
                let link = self
                    .links
                    .get(scheme)
                    .with_context(|| format!("no RPC transport registered for scheme {scheme:?}"))?;
                let mut prepared = record.clone();
                link.prepare_request(target, &mut prepared);
                tokio::time::timeout(timeout, async {
                    if let Some(stream) = link.open_stream(target).await? {
                        self.call_stream_with_encoding(
                            stream,
                            &prepared,
                            catalog,
                            &endpoint.encoding,
                        )
                        .await
                    } else {
                        link.call(target, &prepared, catalog, &endpoint.encoding, timeout)
                            .await
                    }
                })
                .await
                .with_context(|| format!("RPC call to {scheme} ({target}) timed out"))?
            }
            _ => {
                tokio::time::timeout(timeout, async {
                    let stream = self
                        .open_stream(endpoint)
                        .await?
                        .context("transport did not yield a stream")?;
                    self.call_stream_with_encoding(stream, record, catalog, &endpoint.encoding)
                        .await
                })
                .await
                .with_context(|| format!("RPC call timed out after {}ms", timeout.as_millis()))?
            }
        }
    }

    /// Register UDS gateway-forwarding links for remote network schemes (`quic://`,
    /// `udp://`, `mesh://`, `via://`, `dgram://`, `quic-dgram://`) plus the
    /// bare-destination egress link (`egress`) for FQDNs and IP/VIP6 targets.
    pub fn register_gateway_links(&mut self, gateway_socket: Option<PathBuf>) -> &mut Self {
        let mut egress = GatewayUdsLink::egress();
        if let Some(path) = &gateway_socket {
            egress = egress.with_socket(path.clone());
        }
        self.register_link(GATEWAY_EGRESS_SCHEME, Arc::new(egress));
        for scheme in ["quic", "udp", "mesh", "via"] {
            let mut link = GatewayUdsLink::stream(scheme);
            if let Some(path) = &gateway_socket {
                link = link.with_socket(path.clone());
            }
            self.register_link(scheme, Arc::new(link));
        }
        for scheme in ["dgram", "quic-dgram"] {
            let mut link = GatewayUdsLink::datagram(scheme);
            if let Some(path) = &gateway_socket {
                link = link.with_socket(path.clone());
            }
            self.register_link(scheme, Arc::new(link));
        }
        self
    }

    /// Construct an [`RpcRegistry`] pre-populated with local UDS gateway links.
    pub fn with_gateway_links(gateway_socket: Option<PathBuf>) -> Self {
        let mut registry = Self::new();
        registry.register_gateway_links(gateway_socket);
        registry
    }
}

/// Resolve the local `ssh-mesh` gateway UDS socket path.
///
/// Honors `MESH_GATEWAY_SOCKET` and `SSH_MESH_SOCKET` when set and non-empty,
/// otherwise resolves the standard `ssh-mesh` service socket via
/// [`crate::paths::resolve_service_socket`].
pub fn resolve_gateway_socket() -> PathBuf {
    for key in ["MESH_GATEWAY_SOCKET", "SSH_MESH_SOCKET"] {
        if let Ok(value) = std::env::var(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    crate::paths::resolve_service_socket("ssh-mesh")
}

/// Internal [`RpcRegistry`] scheme key used for bare remote destinations (FQDNs,
/// IPv4, IPv6/VIP6) forwarded verbatim to `ssh-mesh`'s egress UDS gateway.
pub const GATEWAY_EGRESS_SCHEME: &str = "egress";

/// [`RpcLink`] that delegates remote destinations and URL schemes (`quic://`,
/// `udp://`, `dgram://`, `quic-dgram://`, `via://`, `uart://`, or bare FQDNs)
/// over `ssh-mesh`'s local Unix domain socket so lightweight clients stay
/// unprivileged and keyless.
#[derive(Clone, Debug)]
pub struct GatewayUdsLink {
    scheme: String,
    gateway_socket: Option<PathBuf>,
    streaming: bool,
    preserve_raw_target: bool,
}

impl GatewayUdsLink {
    /// Create an egress gateway link that forwards `target` verbatim in `record.to`
    /// without prepending a URL scheme (used for FQDNs, VIP6, and bare peer names).
    pub fn egress() -> Self {
        Self {
            scheme: GATEWAY_EGRESS_SCHEME.to_owned(),
            gateway_socket: None,
            streaming: true,
            preserve_raw_target: true,
        }
    }

    /// Create a streaming gateway link whose UDS connection is bridged by
    /// `ssh-mesh` to the remote transport.
    pub fn stream(scheme: impl Into<String>) -> Self {
        Self {
            scheme: scheme.into().to_ascii_lowercase(),
            gateway_socket: None,
            streaming: true,
            preserve_raw_target: false,
        }
    }

    /// Create a single-exchange / datagram gateway link (`dgram://`, `quic-dgram://`).
    pub fn datagram(scheme: impl Into<String>) -> Self {
        Self {
            scheme: scheme.into().to_ascii_lowercase(),
            gateway_socket: None,
            streaming: false,
            preserve_raw_target: false,
        }
    }

    /// Override the gateway UDS socket path instead of resolving via
    /// [`resolve_gateway_socket`].
    pub fn with_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.gateway_socket = Some(path.into());
        self
    }

    fn socket_path(&self) -> PathBuf {
        self.gateway_socket
            .clone()
            .unwrap_or_else(resolve_gateway_socket)
    }
}

fn is_seqpacket_socket_path(path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "fval") || crate::paths::seqpacket_is_connectable(path)
}

#[async_trait::async_trait]
impl RpcLink for GatewayUdsLink {
    fn default_encoding(&self) -> RpcEncoding {
        RpcEncoding::TaggedCbor
    }

    fn validate_encoding(&self, encoding: &RpcEncoding) -> Result<()> {
        anyhow::ensure!(
            *encoding == RpcEncoding::TaggedCbor,
            "gateway-forwarded {} endpoints require tagged-CBOR encoding (cbor)",
            if self.preserve_raw_target {
                "egress".to_owned()
            } else {
                format!("{}://", self.scheme)
            }
        );
        Ok(())
    }

    fn prepare_request(&self, target: &str, record: &mut TaggedRecord) {
        if record.to.is_none() {
            let dest = if self.preserve_raw_target {
                target.to_owned()
            } else {
                format!("{}://{}", self.scheme, target)
            };
            record.to = Some(Value::String(dest));
        }
    }

    #[cfg(unix)]
    async fn open_seqpacket(
        &self,
        target: &str,
    ) -> Result<Option<crate::seqpacket::UnixSeqpacket>> {
        if !self.streaming {
            return Ok(None);
        }
        let sock_path = self.socket_path();
        if !is_seqpacket_socket_path(&sock_path) {
            return Ok(None);
        }
        let socket = crate::seqpacket::UnixSeqpacket::connect(&sock_path)
            .await
            .with_context(|| {
                if self.preserve_raw_target {
                    format!(
                        "connect ssh-mesh gateway seqpacket {} for {target}",
                        sock_path.display()
                    )
                } else {
                    format!(
                        "connect ssh-mesh gateway seqpacket {} for {}://{}",
                        sock_path.display(),
                        self.scheme,
                        target
                    )
                }
            })?;
        Ok(Some(socket))
    }

    async fn open_stream(&self, target: &str) -> Result<Option<Box<dyn MeshStream>>> {
        if !self.streaming {
            return Ok(None);
        }
        #[cfg(unix)]
        {
            let sock_path = self.socket_path();
            if is_seqpacket_socket_path(&sock_path) {
                return Ok(None);
            }
            let stream = tokio::net::UnixStream::connect(&sock_path)
                .await
                .with_context(|| {
                    if self.preserve_raw_target {
                        format!(
                            "connect ssh-mesh gateway UDS {} for {target}",
                            sock_path.display()
                        )
                    } else {
                        format!(
                            "connect ssh-mesh gateway UDS {} for {}://{}",
                            sock_path.display(),
                            self.scheme,
                            target
                        )
                    }
                })?;
            Ok(Some(Box::new(stream)))
        }
        #[cfg(not(unix))]
        {
            let _ = target;
            bail!("gateway UDS forwarding is unsupported on this platform")
        }
    }

    async fn call(
        &self,
        target: &str,
        record: &TaggedRecord,
        catalog: Option<&TaggedCatalog>,
        encoding: &RpcEncoding,
        timeout: Duration,
    ) -> Result<Option<TaggedRecord>> {
        self.validate_encoding(encoding)?;
        let mut forwarded = record.clone();
        self.prepare_request(target, &mut forwarded);
        #[cfg(unix)]
        {
            let sock_path = self.socket_path();
            if is_seqpacket_socket_path(&sock_path) {
                let wire_record = catalog
                    .map(|cat| cat.prepare_cbor_record(&forwarded))
                    .unwrap_or_else(|| forwarded.clone());
                return tokio::time::timeout(
                    timeout,
                    call_seqpacket_record(&sock_path, &wire_record),
                )
                .await
                .with_context(|| {
                    format!(
                        "gateway seqpacket call to {}://{} timed out",
                        self.scheme, target
                    )
                })?;
            }
            let stream = tokio::net::UnixStream::connect(&sock_path)
                .await
                .with_context(|| {
                    format!(
                        "connect ssh-mesh gateway UDS {} for {}://{}",
                        sock_path.display(),
                        self.scheme,
                        target
                    )
                })?;
            tokio::time::timeout(
                timeout,
                call_stream(stream, &forwarded, catalog, &RpcEncoding::TaggedCbor),
            )
            .await
            .with_context(|| {
                format!(
                    "gateway UDS call to {}://{} timed out",
                    self.scheme, target
                )
            })?
        }
        #[cfg(not(unix))]
        {
            let _ = (forwarded, catalog, timeout);
            bail!("gateway UDS forwarding is unsupported on this platform")
        }
    }
}

/// Resolved transport and wire encoding for one RPC endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcEndpoint {
    pub transport: RpcTransport,
    pub encoding: RpcEncoding,
}

impl RpcEndpoint {
    /// Detect the transport and encoding for a local Unix-domain socket path.
    ///
    /// Conventionally named endpoints (`.fval`, `.mux.sock`, `.text`/`.txt`)
    /// select directly; generic names probe whether a live `SOCK_SEQPACKET`
    /// listener is bound before selecting `SOCK_STREAM` JSON-RPC.
    pub fn detect_unix(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        let lossy = path.to_string_lossy();
        if lossy.ends_with(".fval") {
            return Self {
                transport: RpcTransport::UdsSeqpacket(path.to_path_buf()),
                encoding: RpcEncoding::TaggedCbor,
            };
        }
        if lossy.ends_with(".mux.sock") {
            return Self {
                transport: RpcTransport::QuicMuxUds(path.to_path_buf()),
                encoding: RpcEncoding::TaggedCbor,
            };
        }
        if lossy.ends_with(".text") || lossy.ends_with(".txt") {
            return Self {
                transport: RpcTransport::UdsStream(path.to_path_buf()),
                encoding: RpcEncoding::Text,
            };
        }
        if crate::paths::seqpacket_is_connectable(path) {
            return Self {
                transport: RpcTransport::UdsSeqpacket(path.to_path_buf()),
                encoding: RpcEncoding::TaggedCbor,
            };
        }
        Self {
            transport: RpcTransport::UdsStream(path.to_path_buf()),
            encoding: RpcEncoding::JsonRpc,
        }
    }

    /// Detect the local endpoint for a logical service name using its `[Mesh]`
    /// service definition when configured, otherwise standard runtime sockets.
    pub fn detect_service(service: &str) -> Self {
        let resolver = LocalServiceResolver {
            ports: PortMap::default(),
        };
        if let Ok(Some(trails)) = resolver.resolve(service)
            && let Some(trail) = trails.first()
            && let Ok(endpoint) = RpcRegistry::default().from_trail(trail, None)
        {
            return endpoint;
        }
        Self::detect_unix(crate::paths::resolve_service_socket(service))
    }

    /// Parse an explicit destination URL or filesystem path using built-in
    /// local transports only (for external schemes use [`RpcRegistry::detect_destination`]).
    pub fn detect_destination(destination: &str, format_override: Option<&str>) -> Result<Self> {
        RpcRegistry::default().detect_destination(destination, format_override)
    }

    /// Resolve a CLI/gateway destination using built-in local transports only
    /// (for external schemes use [`RpcRegistry::resolve_destination`]).
    pub fn resolve_destination(
        destination: &str,
        format_override: Option<&str>,
    ) -> Result<Option<Self>> {
        RpcRegistry::default().resolve_destination(destination, format_override)
    }
}

/// Convert a [`TaggedRecord`] into a JSON-RPC 2.0 request envelope.
#[cfg(feature = "jsonl")]
pub fn json_rpc_request(
    record: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
) -> Result<Value> {
    let mut value = to_json(record, catalog);
    let object = value
        .as_object_mut()
        .context("tagged request did not project to a JSON object")?;
    let method = object
        .remove("method")
        .context("tagged request lacks method")?;
    let id = object.remove("id").unwrap_or(Value::Null);
    let mut request = Map::new();
    request.insert("jsonrpc".to_owned(), Value::String("2.0".to_owned()));
    request.insert("id".to_owned(), id);
    request.insert("method".to_owned(), method);
    request.insert("params".to_owned(), Value::Object(std::mem::take(object)));
    Ok(Value::Object(request))
}

/// Parse a JSON-RPC 2.0 response envelope into a correlated [`TaggedRecord`].
#[cfg(feature = "jsonl")]
pub fn json_rpc_response(value: Value) -> Result<TaggedRecord> {
    let object = value
        .as_object()
        .context("JSON-RPC response must be an object")?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        bail!("JSON-RPC response lacks jsonrpc=2.0")
    }
    let id = object
        .get("id")
        .cloned()
        .context("JSON-RPC response lacks id")?;
    match (object.get("result"), object.get("error")) {
        (Some(result), None) => Ok(TaggedRecord {
            id: Some(id),
            result: Some(result.clone()),
            ..Default::default()
        }),
        (None, Some(error)) => Ok(TaggedRecord {
            id: Some(id),
            error: Some(error.clone()),
            ..Default::default()
        }),
        _ => bail!("JSON-RPC response must contain exactly one of result or error"),
    }
}

/// Extract a service payload from a response [`TaggedRecord`], returning an
/// error for protocol-level errors or daemon `{"success": false}` responses.
pub fn unwrap_rpc_result(record: &TaggedRecord) -> Result<Value> {
    if let Some(error) = &record.error {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .or_else(|| error.as_str())
            .map(str::to_owned)
            .unwrap_or_else(|| error.to_string());
        bail!("{message}");
    }
    let result = record.result.clone().unwrap_or(Value::Null);
    if let Some(success) = result.get("success").and_then(Value::as_bool) {
        if success {
            return Ok(result.get("data").cloned().unwrap_or_else(|| json!({})));
        }
        let message = result
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("RPC failed")
            .to_owned();
        bail!("{message}");
    }
    Ok(result)
}

/// Execute one request/reply exchange over a reliable bidirectional stream
/// using a built-in [`RpcEncoding`].
pub async fn call_stream<S>(
    mut stream: S,
    record: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    encoding: &RpcEncoding,
) -> Result<Option<TaggedRecord>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let one_way = matches!(record.kind()?, RecordKind::Message);
    match encoding {
        RpcEncoding::TaggedCbor => {
            let wire_record = catalog
                .map(|cat| cat.prepare_cbor_record(record))
                .unwrap_or_else(|| record.clone());
            write_cbor_record(&mut stream, &wire_record).await?;
            if one_way {
                Ok(None)
            } else {
                read_cbor_record(&mut stream)
                    .await?
                    .context("stream closed before tagged-CBOR response")
                    .map(Some)
            }
        }
        #[cfg(feature = "jsonl")]
        RpcEncoding::JsonRpc => {
            let request = json_rpc_request(record, catalog)?;
            stream
                .write_all(serde_json::to_string(&request)?.as_bytes())
                .await?;
            stream.write_all(b"\n").await?;
            stream.flush().await?;
            if one_way {
                return Ok(None);
            }
            let mut line = String::new();
            BufReader::new(stream).read_line(&mut line).await?;
            if line.trim().is_empty() {
                bail!("stream closed before JSON-RPC response");
            }
            let response: Value =
                serde_json::from_str(line.trim()).context("decode JSON-RPC service response")?;
            json_rpc_response(response).map(Some)
        }
        #[cfg(feature = "jsonl")]
        RpcEncoding::Text => {
            let line = format_text_request_line(record, catalog);
            stream.write_all(line.as_bytes()).await?;
            stream.flush().await?;
            if one_way {
                return Ok(None);
            }
            let mut reply = String::new();
            BufReader::new(stream).read_line(&mut reply).await?;
            parse_text_response_line(&reply, record.id.clone().unwrap_or(Value::Null)).map(Some)
        }
        #[cfg(not(feature = "jsonl"))]
        RpcEncoding::JsonRpc | RpcEncoding::Text => {
            bail!("JSON-RPC/text encoding requires the mesh/jsonl feature (gateway/CLI only)")
        }
        RpcEncoding::Custom(name) => {
            bail!("custom RPC encoding {name:?} requires RpcRegistry::call_stream_with_encoding")
        }
    }
}

/// Execute one tagged-CBOR request/reply exchange (with optional `SCM_RIGHTS`
/// descriptors) over an `AF_UNIX` `SOCK_SEQPACKET` socket.
#[cfg(unix)]
pub async fn call_seqpacket(
    path: impl AsRef<Path>,
    record: &TaggedRecord,
    fds: &[RawFd],
) -> Result<Option<(TaggedRecord, Vec<OwnedFd>)>> {
    let socket = crate::seqpacket::UnixSeqpacket::connect(path.as_ref()).await?;
    let one_way = matches!(record.kind()?, RecordKind::Message);
    socket.send_cbor_record(record, fds).await?;
    if one_way {
        return Ok(None);
    }
    socket
        .recv_cbor_record()
        .await?
        .context("seqpacket endpoint closed without a response")
        .map(Some)
}

/// Execute one tagged-CBOR request/reply exchange over `SOCK_SEQPACKET` with no
/// passed or returned file descriptors.
#[cfg(unix)]
pub async fn call_seqpacket_record(
    path: impl AsRef<Path>,
    record: &TaggedRecord,
) -> Result<Option<TaggedRecord>> {
    crate::seqpacket::exchange_fval_record(path.as_ref(), record).await
}

/// Connect to and invoke an already-detected built-in [`RpcEndpoint`].
pub async fn call_endpoint(
    endpoint: &RpcEndpoint,
    record: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
) -> Result<Option<TaggedRecord>> {
    RpcRegistry::default()
        .call(endpoint, record, catalog, Duration::from_secs(9))
        .await
}

/// Default TCP port used by `qmux://HOST` endpoints when no port is given.
pub const DEFAULT_QMUX_TCP_PORT: u16 = 5229;

fn default_qmux_tcp_target(target: &str) -> String {
    if target.parse::<std::net::SocketAddr>().is_ok() {
        return target.to_owned();
    }
    if target.parse::<std::net::Ipv6Addr>().is_ok() {
        return format!("[{target}]:{DEFAULT_QMUX_TCP_PORT}");
    }
    if target.starts_with('[') {
        if target.contains("]:") {
            return target.to_owned();
        }
        return format!("{target}:{DEFAULT_QMUX_TCP_PORT}");
    }
    if target.contains(':') {
        return target.to_owned();
    }
    format!("{target}:{DEFAULT_QMUX_TCP_PORT}")
}

/// Extract the filesystem path from a UDS/QMUX target string when applicable.
pub fn unix_path(target: &str) -> Option<&str> {
    target
        .strip_prefix("unix://")
        .or_else(|| {
            target
                .strip_prefix("qmux://")
                .or_else(|| target.strip_prefix("mux+unix://"))
                .filter(|rest| rest.starts_with('/') || rest.starts_with("./"))
        })
        .or_else(|| (target.starts_with('/') || target.starts_with("./")).then_some(target))
}

/// Derive ordered catalog candidate component names from a target address and
/// optional dotted method name.
pub fn catalog_components_for_target(target: &str, method: Option<&str>) -> Vec<String> {
    let mut components = Vec::new();
    let mut push_unique = |candidate: String| {
        if !candidate.is_empty() && !components.iter().any(|existing| existing == &candidate) {
            components.push(candidate);
        }
    };

    if let Some((prefix, _)) = method.and_then(|value| value.split_once('.')) {
        push_unique(prefix.to_owned());
    }

    if let Some(path) = unix_path(target) {
        let path = Path::new(path);
        if let (Some(parent), Some(file)) = (
            path.parent(),
            path.file_name().and_then(|name| name.to_str()),
        ) && let Some(service) = parent.file_name().and_then(|name| name.to_str())
        {
            if file == "mesh.sock" || file == "mesh.mux.sock" || file.starts_with("mesh.sock.") {
                push_unique(service.to_owned());
            } else if let Some(endpoint) = file
                .strip_suffix(".sock.fval")
                .or_else(|| file.strip_suffix(".mux.sock"))
                .or_else(|| file.strip_suffix(".sock"))
            {
                push_unique(format!("{endpoint}.{service}"));
                push_unique(service.to_owned());
            }
        }
    } else if !target.contains("://") {
        push_unique(target.to_owned());
    }

    components
}

/// Resolve an installed [`TaggedCatalog`] for a target endpoint/service and
/// optional method name, returning `Ok(None)` when none of the derived
/// components have an installed schema.
pub fn resolve_catalog_for_target(
    target: &str,
    method: Option<&str>,
) -> Result<Option<Arc<TaggedCatalog>>> {
    let resolver = service_catalog_resolver();
    let mut lookup_error = None;
    for component in catalog_components_for_target(target, method) {
        for candidate in [component.clone(), format!("xip-{component}")] {
            match resolver.resolve(&candidate) {
                Some(Ok(resolved)) => return Ok(Some(resolved.catalog.clone())),
                Some(Err(error)) => lookup_error = Some(error),
                None => {}
            }
        }
    }
    if let Some(method_name) = method {
        match resolver.resolve_method(method_name) {
            Some(Ok(resolved)) => return Ok(Some(resolved.catalog.clone())),
            Some(Err(error)) if lookup_error.is_none() => lookup_error = Some(error),
            _ => {}
        }
    }
    match lookup_error {
        Some(error) => Err(error),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tagged::NameOrTag;
    use crate::wire::{TaggedRecordHandler, response_ok, serve_cbor_session};
    #[cfg(feature = "jsonl")]
    use crate::wire::serve_line_session;

    struct FixedHandler(Value);

    #[async_trait::async_trait]
    impl TaggedRecordHandler for FixedHandler {
        async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
            assert_eq!(record.component, NameOrTag::Name("svc".to_owned()));
            assert_eq!(record.method, NameOrTag::Name("ping".to_owned()));
            Ok(Some(response_ok(
                record.id.expect("request id"),
                self.0.clone(),
            )))
        }
    }

    #[test]
    fn parse_rpc_url_accepts_arbitrary_schemes_without_hardcoding() {
        assert_eq!(
            parse_rpc_url("dgram://127.0.0.1:3339"),
            Some(RpcUrl {
                scheme: "dgram",
                target: "127.0.0.1:3339",
            })
        );
        assert_eq!(
            parse_rpc_url("quic-dgram://[fe80::1%wlan0]:3339"),
            Some(RpcUrl {
                scheme: "quic-dgram",
                target: "[fe80::1%wlan0]:3339",
            })
        );
        assert_eq!(parse_rpc_url("1bad://host"), None);
        assert_eq!(parse_rpc_url("quic://"), None);
        assert_eq!(parse_rpc_url("/run/mesh/lmesh/mesh.sock"), None);
    }

    #[test]
    fn detect_destination_selects_transport_and_encoding_and_rejects_mismatches() {
        assert_eq!(
            RpcEndpoint::detect_destination("unix:///run/mesh/demo.sock.fval", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::UdsSeqpacket("/run/mesh/demo.sock.fval".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("/run/mesh/demo.sock", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::UdsStream("/run/mesh/demo.sock".into()),
                encoding: RpcEncoding::JsonRpc,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("/run/mesh/demo.text", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::UdsStream("/run/mesh/demo.text".into()),
                encoding: RpcEncoding::Text,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("qmux:///run/mesh/lmesh/mesh.mux.sock", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::QuicMuxUds("/run/mesh/lmesh/mesh.mux.sock".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("mux+unix:///run/mesh/lmesh/mesh.mux.sock", None)
                .unwrap(),
            RpcEndpoint {
                transport: RpcTransport::QuicMuxUds("/run/mesh/lmesh/mesh.mux.sock".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("qmux://127.0.0.1", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::QuicMuxTcp("127.0.0.1:5229".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("qmux://[::1]", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::QuicMuxTcp("[::1]:5229".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("qmux://127.0.0.1:6000", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::QuicMuxTcp("127.0.0.1:6000".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        let mut gateway_registry = RpcRegistry::default();
        gateway_registry.register_gateway_links(None);
        for url in ["via://127.0.0.1:3339:02", "quic://127.0.0.1:5228"] {
            assert!(gateway_registry.resolve_destination(url, None).unwrap().is_some(), "{url}");
        }
        assert_eq!(
            RpcEndpoint::detect_destination("tcp://127.0.0.1:9000", Some("text")).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::Tcp("127.0.0.1:9000".into()),
                encoding: RpcEncoding::Text,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("tcp://127.0.0.1:9000", Some("jsonl")).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::Tcp("127.0.0.1:9000".into()),
                encoding: RpcEncoding::JsonRpc,
            }
        );
        assert_eq!(
            RpcEndpoint::detect_destination("http://127.0.0.1:8080/mcp", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::Http("http://127.0.0.1:8080/mcp".into()),
                encoding: RpcEncoding::JsonRpc,
            }
        );
        assert!(
            RpcEndpoint::detect_destination("unix:///run/mesh/demo.sock.fval", Some("json-rpc"))
                .is_err()
        );
        assert!(RpcEndpoint::detect_destination("http://127.0.0.1:8080", Some("cbor")).is_err());
        assert!(RpcEndpoint::detect_destination("quic://127.0.0.1:3339", None).is_err());
        assert!(RpcEndpoint::detect_destination("tcp://127.0.0.1:9000", Some("cbor-dgram")).is_err());
        assert!(RpcEndpoint::detect_destination("tcp://127.0.0.1:9000", Some("dgram")).is_err());
    }

    #[tokio::test]
    async fn registry_registers_external_links_and_encodings_without_builtin_deps() {
        struct EchoDgramLink;

        #[async_trait::async_trait]
        impl RpcLink for EchoDgramLink {
            async fn call(
                &self,
                target: &str,
                record: &TaggedRecord,
                _catalog: Option<&TaggedCatalog>,
                _encoding: &RpcEncoding,
                _timeout: Duration,
            ) -> Result<Option<TaggedRecord>> {
                Ok(Some(response_ok(
                    record.id.clone().unwrap_or_else(|| json!(0)),
                    json!({"link": "dgram", "target": target, "method": record.method.text()}),
                )))
            }
        }

        struct UpperTextCodec;

        #[async_trait::async_trait]
        impl RpcEncodingCodec for UpperTextCodec {
            async fn call_stream(
                &self,
                mut stream: Box<dyn MeshStream>,
                record: &TaggedRecord,
                _catalog: Option<&TaggedCatalog>,
            ) -> Result<Option<TaggedRecord>> {
                let msg = format!("{}.{}\n", record.component.text(), record.method.text())
                    .to_ascii_uppercase();
                stream.write_all(msg.as_bytes()).await?;
                stream.flush().await?;
                let mut reply = String::new();
                BufReader::new(stream).read_line(&mut reply).await?;
                Ok(Some(response_ok(
                    record.id.clone().unwrap_or_else(|| json!(0)),
                    json!({"line": reply.trim()}),
                )))
            }
        }

        let mut registry = RpcRegistry::new();
        registry
            .register_link("custom-dgram", Arc::new(EchoDgramLink))
            .register_encoding("upper-text", Arc::new(UpperTextCodec));

        let dgram_ep = registry
            .resolve_destination("custom-dgram://peer-a:3339", None)
            .unwrap()
            .expect("registered link should resolve");
        assert_eq!(
            dgram_ep,
            RpcEndpoint {
                transport: RpcTransport::Custom {
                    scheme: "custom-dgram".to_owned(),
                    target: "peer-a:3339".to_owned(),
                },
                encoding: RpcEncoding::TaggedCbor,
            }
        );
        let dgram_reply = registry
            .call(
                &dgram_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("svc".to_owned()),
                    method: NameOrTag::Name("ping".to_owned()),
                    id: Some(json!(9)),
                    ..Default::default()
                },
                None,
                Duration::from_secs(1),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            unwrap_rpc_result(&dgram_reply).unwrap(),
            json!({"link": "dgram", "target": "peer-a:3339", "method": "ping"})
        );

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("upper.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            BufReader::new(read).read_line(&mut line).await.unwrap();
            assert_eq!(line, "SVC.PING\n");
            write.write_all(b"PONG\n").await.unwrap();
            write.flush().await.unwrap();
        });

        let custom_ep = registry
            .detect_destination(&sock_path.to_string_lossy(), Some("upper-text"))
            .unwrap();
        assert_eq!(
            custom_ep.encoding,
            RpcEncoding::Custom("upper-text".to_owned())
        );
        let codec_reply = registry
            .call(
                &custom_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("svc".to_owned()),
                    method: NameOrTag::Name("ping".to_owned()),
                    id: Some(json!(10)),
                    ..Default::default()
                },
                None,
                Duration::from_secs(1),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unwrap_rpc_result(&codec_reply).unwrap(), json!({"line": "PONG"}));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn gateway_uds_link_sets_destination_and_forwards_over_uds() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("gateway.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let req = read_cbor_record(&mut stream).await.unwrap().unwrap();
                let to = req.to.clone().unwrap_or(Value::Null);
                let reply = response_ok(
                    req.id.unwrap(),
                    json!({"forwarded_to": to, "method": req.method.text()}),
                );
                write_cbor_record(&mut stream, &reply).await.unwrap();
            }
        });

        let registry = RpcRegistry::with_gateway_links(Some(sock_path));
        let quic_ep = registry
            .resolve_destination("quic://peer-a:3339", None)
            .unwrap()
            .unwrap();
        let quic_reply = registry
            .call(
                &quic_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("sys".to_owned()),
                    method: NameOrTag::Name("status".to_owned()),
                    id: Some(json!(1)),
                    ..Default::default()
                },
                None,
                Duration::from_secs(1),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            unwrap_rpc_result(&quic_reply).unwrap(),
            json!({"forwarded_to": "quic://peer-a:3339", "method": "status"})
        );

        let dgram_ep = registry
            .resolve_destination("dgram://peer-b:3339", None)
            .unwrap()
            .unwrap();
        let dgram_reply = registry
            .call(
                &dgram_ep,
                &TaggedRecord {
                    component: NameOrTag::Name("wifi".to_owned()),
                    method: NameOrTag::Name("info".to_owned()),
                    id: Some(json!(2)),
                    ..Default::default()
                },
                None,
                Duration::from_secs(1),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            unwrap_rpc_result(&dgram_reply).unwrap(),
            json!({"forwarded_to": "dgram://peer-b:3339", "method": "info"})
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn detect_unix_probes_live_seqpacket_even_without_cbor_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let live_seq = dir.path().join("live.sock");
        let _seq_listener = crate::seqpacket::UnixSeqpacketListener::bind(&live_seq).unwrap();
        assert_eq!(
            RpcEndpoint::detect_unix(&live_seq),
            RpcEndpoint {
                transport: RpcTransport::UdsSeqpacket(live_seq),
                encoding: RpcEncoding::TaggedCbor,
            }
        );

        let stream_sock = dir.path().join("stream.sock");
        let _stream_listener = tokio::net::UnixListener::bind(&stream_sock).unwrap();
        assert_eq!(
            RpcEndpoint::detect_unix(&stream_sock),
            RpcEndpoint {
                transport: RpcTransport::UdsStream(stream_sock),
                encoding: RpcEncoding::JsonRpc,
            }
        );
    }

    #[cfg(not(feature = "jsonl"))]
    #[tokio::test]
    async fn detect_unix_is_feature_independent_and_call_stream_gates_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("demo.sock");
        let text = dir.path().join("demo.text");
        assert_eq!(RpcEndpoint::detect_unix(&sock).encoding, RpcEncoding::JsonRpc);
        assert_eq!(RpcEndpoint::detect_unix(&text).encoding, RpcEncoding::Text);

        let record = TaggedRecord {
            component: NameOrTag::Name("svc".to_owned()),
            method: NameOrTag::Name("ping".to_owned()),
            id: Some(json!(1)),
            ..Default::default()
        };
        for encoding in [RpcEncoding::JsonRpc, RpcEncoding::Text] {
            let (client, _server) = tokio::io::duplex(256);
            let err = call_stream(client, &record, None, &encoding)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("mesh/jsonl"),
                "unexpected error for {encoding:?}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn call_endpoint_dispatches_seqpacket_cbor_and_stream_jsonrpc_and_text() {
        let dir = tempfile::tempdir().unwrap();

        // 1. UdsSeqpacket + TaggedCbor
        let seq_path = dir.path().join("svc.sock.fval");
        let seq_listener = crate::seqpacket::UnixSeqpacketListener::bind(&seq_path).unwrap();
        let seq_server = tokio::spawn(async move {
            let sock = seq_listener.accept().await.unwrap();
            let (req, fds) = sock.recv_cbor_record().await.unwrap().unwrap();
            assert!(fds.is_empty());
            assert_eq!(req.method, NameOrTag::Name("ping".to_owned()));
            sock.send_cbor_record(
                &crate::wire::response_ok(req.id.unwrap(), json!({"success": true, "data": {"n": 1}})),
                &[],
            )
            .await
            .unwrap();
        });
        let seq_reply = call_endpoint(
            &RpcEndpoint::detect_unix(&seq_path),
            &TaggedRecord {
                component: NameOrTag::Name("svc".to_owned()),
                method: NameOrTag::Name("ping".to_owned()),
                id: Some(json!(1)),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(unwrap_rpc_result(&seq_reply).unwrap(), json!({"n": 1}));
        seq_server.await.unwrap();

        // 2. UdsStream + JsonRpc
        #[cfg(feature = "jsonl")]
        {
            let json_path = dir.path().join("svc.sock");
            let json_listener = tokio::net::UnixListener::bind(&json_path).unwrap();
            let json_server = tokio::spawn(async move {
                let (stream, _) = json_listener.accept().await.unwrap();
                let (read, mut write) = stream.into_split();
                let mut line = String::new();
                BufReader::new(read).read_line(&mut line).await.unwrap();
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                assert_eq!(req["jsonrpc"], "2.0");
                assert_eq!(req["method"], "svc.ping");
                let resp = json!({"jsonrpc": "2.0", "id": req["id"], "result": {"n": 2}});
                write
                    .write_all(format!("{resp}\n").as_bytes())
                    .await
                    .unwrap();
                write.flush().await.unwrap();
            });
            let json_reply = call_endpoint(
                &RpcEndpoint::detect_unix(&json_path),
                &TaggedRecord {
                    component: NameOrTag::Name("svc".to_owned()),
                    method: NameOrTag::Name("ping".to_owned()),
                    id: Some(json!(2)),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(unwrap_rpc_result(&json_reply).unwrap(), json!({"n": 2}));
            json_server.await.unwrap();

            // 3. UdsStream + Text (via wire::serve_line_session)
            let text_path = dir.path().join("svc.text");
            let text_listener = tokio::net::UnixListener::bind(&text_path).unwrap();
            let text_server = tokio::spawn(async move {
                let (mut stream, _) = text_listener.accept().await.unwrap();
                serve_line_session(&mut stream, &FixedHandler(json!({"n": 3})), None)
                    .await
                    .unwrap();
            });
            let text_reply = call_endpoint(
                &RpcEndpoint::detect_unix(&text_path),
                &TaggedRecord {
                    component: NameOrTag::Name("svc".to_owned()),
                    method: NameOrTag::Name("ping".to_owned()),
                    id: Some(json!(3)),
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(unwrap_rpc_result(&text_reply).unwrap(), json!({"n": 3}));
            text_server.await.unwrap();
        }

        // 4. UdsStream + TaggedCbor (self-delimiting CBOR stream via wire::serve_cbor_session)
        let stream_cbor_path = dir.path().join("stream_cbor.sock");
        let sc_listener = tokio::net::UnixListener::bind(&stream_cbor_path).unwrap();
        let sc_server = tokio::spawn(async move {
            let (mut stream, _) = sc_listener.accept().await.unwrap();
            serve_cbor_session(&mut stream, &FixedHandler(json!({"n": 4})))
                .await
                .unwrap();
        });
        let sc_reply = call_endpoint(
            &RpcEndpoint {
                transport: RpcTransport::UdsStream(stream_cbor_path),
                encoding: RpcEncoding::TaggedCbor,
            },
            &TaggedRecord {
                component: NameOrTag::Name("svc".to_owned()),
                method: NameOrTag::Name("ping".to_owned()),
                id: Some(json!(4)),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(unwrap_rpc_result(&sc_reply).unwrap(), json!({"n": 4}));
        sc_server.await.unwrap();
    }

    #[test]
    fn catalog_components_match_conventional_sockets_and_method_prefixes() {
        assert_eq!(
            catalog_components_for_target("/run/mesh/lmesh/mesh.sock.fval", None),
            ["lmesh"]
        );
        assert_eq!(
            catalog_components_for_target("unix:///run/mesh/lmesh/mesh.sock", None),
            ["lmesh"]
        );
        assert_eq!(
            catalog_components_for_target("qmux:///run/mesh/lmesh/mesh.mux.sock", None),
            ["lmesh"]
        );
        assert_eq!(
            catalog_components_for_target("/run/mesh/example/demo.sock.fval", None),
            ["demo.example", "example"]
        );
        assert_eq!(
            catalog_components_for_target("qmux:///run/mesh/example/demo.mux.sock", None),
            ["demo.example", "example"]
        );
        assert_eq!(
            catalog_components_for_target("demo.example", None),
            ["demo.example"]
        );
        assert_eq!(
            catalog_components_for_target("/run/mesh/lmesh/mesh.sock", Some("mesh-init.status")),
            ["mesh-init", "lmesh"]
        );
        assert_eq!(
            catalog_components_for_target("/var/run/custom/gateway.socket", None),
            Vec::<String>::new()
        );
        assert_eq!(
            catalog_components_for_target("/var/run/custom/gateway.socket", Some("custom.ping")),
            ["custom"]
        );
    }

    #[test]
    fn gateway_registry_routes_fqdns_and_vip6_to_egress_preserving_raw_dest() {
        let registry = RpcRegistry::with_gateway_links(None);

        // FQDNs (with dots) and IPv6/VIP6 route to ssh-mesh egress without inventing mesh://.
        for dest in ["lora1.mesh", "node.example.com", "fc00::1234", "10.0.0.5"] {
            let endpoint = registry
                .resolve_destination(dest, None)
                .unwrap()
                .unwrap_or_else(|| panic!("expected egress endpoint for {dest}"));
            assert_eq!(
                endpoint,
                RpcEndpoint {
                    transport: RpcTransport::Custom {
                        scheme: GATEWAY_EGRESS_SCHEME.to_owned(),
                        target: dest.to_owned(),
                    },
                    encoding: RpcEncoding::TaggedCbor,
                }
            );
            let mut rec = TaggedRecord {
                component: NameOrTag::Name("sys".to_owned()),
                method: NameOrTag::Name("status".to_owned()),
                id: Some(json!(1)),
                ..Default::default()
            };
            let link = registry.link(GATEWAY_EGRESS_SCHEME).unwrap();
            link.prepare_request(dest, &mut rec);
            assert_eq!(rec.to, Some(json!(dest)));
        }

        // Full paths stay local UDS.
        assert_eq!(
            registry
                .resolve_destination("/run/mesh/demo/mesh.sock.fval", None)
                .unwrap()
                .unwrap(),
            RpcEndpoint {
                transport: RpcTransport::UdsSeqpacket("/run/mesh/demo/mesh.sock.fval".into()),
                encoding: RpcEncoding::TaggedCbor,
            }
        );

        // Unknown single-label names (no dots), user@host, and ssh:// stay None (SSH fallback).
        assert!(
            registry
                .resolve_destination("nonexistent-local-svc", None)
                .unwrap()
                .is_none()
        );
        assert!(
            registry
                .resolve_destination("root@lora1.mesh", None)
                .unwrap()
                .is_none()
        );
        assert!(
            registry
                .resolve_destination("ssh://lora1.mesh", None)
                .unwrap()
                .is_none()
        );
    }
}
