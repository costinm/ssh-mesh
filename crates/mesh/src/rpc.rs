//! Shared RPC transport and encoding detection and dispatch.
//!
//! `crates/mesh` owns protocol detection and translation across the workspace's
//! supported wire formats (`TaggedCbor` over `SOCK_SEQPACKET` or streams,
//! `JsonRpc`, and structured `Text`), so gateways and CLI tools detect an
//! endpoint's transport and encoding once and keep using it without ad-hoc
//! fallbacks.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::{
    catalog::service_catalog_resolver,
    resolve::{
        Address, ExplicitResolver, LocalServiceResolver, PortMap, Protocol, Resolver, Resolvers,
        Trail,
    },
    tagged::{RecordKind, TaggedCatalog, TaggedRecord, to_json},
    wire::{
        format_text_request_line, parse_text_response_line, read_cbor_record, write_cbor_record,
    },
};

#[cfg(unix)]
use std::os::fd::{OwnedFd, RawFd};

/// Wire encoding spoken over a resolved RPC transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcEncoding {
    TaggedCbor,
    JsonRpc,
    Text,
}

impl RpcEncoding {
    /// Parse an explicit encoding name from configuration or CLI flags.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "cbor" | "tagged-cbor" => Ok(Self::TaggedCbor),
            "json-rpc" | "jsonl" | "json" => Ok(Self::JsonRpc),
            "text" => Ok(Self::Text),
            "mux" => bail!("mux selects a transport, not an RPC encoding"),
            other => bail!(
                "unsupported RPC encoding {other:?}; use auto, cbor, json-rpc, jsonl, or text"
            ),
        }
    }

    /// Canonical kebab-case identifier used in diagnostics and REST metadata.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TaggedCbor => "tagged-cbor",
            Self::JsonRpc => "json-rpc",
            Self::Text => "text",
        }
    }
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
    /// Conventionally named endpoints (`.cbor`, `.mux.sock`, `.text`/`.txt`)
    /// select directly; generic names probe whether a live `SOCK_SEQPACKET`
    /// listener is bound before selecting `SOCK_STREAM` JSON-RPC.
    pub fn detect_unix(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        let lossy = path.to_string_lossy();
        if lossy.ends_with(".cbor") {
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
            && let Ok(endpoint) = Self::from_trail(trail, None)
        {
            return endpoint;
        }
        Self::detect_unix(crate::paths::resolve_service_socket(service))
    }

    /// Parse an explicit destination URL or filesystem path and validate any
    /// requested encoding override without falling back to another transport.
    pub fn detect_destination(destination: &str, format_override: Option<&str>) -> Result<Self> {
        let (transport, default_encoding) =
            if destination.starts_with("http://") || destination.starts_with("https://") {
                (
                    RpcTransport::Http(destination.to_owned()),
                    RpcEncoding::JsonRpc,
                )
            } else if let Some(rest) = destination.strip_prefix("qmux://") {
                if rest.starts_with('/') || rest.starts_with("./") {
                    (
                        RpcTransport::QuicMuxUds(PathBuf::from(rest)),
                        RpcEncoding::TaggedCbor,
                    )
                } else {
                    (
                        RpcTransport::QuicMuxTcp(rest.to_owned()),
                        RpcEncoding::TaggedCbor,
                    )
                }
            } else if let Some(addr) = destination.strip_prefix("tcp://") {
                (RpcTransport::Tcp(addr.to_owned()), RpcEncoding::JsonRpc)
            } else if let Some(path) = destination.strip_prefix("unix://") {
                let detected = Self::detect_unix(path);
                (detected.transport, detected.encoding)
            } else if destination.starts_with('/') || destination.starts_with("./") {
                let detected = Self::detect_unix(destination);
                (detected.transport, detected.encoding)
            } else {
                bail!("unsupported RPC destination {destination:?}")
            };

        let encoding = match format_override.filter(|value| !value.is_empty()) {
            None | Some("auto") => default_encoding,
            Some(value) => RpcEncoding::parse(value)?,
        };

        match (&transport, encoding) {
            (RpcTransport::UdsSeqpacket(_), encoding) if encoding != RpcEncoding::TaggedCbor => {
                bail!("SOCK_SEQPACKET endpoint requires tagged-CBOR encoding")
            }
            (RpcTransport::Http(_), encoding) if encoding != RpcEncoding::JsonRpc => {
                bail!("HTTP RPC currently uses JSON-RPC encoding")
            }
            _ => {}
        }

        Ok(Self {
            transport,
            encoding,
        })
    }

    /// Resolve a CLI/gateway destination (logical service name or explicit URL)
    /// into an [`RpcEndpoint`], returning `Ok(None)` when the target is an SSH host.
    pub fn resolve_destination(
        destination: &str,
        format_override: Option<&str>,
    ) -> Result<Option<Self>> {
        if destination.starts_with("qmux://")
            || destination.starts_with("http://")
            || destination.starts_with("https://")
        {
            return Self::detect_destination(destination, format_override).map(Some);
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
            Protocol::Quic => bail!(
                "{destination} is a QUIC endpoint; mesh has no QUIC opener (an embedding application registers one)"
            ),
            Protocol::Jsonl | Protocol::Cbor | Protocol::Http | Protocol::Https => {
                Self::from_trail(trail, format_override).map(Some)
            }
        }
    }

    fn from_trail(trail: &Trail, format_override: Option<&str>) -> Result<Self> {
        let explicit_override = match format_override {
            None | Some("") | Some("auto") => None,
            other => other,
        };
        let meta_format = trail
            .first_hop()
            .metadata
            .get("format")
            .map(String::as_str);
        let default_tag = (trail.protocol() == Protocol::Cbor).then_some("cbor");
        let effective = explicit_override.or(meta_format).or(default_tag);
        Self::detect_destination(&trail.url(), effective)
    }
}

/// Convert a [`TaggedRecord`] into a JSON-RPC 2.0 request envelope.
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
/// using `encoding`.
pub async fn call_stream<S>(
    mut stream: S,
    record: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
    encoding: RpcEncoding,
) -> Result<Option<TaggedRecord>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let one_way = matches!(record.kind()?, RecordKind::Message);
    match encoding {
        RpcEncoding::TaggedCbor => {
            write_cbor_record(&mut stream, record).await?;
            if one_way {
                Ok(None)
            } else {
                read_cbor_record(&mut stream)
                    .await?
                    .context("stream closed before tagged-CBOR response")
                    .map(Some)
            }
        }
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
    let Some((reply, fds)) = call_seqpacket(path, record, &[]).await? else {
        return Ok(None);
    };
    anyhow::ensure!(fds.is_empty(), "unexpected file descriptors in RPC reply");
    Ok(Some(reply))
}

/// Connect to and invoke an already-detected [`RpcEndpoint`].
pub async fn call_endpoint(
    endpoint: &RpcEndpoint,
    record: &TaggedRecord,
    catalog: Option<&TaggedCatalog>,
) -> Result<Option<TaggedRecord>> {
    match &endpoint.transport {
        RpcTransport::UdsSeqpacket(path) => {
            anyhow::ensure!(
                endpoint.encoding == RpcEncoding::TaggedCbor,
                "SOCK_SEQPACKET endpoint requires tagged-CBOR encoding"
            );
            #[cfg(unix)]
            {
                call_seqpacket_record(path, record).await
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                bail!("AF_UNIX SOCK_SEQPACKET is unsupported on this platform")
            }
        }
        RpcTransport::UdsStream(path) => {
            #[cfg(unix)]
            {
                let stream = tokio::net::UnixStream::connect(path)
                    .await
                    .with_context(|| format!("connect UDS stream {}", path.display()))?;
                call_stream(stream, record, catalog, endpoint.encoding).await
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
            call_stream(stream, record, catalog, endpoint.encoding).await
        }
        RpcTransport::QuicMuxTcp(addr) => {
            let (client, _acceptor) = crate::client::QuicMuxClient::connect_tcp(addr).await?;
            let stream = client.open_mux_stream().await?;
            call_stream(stream, record, catalog, endpoint.encoding).await
        }
        RpcTransport::Tcp(addr) => {
            let stream = tokio::net::TcpStream::connect(addr)
                .await
                .with_context(|| format!("connect TCP {addr}"))?;
            call_stream(stream, record, catalog, endpoint.encoding).await
        }
        RpcTransport::Http(url) => {
            bail!("HTTP endpoint {url} requires an HTTP client")
        }
    }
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
                .strip_suffix(".sock.cbor")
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
    let mut lookup_error = None;
    for component in catalog_components_for_target(target, method) {
        match service_catalog_resolver().resolve(&component) {
            Some(Ok(resolved)) => return Ok(Some(resolved.catalog.clone())),
            Some(Err(error)) => lookup_error = Some(error),
            None => {}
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
    use crate::wire::{TaggedRecordHandler, response_ok, serve_cbor_session, serve_line_session};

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
    fn detect_destination_selects_transport_and_encoding_and_rejects_mismatches() {
        assert_eq!(
            RpcEndpoint::detect_destination("unix:///run/mesh/demo.sock.cbor", None).unwrap(),
            RpcEndpoint {
                transport: RpcTransport::UdsSeqpacket("/run/mesh/demo.sock.cbor".into()),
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
            RpcEndpoint::detect_destination("unix:///run/mesh/demo.sock.cbor", Some("json-rpc"))
                .is_err()
        );
        assert!(RpcEndpoint::detect_destination("http://127.0.0.1:8080", Some("cbor")).is_err());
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

    #[tokio::test]
    async fn call_endpoint_dispatches_seqpacket_cbor_and_stream_jsonrpc_and_text() {
        let dir = tempfile::tempdir().unwrap();

        // 1. UdsSeqpacket + TaggedCbor
        let seq_path = dir.path().join("svc.sock.cbor");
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
            catalog_components_for_target("/run/mesh/lmesh/mesh.sock.cbor", None),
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
            catalog_components_for_target("/run/mesh/example/demo.sock.cbor", None),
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
}
