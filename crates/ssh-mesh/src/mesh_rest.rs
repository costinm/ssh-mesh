//! Generic REST adapter for tagged mesh records.
//!
//! This module deliberately depends only on the public `mesh` record/handler
//! APIs.  Services may be embedded (direct handler lookup) or reached over any
//! [`MeshServiceBackend`] transport (UDS stream/seqpacket or QUIC/UDP); neither
//! path knows about DMesh, local radio, or Android.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use anyhow::{Context, Result, bail};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use mesh::{
    catalog::{ResolvedCatalog, service_catalog_resolver},
    cbor::{decode_record, encode_record},
    message::format_text_response,
    tagged::{TaggedRecord, record_from_json, to_json},
    wire::TaggedRecordHandler,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;

#[derive(Clone)]
pub enum MeshServiceBackend {
    Direct(Arc<dyn TaggedRecordHandler>),
    UdsStream(PathBuf),
    UdsSeqpacket(PathBuf),
    QuicUdp(String),
}

pub use mesh::rpc::RpcEncoding as MeshServiceEncoding;

impl MeshServiceBackend {
    /// Parse a target address or URL (`quic://host:port`, `udp://host:port`,
    /// `seqpacket:///path`, `unix:///path`, or `/path/to/sock[.fval|.text]`)
    /// into an orthogonal backend transport and wire encoding.
    pub fn parse_target(target: &str) -> Result<(Self, MeshServiceEncoding)> {
        let target = target.trim();
        if target.is_empty() {
            bail!("mesh service target cannot be empty");
        }
        let detect_unix_backend = |path: &str| -> Result<(Self, MeshServiceEncoding)> {
            let path = path.trim();
            if path.is_empty() {
                bail!("unix mesh service path cannot be empty");
            }
            let endpoint = mesh::rpc::RpcEndpoint::detect_unix(path);
            let backend = match endpoint.transport {
                mesh::rpc::RpcTransport::UdsSeqpacket(p) => Self::UdsSeqpacket(p),
                mesh::rpc::RpcTransport::UdsStream(p) => Self::UdsStream(p),
                other => bail!("unsupported unix mesh service transport {other:?}"),
            };
            Ok((backend, endpoint.encoding))
        };
        if let Some(url) = mesh::rpc::parse_rpc_url(target) {
            return match url.scheme.to_ascii_lowercase().as_str() {
                "quic" | "udp" => {
                    let addr = url.target.trim();
                    if addr.is_empty() || addr.starts_with('/') {
                        bail!(
                            "invalid {} target {target:?}; expected host:port",
                            url.scheme
                        );
                    }
                    Ok((Self::QuicUdp(addr.to_owned()), MeshServiceEncoding::TaggedCbor))
                }
                "seqpacket" => {
                    let path = url.target.trim();
                    if path.is_empty() {
                        bail!("seqpacket mesh service path cannot be empty");
                    }
                    Ok((
                        Self::UdsSeqpacket(PathBuf::from(path)),
                        MeshServiceEncoding::TaggedCbor,
                    ))
                }
                "unix" => detect_unix_backend(url.target),
                other => bail!("unsupported mesh service target scheme {other:?} in {target:?}"),
            };
        }
        if target.contains("://") {
            bail!("invalid mesh service target URL {target:?}");
        }
        detect_unix_backend(target)
    }
}

#[derive(Clone)]
pub struct MeshService {
    pub backend: MeshServiceBackend,
    /// Native service encoding from the explicit gateway route.
    pub encoding: MeshServiceEncoding,
    /// Component used for lazy client-side schema lookup. Raw numeric JSON and
    /// CBOR remain usable when no catalog is installed.
    pub component: String,
}

#[derive(Clone)]
pub struct MeshServiceRegistry {
    services: Arc<RwLock<HashMap<String, MeshService>>>,
    api_key: Arc<RwLock<Option<String>>>,
    next_request_id: Arc<AtomicU64>,
}

impl Default for MeshServiceRegistry {
    fn default() -> Self {
        let registry = Self {
            services: Arc::new(RwLock::new(HashMap::new())),
            api_key: Arc::new(RwLock::new(None)),
            next_request_id: Arc::new(AtomicU64::new(1)),
        };
        // This is an ssh-mesh HTTP setting, not a property of an individual
        // service such as lmesh.  Empty values deliberately disable the
        // bootstrap key for localhost development.
        registry.set_api_key(std::env::var("SSH_MESH_HTTP_API_KEY").ok());
        registry
    }
}

impl MeshServiceRegistry {
    pub fn register(&self, name: impl Into<String>, service: MeshService) {
        self.services
            .write()
            .expect("mesh service registry lock poisoned")
            .insert(name.into(), service);
    }

    /// Return a sorted list of currently registered service names.
    pub fn list_service_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .services
            .read()
            .expect("mesh service registry lock poisoned")
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }

    /// Register every component declared in `catalog` against `backend` and `encoding`.
    ///
    /// `catalog` names the installed schema catalog of the service (for example
    /// `lmesh`). Every component that catalog declares (`discovery` for
    /// `discovery.nodes`) is registered identically regardless of whether
    /// `backend` uses UDS or QUIC/UDP. Returns the registered component names.
    pub fn register_catalog(
        &self,
        catalog: &str,
        backend: MeshServiceBackend,
        encoding: MeshServiceEncoding,
    ) -> Result<Vec<String>> {
        let resolved = service_catalog_resolver().require(catalog)?;
        Ok(self.register_catalog_components(&resolved, backend, encoding))
    }

    /// [`Self::register_catalog`] for an already resolved catalog.
    pub fn register_catalog_components(
        &self,
        resolved: &ResolvedCatalog,
        backend: MeshServiceBackend,
        encoding: MeshServiceEncoding,
    ) -> Vec<String> {
        let catalog = resolved.component.as_str();
        let mut components: Vec<String> = resolved
            .catalog
            .method_names()
            .filter_map(|name| {
                name.split_once('.')
                    .map(|(component, _)| component.to_owned())
            })
            .collect();
        components.sort();
        components.dedup();
        for component in &components {
            self.register(
                component.clone(),
                MeshService {
                    backend: backend.clone(),
                    encoding: encoding.clone(),
                    component: catalog.to_owned(),
                },
            );
        }
        components
    }

    /// Resolve `catalog` and bind its components to a target address or URL
    /// parsed by [`MeshServiceBackend::parse_target`].
    pub fn register_catalog_target(&self, catalog: &str, target: &str) -> Result<Vec<String>> {
        let (backend, encoding) = MeshServiceBackend::parse_target(target)?;
        self.register_catalog(catalog, backend, encoding)
    }

    /// Register the services named by `SSH_MESH_MESH_SERVICES`: comma-separated
    /// `catalog=target` entries (such as `/path/to/mesh.sock.fval`,
    /// `/path/to/mesh.sock`, `unix://...`, `seqpacket://...`, `quic://host:port`,
    /// or `udp://host:port`). An entry that cannot be loaded is reported and
    /// skipped, so one absent service does not stop the others.
    pub fn register_from_env(&self) -> Vec<(String, Result<Vec<String>>)> {
        let Some(value) = std::env::var("SSH_MESH_MESH_SERVICES")
            .ok()
            .filter(|value| !value.trim().is_empty())
        else {
            return Vec::new();
        };
        value
            .split(',')
            .filter_map(|entry| entry.trim().split_once('='))
            .map(|(catalog, target)| {
                let catalog = catalog.trim();
                let result = self.register_catalog_target(catalog, target.trim());
                (catalog.to_owned(), result)
            })
            .collect()
    }

    /// Resolve a numeric component tag to a registered service name by checking
    /// installed catalogs associated with registered services.
    pub(crate) fn find_service_by_record(
        &self,
        record: &TaggedRecord,
    ) -> Option<(String, MeshService)> {
        let entries: Vec<(String, MeshService)> = self
            .services
            .read()
            .expect("mesh service registry lock poisoned")
            .iter()
            .map(|(name, svc)| (name.clone(), svc.clone()))
            .collect();
        for (name, svc) in entries {
            if let Ok(Some(resolved)) = self.catalog(&svc) {
                // Component 4 is shared by multiple catalogs. Match the method too.
                let matches_tag = resolved.catalog.method_name(record).is_some_and(|method| {
                    method.split_once('.').is_some_and(|(comp, _)| comp == name)
                });
                if matches_tag {
                    return Some((name, svc));
                }
            }
        }
        None
    }

    /// Configure the optional localhost bootstrap key.  Strong identity and
    /// policy remain separate mesh features; this prevents accidental access
    /// through a local browser/forward during the initial admin phase.
    pub fn set_api_key(&self, key: Option<String>) {
        *self
            .api_key
            .write()
            .expect("mesh service registry lock poisoned") = key.filter(|key| !key.is_empty());
    }

    pub fn has_api_key(&self) -> bool {
        self.api_key
            .read()
            .expect("mesh service registry lock poisoned")
            .is_some()
    }

    /// Returns whether a valid query parameter should be persisted as a
    /// cookie. Query parameters take precedence over a cookie so callers can
    /// rotate a local key without clearing browser state.
    pub(crate) fn authorize(&self, query_key: Option<&str>, headers: &HeaderMap) -> Result<bool> {
        let expected = self
            .api_key
            .read()
            .expect("mesh service registry lock poisoned")
            .clone();
        let header_key = headers
            .get("x-api-key")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                headers
                    .get(header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| {
                        value
                            .strip_prefix("Bearer ")
                            .or_else(|| value.strip_prefix("bearer "))
                            .map(str::trim)
                            .filter(|token| !token.is_empty())
                    })
            });
        let cookie_key = headers
            .get(header::COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(api_key_from_cookie);
        let supplied = query_key.or(header_key).or(cookie_key.as_deref());
        if expected
            .as_deref()
            .is_none_or(|expected| supplied == Some(expected))
        {
            Ok(query_key.is_some() && expected.is_some())
        } else {
            bail!("missing or invalid api key")
        }
    }

    pub(crate) fn service(&self, name: &str) -> Result<MeshService> {
        self.services
            .read()
            .expect("mesh service registry lock poisoned")
            .get(name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown mesh service {name:?}"))
    }

    fn assign_request_id(&self, record: &mut TaggedRecord) {
        if record.id.is_none() {
            // IDs are connection-local only for a framed stream. HTTP has one
            // request per dispatch, so the router assigns a bounded numeric
            // correlation ID when the caller did not provide one.
            let id = self.next_request_id.fetch_add(1, Ordering::Relaxed).max(1);
            record.id = Some(json!(id));
        }
    }

    fn catalog(&self, service: &MeshService) -> Result<Option<Arc<ResolvedCatalog>>> {
        service_catalog_resolver()
            .resolve(&service.component)
            .transpose()
    }

    fn describe(&self) -> Value {
        let mut services = self
            .services
            .read()
            .expect("mesh service registry lock poisoned")
            .iter()
            .map(|(name, service)| {
                json!({
                    "name": name,
                    "backend": match &service.backend {
                        MeshServiceBackend::Direct(_) => "direct",
                        MeshServiceBackend::UdsStream(_) => "uds-stream",
                        MeshServiceBackend::UdsSeqpacket(_) => "uds-seqpacket",
                        MeshServiceBackend::QuicUdp(_) => "quic-udp",
                    },
                    "encoding": match (&service.encoding, &service.backend) {
                        (MeshServiceEncoding::TaggedCbor, MeshServiceBackend::UdsSeqpacket(_)) => "fval4",
                        (MeshServiceEncoding::TaggedCbor, MeshServiceBackend::UdsStream(_) | MeshServiceBackend::QuicUdp(_)) => "fval2",
                        _ => service.encoding.as_str(),
                    },
                    "catalog_component": service.component,
                })
            })
            .collect::<Vec<_>>();
        services.sort_by(|left, right| left["name"].as_str().cmp(&right["name"].as_str()));
        json!({"services": services})
    }
}

fn api_key_from_cookie(header: &str) -> Option<String> {
    header.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        (name == "mesh_api_key").then(|| value.to_owned())
    })
}

fn persist_api_key(mut response: Response, query_key: Option<&str>, persist: bool) -> Response {
    if persist
        && let Some(key) = query_key
        // Keep the bootstrap cookie grammar deliberately narrow. A key that
        // cannot be represented safely remains usable in the query parameter.
        && key.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && let Ok(value) = format!("mesh_api_key={key}; Path=/; HttpOnly; SameSite=Strict").parse()
    {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

#[derive(Debug, Deserialize, Default)]
struct DeliveryQuery {
    mode: Option<String>,
    to: Option<String>,
    /// `text` is the existing logfmt-like mesh text response. `tsv` is a
    /// flattened, schema-neutral view of the public JSON response for shell
    /// scripts. JSON remains the default API representation.
    format: Option<String>,
    apikey: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct CatalogQuery {
    apikey: Option<String>,
    /// `default` includes methods marked `default` and those without an
    /// explicit `x-ui-visibility` value, for the normal explorer. `all` is
    /// the unfiltered catalog for the Show all view and programmatic catalog
    /// consumers.
    view: Option<String>,
}

fn catalog_for_view(catalog: &Value, view: Option<&str>) -> Result<Value> {
    match view.unwrap_or("default") {
        "all" => Ok(catalog.clone()),
        "default" => {
            let tools = match catalog {
                Value::Array(tools) => tools,
                Value::Object(object) => object
                    .get("tools")
                    .and_then(Value::as_array)
                    .ok_or_else(|| anyhow::anyhow!("catalog tools must be an array"))?,
                _ => bail!("catalog must be an array or object with tools"),
            };
            let tools = tools
                .iter()
                .filter(|tool| {
                    // Allowlist, not a `masked` denylist: only unspecified
                    // (schema did not mark the method) and explicitly
                    // `default` methods belong in the explorer. Future
                    // visibility values (`internal`, `hidden`, ...) stay out
                    // of the default view until they are added here.
                    match tool.get("x-ui-visibility").and_then(Value::as_str) {
                        None | Some("default") => true,
                        Some(_) => false,
                    }
                })
                .cloned()
                .collect::<Vec<_>>();
            match catalog {
                Value::Array(_) => Ok(Value::Array(tools)),
                Value::Object(object) => {
                    let mut filtered = object.clone();
                    filtered.insert("tools".to_owned(), Value::Array(tools));
                    Ok(Value::Object(filtered))
                }
                _ => unreachable!("validated above"),
            }
        }
        other => bail!("unknown catalog view {other:?}; use default or all"),
    }
}

fn is_oneway(query: &DeliveryQuery, record: &TaggedRecord) -> Result<bool> {
    match query.mode.as_deref() {
        None | Some("request") => Ok(false),
        Some("oneway") => {
            if record.id.is_some() {
                bail!("oneway mode requires a tagged record without id")
            }
            Ok(true)
        }
        Some(_) => bail!("mode must be request or oneway"),
    }
}

fn prepare_delivery(
    registry: &MeshServiceRegistry,
    query: &DeliveryQuery,
    record: &mut TaggedRecord,
) -> Result<bool> {
    let one_way = is_oneway(query, record)?;
    if !one_way {
        registry.assign_request_id(record);
    }
    Ok(one_way)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseFormat {
    Json,
    Text,
    Tsv,
}

fn response_format(query: &DeliveryQuery) -> Result<ResponseFormat> {
    match query.format.as_deref().unwrap_or("json") {
        "json" => Ok(ResponseFormat::Json),
        "text" => Ok(ResponseFormat::Text),
        "tsv" => Ok(ResponseFormat::Tsv),
        value => bail!("unknown response format {value:?}; use json, text, or tsv"),
    }
}

fn escape_tsv(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn flatten_tsv(value: &Value, path: &str, out: &mut String) {
    match value {
        Value::Object(values) if values.is_empty() => {
            out.push_str("value\t");
            out.push_str(path);
            out.push_str("\t{}\n");
        }
        Value::Object(values) => {
            for (key, value) in values {
                let path = if path.is_empty() {
                    key.to_owned()
                } else {
                    format!("{path}.{key}")
                };
                flatten_tsv(value, &path, out);
            }
        }
        Value::Array(values) if values.is_empty() => {
            out.push_str("value\t");
            out.push_str(path);
            out.push_str("\t[]\n");
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                flatten_tsv(value, &format!("{path}[{index}]"), out);
            }
        }
        value => {
            out.push_str("value\t");
            out.push_str(path);
            out.push('\t');
            let rendered = match value {
                Value::String(value) => value.clone(),
                value => value.to_string(),
            };
            out.push_str(&escape_tsv(&rendered));
            out.push('\n');
        }
    }
}

fn tsv_response(value: &Value) -> String {
    let mut out = String::from("kind\tpath\tvalue\n");
    flatten_tsv(value, "", &mut out);
    out
}

fn formatted_response(
    format: ResponseFormat,
    value: Value,
    record: Option<&TaggedRecord>,
) -> Response {
    match format {
        ResponseFormat::Json => Json(value).into_response(),
        ResponseFormat::Text => {
            let (success, error, data) = match record {
                Some(record) => {
                    let error = record.error.as_ref().map(|value| match value {
                        Value::String(value) => value.clone(),
                        value => value.to_string(),
                    });
                    (
                        record.error.is_none(),
                        error,
                        value.get("result").or(record.result.as_ref()),
                    )
                }
                None => (true, None, Some(&value)),
            };
            (
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                format!(
                    "{}\n",
                    format_text_response(success, error.as_deref(), data)
                ),
            )
                .into_response()
        }
        ResponseFormat::Tsv => (
            [(
                header::CONTENT_TYPE,
                "text/tab-separated-values; charset=utf-8",
            )],
            tsv_response(&value),
        )
            .into_response(),
    }
}

pub(crate) async fn dispatch(
    service: &MeshService,
    record: TaggedRecord,
) -> Result<Option<TaggedRecord>> {
    if let MeshServiceBackend::Direct(handler) = &service.backend {
        return if record.to.is_some() {
            handler.forward_record(record).await
        } else {
            handler.handle_record(record).await
        };
    }
    // TaggedCbor framing stays schema-free on the transport; text and JSON-RPC
    // encodings resolve the catalog lazily to map tag IDs and names.
    let resolved_catalog = if matches!(service.encoding, MeshServiceEncoding::TaggedCbor) {
        None
    } else {
        service_catalog_resolver()
            .resolve(&service.component)
            .transpose()?
    };
    let catalog = resolved_catalog
        .as_ref()
        .map(|resolved| resolved.catalog.as_ref());
    match &service.backend {
        MeshServiceBackend::Direct(_) => unreachable!("handled above"),
        MeshServiceBackend::UdsStream(path) => {
            let endpoint = mesh::rpc::RpcEndpoint {
                transport: mesh::rpc::RpcTransport::UdsStream(path.clone()),
                encoding: service.encoding.clone(),
            };
            mesh::rpc::call_endpoint(&endpoint, &record, catalog).await
        }
        MeshServiceBackend::UdsSeqpacket(path) => {
            let endpoint = mesh::rpc::RpcEndpoint {
                transport: mesh::rpc::RpcTransport::UdsSeqpacket(path.clone()),
                encoding: service.encoding.clone(),
            };
            mesh::rpc::call_endpoint(&endpoint, &record, catalog).await
        }
        MeshServiceBackend::QuicUdp(addr) => {
            crate::gateway::call_quic_stream(addr, &record, catalog, &service.encoding).await
        }
    }
}

fn gateway_for_http(
    state: &AppState,
    caller: mesh::auth::PeerIdentity,
) -> crate::gateway::GatewayHandler {
    crate::gateway::GatewayHandler::new((*state.ssh_server).clone())
        .with_caller(Some(caller))
        .with_ingress(crate::router::Ingress::Http, false)
}

pub(crate) fn resolved_http_caller(
    identity: Option<&crate::httpauth::Identity>,
    has_api_key: bool,
) -> mesh::auth::PeerIdentity {
    if let Some(identity) = identity {
        mesh::auth::PeerIdentity::from_name(&identity.name)
    } else if has_api_key {
        mesh::auth::PeerIdentity::from_name("http-apikey")
    } else {
        mesh::auth::PeerIdentity::anon()
    }
}

async fn post_record(
    State(state): State<AppState>,
    Path(service_name): Path<String>,
    Query(query): Query<DeliveryQuery>,
    headers: HeaderMap,
    identity: Option<axum::Extension<crate::httpauth::Identity>>,
    body: Bytes,
) -> Response {
    let persist = if identity.is_some() {
        false
    } else {
        match state
            .mesh_services()
            .authorize(query.apikey.as_deref(), &headers)
        {
            Ok(persist) => persist,
            Err(error) => return error_response(StatusCode::UNAUTHORIZED, error),
        }
    };
    let caller = resolved_http_caller(
        identity.as_ref().map(|ext| &ext.0),
        state.mesh_services().has_api_key(),
    );
    let cbor = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|value| value.trim() == "application/cbor")
        });
    let accepts_cbor = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|value| value.trim() == "application/cbor")
        });
    let format = match response_format(&query) {
        Ok(format) => format,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, error),
    };
    let result = async {
        let mut record = if cbor {
            decode_record(&body).context("decode application/cbor tagged record")?
        } else {
            let value: Value =
                serde_json::from_slice(&body).context("decode JSON tagged record")?;
            record_from_json(&value)?
        };
        if let Some(to) = &query.to {
            if record.to.as_ref().is_some_and(|value| value != to) {
                bail!("query to conflicts with body to")
            }
            record.to = Some(Value::String(to.clone()));
        }
        let one_way = prepare_delivery(state.mesh_services(), &query, &mut record)?;
        record.from = Some(caller.clone());
        let response = gateway_for_http(&state, caller)
            .dispatch_for_service(Some(&service_name), record.clone())
            .await?;
        if one_way {
            if response.is_some() {
                bail!("oneway handler unexpectedly returned a response")
            }
            return Ok::<_, anyhow::Error>((
                StatusCode::ACCEPTED,
                json!({
                    "accepted": true,
                    "completion": "local_submission",
                    "directed": record.to.is_some(),
                }),
                None,
            ));
        }
        let response =
            response.ok_or_else(|| anyhow::anyhow!("request did not receive a response"))?;
        if response.id != record.id {
            bail!("tagged-CBOR response id does not match request")
        }
        let status = if response.error.is_some() {
            StatusCode::BAD_GATEWAY
        } else {
            StatusCode::OK
        };
        Ok((status, to_json(&response, None), Some(response)))
    }
    .await;
    let response = match result {
        Ok((status, _json, Some(record))) if accepts_cbor => match encode_record(&record) {
            Ok(bytes) => {
                (status, [(header::CONTENT_TYPE, "application/cbor")], bytes).into_response()
            }
            Err(error) => error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        },
        Ok((status, value, record)) => {
            let mut response = formatted_response(format, value, record.as_ref());
            *response.status_mut() = status;
            response
        }
        Err(error) => error_response(StatusCode::BAD_REQUEST, error),
    };
    persist_api_key(response, query.apikey.as_deref(), persist)
}

/// Catalog-assisted convenience endpoint.  Raw numeric JSON and CBOR continue
/// to use `records`; this route never makes a catalog a relay requirement.
async fn post_call(
    State(state): State<AppState>,
    Path((service_name, method)): Path<(String, String)>,
    Query(query): Query<DeliveryQuery>,
    headers: HeaderMap,
    identity: Option<axum::Extension<crate::httpauth::Identity>>,
    body: Bytes,
) -> Response {
    let persist = if identity.is_some() {
        false
    } else {
        match state
            .mesh_services()
            .authorize(query.apikey.as_deref(), &headers)
        {
            Ok(persist) => persist,
            Err(error) => return error_response(StatusCode::UNAUTHORIZED, error),
        }
    };
    let caller = resolved_http_caller(
        identity.as_ref().map(|ext| &ext.0),
        state.mesh_services().has_api_key(),
    );
    let format = match response_format(&query) {
        Ok(format) => format,
        Err(error) => return error_response(StatusCode::BAD_REQUEST, error),
    };
    let result = async {
        let registered = state.mesh_services().service(&service_name).ok();
        let resolved = match &registered {
            Some(service) => state.mesh_services().catalog(service)?,
            None => match service_catalog_resolver()
                .resolve(&service_name)
                .transpose()?
            {
                Some(found) => Some(found),
                None => service_catalog_resolver()
                    .resolve_method(&method)
                    .transpose()?,
            },
        }
        .ok_or_else(|| anyhow::anyhow!("service has no catalog; use records"))?;
        let catalog = resolved.catalog.as_ref();
        let arguments: Value =
            serde_json::from_slice(&body).context("decode JSON call arguments")?;
        if catalog.method(&method).is_none() {
            bail!("method is not present in the service catalog; use records for raw calls")
        }
        let mut record = catalog.record_from_value(&method, &arguments)?;
        if let Some(to) = &query.to {
            if record.to.as_ref().is_some_and(|value| value != to) {
                bail!("query to conflicts with body to")
            }
            record.to = Some(Value::String(to.clone()));
        }
        let one_way = prepare_delivery(state.mesh_services(), &query, &mut record)?;
        record.from = Some(caller.clone());
        let response = gateway_for_http(&state, caller)
            .dispatch_for_service(Some(&service_name), record.clone())
            .await?;
        if one_way {
            if response.is_some() {
                bail!("oneway handler unexpectedly returned a response")
            }
            return Ok::<_, anyhow::Error>((
                StatusCode::ACCEPTED,
                json!({
                    "accepted": true,
                    "completion": "local_submission",
                    "directed": record.to.is_some(),
                }),
                None,
            ));
        }
        let response =
            response.ok_or_else(|| anyhow::anyhow!("request did not receive a response"))?;
        if response.id != record.id {
            bail!("tagged-CBOR response id does not match request")
        }
        let status = if response.error.is_some() {
            StatusCode::BAD_GATEWAY
        } else {
            StatusCode::OK
        };
        Ok((
            status,
            catalog.to_jsonl_response(&record, &response),
            Some(response),
        ))
    }
    .await;
    let response = match result {
        Ok((status, value, record)) => {
            let mut response = formatted_response(format, value, record.as_ref());
            *response.status_mut() = status;
            response
        }
        Err(error) => error_response(StatusCode::BAD_REQUEST, error),
    };
    persist_api_key(response, query.apikey.as_deref(), persist)
}

async fn list_services(
    State(state): State<AppState>,
    Query(query): Query<DeliveryQuery>,
    headers: HeaderMap,
) -> Response {
    match state
        .mesh_services()
        .authorize(query.apikey.as_deref(), &headers)
    {
        Ok(persist) => persist_api_key(
            Json(state.mesh_services().describe()).into_response(),
            query.apikey.as_deref(),
            persist,
        ),
        Err(error) => error_response(StatusCode::UNAUTHORIZED, error),
    }
}

#[derive(Default, Deserialize)]
struct SchemaQuery {
    apikey: Option<String>,
    format: Option<String>,
}

async fn list_schemas(
    State(state): State<AppState>,
    Query(query): Query<SchemaQuery>,
    headers: HeaderMap,
) -> Response {
    let persist = match state
        .mesh_services()
        .authorize(query.apikey.as_deref(), &headers)
    {
        Ok(persist) => persist,
        Err(error) => return error_response(StatusCode::UNAUTHORIZED, error),
    };
    let resolver = service_catalog_resolver();
    let schemas: Vec<Value> = resolver
        .list_components()
        .into_iter()
        .map(|component| {
            let versions = resolver.list_versions(&component);
            json!({
                "component": component,
                "versions": versions,
            })
        })
        .collect();
    persist_api_key(
        Json(json!({"schemas": schemas})).into_response(),
        query.apikey.as_deref(),
        persist,
    )
}

async fn get_schema(
    State(state): State<AppState>,
    Path(component): Path<String>,
    Query(query): Query<SchemaQuery>,
    headers: HeaderMap,
) -> Response {
    serve_schema(state, &component, None, query, headers)
}

async fn get_schema_version(
    State(state): State<AppState>,
    Path((component, version)): Path<(String, String)>,
    Query(query): Query<SchemaQuery>,
    headers: HeaderMap,
) -> Response {
    serve_schema(state, &component, Some(&version), query, headers)
}

fn serve_schema(
    state: AppState,
    component: &str,
    version: Option<&str>,
    query: SchemaQuery,
    headers: HeaderMap,
) -> Response {
    let persist = match state
        .mesh_services()
        .authorize(query.apikey.as_deref(), &headers)
    {
        Ok(persist) => persist,
        Err(error) => return error_response(StatusCode::UNAUTHORIZED, error),
    };
    let resolver = service_catalog_resolver();
    let resolved = match version {
        Some(ver) => resolver.resolve_version(component, ver),
        None => resolver.resolve(component),
    };
    let resolved = match resolved {
        Some(Ok(resolved)) => resolved,
        Some(Err(error)) => return error_response(StatusCode::BAD_REQUEST, error),
        None => {
            let label = match version {
                Some(ver) => format!("{component}@{ver}"),
                None => component.to_owned(),
            };
            return error_response(
                StatusCode::NOT_FOUND,
                anyhow::anyhow!("unknown schema {label:?}"),
            );
        }
    };

    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let want_json = query.format.as_deref() == Some("json")
        || (query.format.is_none()
            && accept.contains("application/json")
            && !accept.contains("application/cbor"));

    let response = if query.format.as_deref() == Some("tools") {
        Json((*resolved.tools).clone()).into_response()
    } else if want_json {
        let api = match &resolved.api {
            Some(api) => (**api).clone(),
            None => {
                let tools = resolved
                    .tools
                    .as_array()
                    .or_else(|| resolved.tools.get("tools").and_then(Value::as_array))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                mesh::catalog::tools_to_api_json(&resolved.component, tools)
            }
        };
        Json(api).into_response()
    } else {
        match resolved.api_cbor_bytes() {
            Ok(bytes) => ([(header::CONTENT_TYPE, "application/cbor")], bytes).into_response(),
            Err(error) => error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        }
    };
    persist_api_key(response, query.apikey.as_deref(), persist)
}

async fn get_tools(
    State(state): State<AppState>,
    Path(service_name): Path<String>,
    Query(query): Query<CatalogQuery>,
    headers: HeaderMap,
) -> Response {
    let persist = match state
        .mesh_services()
        .authorize(query.apikey.as_deref(), &headers)
    {
        Ok(persist) => persist,
        Err(error) => return error_response(StatusCode::UNAUTHORIZED, error),
    };
    match state.mesh_services().service(&service_name) {
        Ok(service) => match state.mesh_services().catalog(&service) {
            Ok(Some(catalog)) => persist_api_key(
                match catalog_for_view(catalog.tools.as_ref(), query.view.as_deref()) {
                    Ok(catalog) => Json(catalog).into_response(),
                    Err(error) => error_response(StatusCode::BAD_REQUEST, error),
                },
                query.apikey.as_deref(),
                persist,
            ),
            Ok(None) => persist_api_key(
                StatusCode::NO_CONTENT.into_response(),
                query.apikey.as_deref(),
                persist,
            ),
            Err(error) => error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
        },
        Err(error) => error_response(StatusCode::NOT_FOUND, error),
    }
}

#[derive(Deserialize)]
struct JsonRpcHttpRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

fn json_rpc_error_response(status: StatusCode, id: Value, code: i64, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message.into(),
            }
        })),
    )
        .into_response()
}

fn lookup_service_for_method(
    registry: &MeshServiceRegistry,
    method: &str,
) -> Result<(String, MeshService, String)> {
    if let Some((component, rest)) = method.split_once('.')
        && let Ok(service) = registry.service(component)
    {
        return Ok((component.to_owned(), service, rest.to_owned()));
    }
    if let Some((component, rest)) = method.rsplit_once('.')
        && let Ok(service) = registry.service(component)
    {
        return Ok((component.to_owned(), service, rest.to_owned()));
    }
    if !method.contains('.')
        && let Ok(service) = registry.service(method)
    {
        return Ok((method.to_owned(), service, method.to_owned()));
    }
    bail!("unknown mesh service for JSON-RPC method {method:?}")
}

/// Dispatch a single JSON-RPC method call through the node's service registry.
pub(crate) async fn dispatch_json_rpc_method(
    state: &AppState,
    caller: mesh::auth::PeerIdentity,
    method: &str,
    params: Value,
    to: Option<&str>,
    id: Option<Value>,
) -> Result<Value> {
    dispatch_json_rpc_inner(state, caller, method, params, to, id, None).await
}

async fn dispatch_json_rpc_inner(
    state: &AppState,
    caller: mesh::auth::PeerIdentity,
    method: &str,
    params: Value,
    to: Option<&str>,
    id: Option<Value>,
    query: Option<&DeliveryQuery>,
) -> Result<Value> {
    let rpc_id = id.clone().unwrap_or(Value::Null);
    let (service_name, registered_service, method_name, resolved_catalog) =
        match lookup_service_for_method(state.mesh_services(), method.trim()) {
            Ok((svc_name, svc, meth_name)) => {
                let cat = state.mesh_services().catalog(&svc)?;
                (svc_name.clone(), Some(svc_name), meth_name, cat)
            }
            Err(_) => {
                let trimmed = method.trim();
                let (comp, meth) = trimmed
                    .split_once('.')
                    .map(|(c, m)| (c.to_owned(), m.to_owned()))
                    .unwrap_or_else(|| (trimmed.to_owned(), trimmed.to_owned()));
                let cat = match service_catalog_resolver().resolve(&comp).transpose()? {
                    Some(found) => Some(found),
                    None => service_catalog_resolver()
                        .resolve_method(trimmed)
                        .transpose()?,
                };
                (comp, None, meth, cat)
            }
        };
    let catalog = resolved_catalog.as_ref().map(|c| c.catalog.as_ref());
    let (params_obj, positional) = match params {
        Value::Object(map) => (Value::Object(map), Vec::new()),
        Value::Null => (json!({}), Vec::new()),
        Value::Array(arr) => (json!({}), arr),
        other => bail!("JSON-RPC params must be an object, array, or null (got {other})"),
    };
    let mut record = if let Some(cat) = catalog {
        let full = format!("{service_name}.{method_name}");
        if cat.method(method).is_some() {
            cat.record_from_value(method, &params_obj)?
        } else if cat.method(&full).is_some() {
            cat.record_from_value(&full, &params_obj)?
        } else if cat.method(&method_name).is_some() {
            cat.record_from_value(&method_name, &params_obj)?
        } else {
            mesh::tagged::record_from_value_translated(
                &service_name,
                &method_name,
                &params_obj,
                None,
            )?
        }
    } else {
        mesh::tagged::record_from_value_translated(
            &service_name,
            &method_name,
            &params_obj,
            None,
        )?
    };
    if !positional.is_empty() {
        record.params = positional;
    }
    if let Some(to) = to {
        record.to = Some(Value::String(to.to_owned()));
    }
    let one_way = match query {
        Some(q) => is_oneway(q, &record)? && id.is_none(),
        None => false,
    };
    if !one_way {
        if let Some(req_id) = id {
            record.id = Some(req_id);
        } else {
            state.mesh_services().assign_request_id(&mut record);
        }
    }
    record.from = Some(caller.clone());
    let response = gateway_for_http(state, caller)
        .dispatch_for_service(registered_service.as_deref(), record.clone())
        .await?;
    if one_way {
        return Ok(json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "accepted": true,
                "completion": "local_submission",
                "directed": record.to.is_some(),
            }
        }));
    }
    let response = response.ok_or_else(|| anyhow::anyhow!("request did not receive a response"))?;
    let projected = match catalog {
        Some(cat) => cat.to_jsonl_response(&record, &response),
        None => to_json(&response, None),
    };
    if let Some(error) = projected.get("error") {
        return Ok(json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32000,
                "message": error
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| error.to_string()),
                "data": error,
            }
        }));
    }
    Ok(json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": projected.get("result").cloned().unwrap_or(Value::Null),
    }))
}

async fn post_json_rpc(
    State(state): State<AppState>,
    Query(query): Query<DeliveryQuery>,
    headers: HeaderMap,
    identity: Option<axum::Extension<crate::httpauth::Identity>>,
    body: Bytes,
) -> Response {
    let persist = if identity.is_some() {
        false
    } else {
        match state
            .mesh_services()
            .authorize(query.apikey.as_deref(), &headers)
        {
            Ok(persist) => persist,
            Err(error) => {
                return json_rpc_error_response(
                    StatusCode::UNAUTHORIZED,
                    Value::Null,
                    -32001,
                    error.to_string(),
                );
            }
        }
    };
    let caller = resolved_http_caller(
        identity.as_ref().map(|ext| &ext.0),
        state.mesh_services().has_api_key(),
    );
    let req: JsonRpcHttpRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(error) => {
            return json_rpc_error_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                -32700,
                format!("invalid JSON-RPC request: {error}"),
            );
        }
    };
    let rpc_id = req.id.clone().unwrap_or(Value::Null);
    let result = dispatch_json_rpc_inner(
        &state,
        caller,
        req.method.trim(),
        req.params.unwrap_or_else(|| json!({})),
        query.to.as_deref(),
        req.id,
        Some(&query),
    )
    .await;

    let response = match result {
        Ok(payload) => Json(payload).into_response(),
        Err(error) => {
            json_rpc_error_response(StatusCode::BAD_REQUEST, rpc_id, -32602, error.to_string())
        }
    };
    persist_api_key(response, query.apikey.as_deref(), persist)
}

fn error_response(status: StatusCode, error: anyhow::Error) -> Response {
    (status, Json(json!({"error": error.to_string()}))).into_response()
}

/// Generic REST routes.  Callers register service backends on `AppState`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/services", get(list_services))
        .route("/services/:service/tools", get(get_tools))
        .route("/services/:service/records", post(post_record))
        .route("/services/:service/call/:method", post(post_call))
        .route("/schemas", get(list_schemas))
        .route("/schemas/:component", get(get_schema))
        .route("/schemas/:component/:version", get(get_schema_version))
        .route("/rpc", post(post_json_rpc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use mesh::{
        tagged::NameOrTag,
        wire::{response_ok, serve_cbor_session},
    };

    struct Echo;

    #[async_trait]
    impl TaggedRecordHandler for Echo {
        async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
            Ok(record.id.map(|id| response_ok(id, json!({"local": true}))))
        }
    }

    #[tokio::test]
    async fn direct_backend_dispatches_request_without_a_stream() {
        let service = MeshService {
            backend: MeshServiceBackend::Direct(Arc::new(Echo)),
            encoding: MeshServiceEncoding::TaggedCbor,
            component: "test-echo".to_owned(),
        };
        let record = TaggedRecord {
            component: NameOrTag::Tag(1),
            method: NameOrTag::Tag(2),
            id: Some(json!(7)),
            ..Default::default()
        };
        let response = dispatch(&service, record).await.unwrap().unwrap();
        assert_eq!(response.result, Some(json!({"local": true})));
    }

    #[tokio::test]
    async fn uds_backend_has_the_same_tagged_completion_semantics() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("mesh.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            serve_cbor_session(&mut stream, &Echo).await.unwrap();
        });
        let service = MeshService {
            backend: MeshServiceBackend::UdsStream(socket),
            encoding: MeshServiceEncoding::TaggedCbor,
            component: "test-echo".to_owned(),
        };
        let response = dispatch(
            &service,
            TaggedRecord {
                component: NameOrTag::Tag(1),
                method: NameOrTag::Tag(2),
                id: Some(json!(7)),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.id, Some(json!(7)));
        assert_eq!(response.result, Some(json!({"local": true})));
        server.await.unwrap();
    }

    #[test]
    fn a_catalog_registers_one_http_service_per_component() {
        let directory = tempfile::tempdir().unwrap();
        let tools = directory.path().join("tools.json");
        std::fs::write(
            &tools,
            json!([
                {"name": "discovery.nodes", "x-component-index": 6, "x-method-index": 9},
                {"name": "discovery.active", "x-component-index": 6, "x-method-index": 10},
                {"name": "telemetry.quic", "x-component-index": 7, "x-method-index": 7}
            ])
            .to_string(),
        )
        .unwrap();
        let resolved = service_catalog_resolver()
            .load_path("test-catalog", &tools)
            .unwrap();
        let cases = [
            (
                MeshServiceBackend::UdsSeqpacket(PathBuf::from("/run/x/mesh.sock.fval")),
                MeshServiceEncoding::TaggedCbor,
            ),
            (
                MeshServiceBackend::QuicUdp("127.0.0.1:3339".to_owned()),
                MeshServiceEncoding::TaggedCbor,
            ),
            (
                MeshServiceBackend::UdsStream(PathBuf::from("/run/x/mesh.sock")),
                MeshServiceEncoding::JsonRpc,
            ),
        ];
        for (backend, encoding) in cases {
            let registry = MeshServiceRegistry::default();
            let components =
                registry.register_catalog_components(&resolved, backend.clone(), encoding.clone());
            assert_eq!(components, ["discovery", "telemetry"]);
            let service = registry.service("telemetry").unwrap();
            assert_eq!(service.component, "test-catalog");
            assert_eq!(service.encoding, encoding);
            match (&backend, &service.backend) {
                (
                    MeshServiceBackend::UdsSeqpacket(expected),
                    MeshServiceBackend::UdsSeqpacket(actual),
                ) => assert_eq!(actual, expected),
                (MeshServiceBackend::QuicUdp(expected), MeshServiceBackend::QuicUdp(actual)) => {
                    assert_eq!(actual, expected);
                }
                (
                    MeshServiceBackend::UdsStream(expected),
                    MeshServiceBackend::UdsStream(actual),
                ) => assert_eq!(actual, expected),
                _ => panic!("backend mismatch for registered component"),
            }
            assert!(registry.service("status").is_err());
        }
    }

    #[test]
    fn parse_target_selects_backend_and_encoding_orthogonally() {
        let (backend, encoding) =
            MeshServiceBackend::parse_target("/run/x/mesh.sock.fval").unwrap();
        assert!(matches!(backend, MeshServiceBackend::UdsSeqpacket(ref p) if p == &PathBuf::from("/run/x/mesh.sock.fval")));
        assert_eq!(encoding, MeshServiceEncoding::TaggedCbor);

        let (backend, encoding) = MeshServiceBackend::parse_target("/run/x/mesh.sock").unwrap();
        assert!(matches!(backend, MeshServiceBackend::UdsStream(ref p) if p == &PathBuf::from("/run/x/mesh.sock")));
        assert_eq!(encoding, MeshServiceEncoding::JsonRpc);

        let (backend, encoding) = MeshServiceBackend::parse_target("/run/x/mesh.text").unwrap();
        assert!(matches!(backend, MeshServiceBackend::UdsStream(ref p) if p == &PathBuf::from("/run/x/mesh.text")));
        assert_eq!(encoding, MeshServiceEncoding::Text);

        let (backend, encoding) =
            MeshServiceBackend::parse_target("unix:///run/x/mesh.sock.fval").unwrap();
        assert!(matches!(backend, MeshServiceBackend::UdsSeqpacket(ref p) if p == &PathBuf::from("/run/x/mesh.sock.fval")));
        assert_eq!(encoding, MeshServiceEncoding::TaggedCbor);

        let (backend, encoding) =
            MeshServiceBackend::parse_target("seqpacket:///run/x/custom.sock").unwrap();
        assert!(matches!(backend, MeshServiceBackend::UdsSeqpacket(ref p) if p == &PathBuf::from("/run/x/custom.sock")));
        assert_eq!(encoding, MeshServiceEncoding::TaggedCbor);

        let (backend, encoding) =
            MeshServiceBackend::parse_target("quic://127.0.0.1:3339").unwrap();
        assert!(matches!(backend, MeshServiceBackend::QuicUdp(ref a) if a == "127.0.0.1:3339"));
        assert_eq!(encoding, MeshServiceEncoding::TaggedCbor);

        let (backend, encoding) = MeshServiceBackend::parse_target("udp://[::1]:3339").unwrap();
        assert!(matches!(backend, MeshServiceBackend::QuicUdp(ref a) if a == "[::1]:3339"));
        assert_eq!(encoding, MeshServiceEncoding::TaggedCbor);

        for invalid in ["", "quic://", "quic:///bad", "http://127.0.0.1:80"] {
            assert!(
                MeshServiceBackend::parse_target(invalid).is_err(),
                "expected error for invalid target {invalid:?}"
            );
        }
    }

    #[tokio::test]
    async fn seqpacket_backend_uses_one_record_per_packet() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("mesh.sock.fval");
        let listener = mesh::seqpacket::UnixSeqpacketListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let connection = listener.accept().await.unwrap();
            let (request, fds) = connection.recv_cbor_record().await.unwrap().unwrap();
            assert!(fds.is_empty());
            connection
                .send_cbor_record(
                    &response_ok(request.id.unwrap(), json!({"local": true})),
                    &[],
                )
                .await
                .unwrap();
        });
        let service = MeshService {
            backend: MeshServiceBackend::UdsSeqpacket(socket),
            encoding: MeshServiceEncoding::TaggedCbor,
            component: "test-echo".to_owned(),
        };
        let response = dispatch(
            &service,
            TaggedRecord {
                component: NameOrTag::Tag(1),
                method: NameOrTag::Tag(2),
                id: Some(json!(7)),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.result, Some(json!({"local": true})));
        server.await.unwrap();
    }

    #[test]
    fn json_rpc_route_translates_the_common_record_envelope() {
        let catalog = mesh::tagged::TaggedCatalog::from_tools_json(&json!([{
            "name": "demo.ping",
            "x-component-index": 1,
            "x-method-index": 2,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "value": {"type": "integer", "x-protobuf-index": 3}
                }
            }
        }]))
        .unwrap();
        let request = mesh::rpc::json_rpc_request(
            &TaggedRecord {
                component: NameOrTag::Tag(1),
                method: NameOrTag::Tag(2),
                id: Some(json!(9)),
                env: [(NameOrTag::Tag(3), json!(4))].into_iter().collect(),
                ..Default::default()
            },
            Some(&catalog),
        )
        .unwrap();
        assert_eq!(request["method"], "demo.ping");
        assert_eq!(request["params"]["value"], 4);
        let response = mesh::rpc::json_rpc_response(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": {"ok": true}
        }))
        .unwrap();
        assert_eq!(response.id, Some(json!(9)));
        assert_eq!(response.result, Some(json!({"ok": true})));
    }

    #[test]
    fn missing_http_id_is_assigned_unless_oneway_is_explicit() {
        let mut record = TaggedRecord {
            component: NameOrTag::Tag(1),
            method: NameOrTag::Tag(2),
            ..Default::default()
        };
        let registry = MeshServiceRegistry::default();
        assert!(!prepare_delivery(&registry, &DeliveryQuery::default(), &mut record).unwrap());
        assert_eq!(record.id, Some(json!(1)));

        let mut one_way = TaggedRecord {
            component: NameOrTag::Tag(1),
            method: NameOrTag::Tag(2),
            ..Default::default()
        };
        assert!(
            prepare_delivery(
                &registry,
                &DeliveryQuery {
                    mode: Some("oneway".to_owned()),
                    to: None,
                    format: None,
                    apikey: None
                },
                &mut one_way,
            )
            .unwrap()
        );
        assert!(one_way.id.is_none());
    }

    #[test]
    fn optional_api_key_only_restricts_when_configured() {
        let registry = MeshServiceRegistry::default();
        let headers = HeaderMap::new();
        assert!(registry.authorize(None, &headers).is_ok());
        registry.set_api_key(Some("test-key".to_owned()));
        assert!(registry.authorize(None, &headers).is_err());
        assert!(registry.authorize(Some("wrong"), &headers).is_err());
        assert!(registry.authorize(Some("test-key"), &headers).unwrap());
        let mut cookie_headers = HeaderMap::new();
        cookie_headers.insert(header::COOKIE, "mesh_api_key=test-key".parse().unwrap());
        assert!(!registry.authorize(None, &cookie_headers).unwrap());
    }

    #[test]
    fn default_catalog_view_includes_default_and_unspecified_methods_only() {
        let catalog = json!({"tools": [
            {"name": "discovery.nodes", "x-ui-visibility": "default"},
            {"name": "wifi.raw.send", "x-ui-visibility": "masked"},
            {"name": "admin.debug", "x-ui-visibility": "internal"},
            {"name": "legacy.unspecified"}
        ]});
        let default = catalog_for_view(&catalog, Some("default")).unwrap();
        let names = default["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, ["discovery.nodes", "legacy.unspecified"]);
        assert_eq!(catalog_for_view(&catalog, None).unwrap(), default);
        assert_eq!(catalog_for_view(&catalog, Some("all")).unwrap(), catalog);
        assert_eq!(
            catalog_for_view(
                &json!([
                    {"name": "default", "x-ui-visibility": "default"},
                    {"name": "masked", "x-ui-visibility": "masked"},
                    {"name": "unspecified"}
                ]),
                Some("default")
            )
            .unwrap(),
            json!([
                {"name": "default", "x-ui-visibility": "default"},
                {"name": "unspecified"}
            ])
        );
        assert!(catalog_for_view(&catalog, Some("invalid")).is_err());
    }

    #[test]
    fn tsv_response_flattens_any_schema_result_without_method_specific_logic() {
        assert_eq!(
            tsv_response(&json!({"result": {"devices": [{"identity": "e7"}]}})),
            "kind\tpath\tvalue\nvalue\tresult.devices[0].identity\te7\n"
        );
    }

    #[test]
    fn response_format_accepts_existing_text_and_script_tsv() {
        let text = DeliveryQuery {
            format: Some("text".to_owned()),
            ..Default::default()
        };
        let tsv = DeliveryQuery {
            format: Some("tsv".to_owned()),
            ..Default::default()
        };
        assert_eq!(response_format(&text).unwrap(), ResponseFormat::Text);
        assert_eq!(response_format(&tsv).unwrap(), ResponseFormat::Tsv);
        assert!(
            response_format(&DeliveryQuery {
                format: Some("xml".to_owned()),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn uds_backend_supports_json_rpc_and_text_line_sessions() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("line.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                mesh::wire::serve_line_session(&mut stream, &Echo, None)
                    .await
                    .unwrap();
            }
        });

        let jsonrpc_service = MeshService {
            backend: MeshServiceBackend::UdsStream(socket.clone()),
            encoding: MeshServiceEncoding::JsonRpc,
            component: "unregistered-line-service".to_owned(),
        };
        let rpc_reply = dispatch(
            &jsonrpc_service,
            TaggedRecord {
                component: NameOrTag::Name("radio".to_owned()),
                method: NameOrTag::Name("check".to_owned()),
                id: Some(json!(21)),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(rpc_reply.id, Some(json!(21)));
        assert_eq!(rpc_reply.result, Some(json!({"local": true})));

        let text_service = MeshService {
            backend: MeshServiceBackend::UdsStream(socket),
            encoding: MeshServiceEncoding::Text,
            component: "unregistered-line-service".to_owned(),
        };
        let text_reply = dispatch(
            &text_service,
            TaggedRecord {
                component: NameOrTag::Name("radio".to_owned()),
                method: NameOrTag::Name("check".to_owned()),
                id: Some(json!(22)),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(text_reply.id, Some(json!(22)));
        assert_eq!(text_reply.result, Some(json!({"local": true})));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn post_json_rpc_dispatches_and_accepts_api_key_headers() {
        let dir = tempfile::tempdir().unwrap();
        let node = Arc::new(crate::MeshNode::new(Some(dir.path().to_path_buf()), None));
        node.mesh_services
            .set_api_key(Some("secret-key".to_owned()));
        node.mesh_services.register(
            "echo",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(Echo)),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "echo".to_owned(),
            },
        );
        let state = AppState {
            ssh_client_manager: node.route_client_manager.clone(),
            ssh_server: node,
            target_http_address: None,
            web_root: None,
        };
        let _router: axum::Router<()> = routes().with_state(state.clone());

        let body = Bytes::from(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "echo.ping",
                "params": {}
            }))
            .unwrap(),
        );

        // Unauthorized without key
        let unauth = post_json_rpc(
            State(state.clone()),
            Query(DeliveryQuery::default()),
            HeaderMap::new(),
            None,
            body.clone(),
        )
        .await;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Authorized via X-Api-Key
        let mut x_api_headers = HeaderMap::new();
        x_api_headers.insert("x-api-key", "secret-key".parse().unwrap());
        let resp = post_json_rpc(
            State(state.clone()),
            Query(DeliveryQuery::default()),
            x_api_headers,
            None,
            body.clone(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            parsed,
            json!({"jsonrpc": "2.0", "id": 42, "result": {"local": true}})
        );

        // Authorized via Authorization: Bearer
        let mut bearer_headers = HeaderMap::new();
        bearer_headers.insert(
            header::AUTHORIZATION,
            "Bearer secret-key".parse().unwrap(),
        );
        let bearer = post_json_rpc(
            State(state),
            Query(DeliveryQuery::default()),
            bearer_headers,
            None,
            body,
        )
        .await;
        assert_eq!(bearer.status(), StatusCode::OK);
    }

    struct SchemaDirGuard {
        previous: Option<std::ffi::OsString>,
    }

    impl SchemaDirGuard {
        fn set(path: &std::path::Path) -> Self {
            let previous = std::env::var_os("MESH_SCHEMA_DIR");
            unsafe { std::env::set_var("MESH_SCHEMA_DIR", path) };
            Self { previous }
        }
    }

    impl Drop for SchemaDirGuard {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(prev) => unsafe { std::env::set_var("MESH_SCHEMA_DIR", prev) },
                None => unsafe { std::env::remove_var("MESH_SCHEMA_DIR") },
            }
        }
    }

    #[tokio::test]
    async fn schemas_routes_serve_cbor_and_json_catalogs() {
        let _env_lock = crate::test_utils::TEST_MUTEX.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let schema_dir = dir.path().join("schemas");
        let comp_dir = schema_dir.join("demo/2");
        std::fs::create_dir_all(&comp_dir).unwrap();
        let api = json!({
            "format": "mesh-api/1",
            "components": [{"name": "demo", "index": 12}],
            "types": [],
            "methods": [{
                "name": "demo.ping",
                "component": "demo",
                "method": "ping",
                "index": 1,
                "summary": "Ping demo",
                "visibility": "public",
                "request": {"fields": []},
                "response": {"fields": []}
            }]
        });
        std::fs::write(
            comp_dir.join("api.cbor"),
            mesh::cbor::encode_flat_plain_value_bytes(&api).unwrap(),
        )
        .unwrap();

        let _schema_guard = SchemaDirGuard::set(&schema_dir);

        let node = Arc::new(crate::MeshNode::new(Some(dir.path().to_path_buf()), None));
        let state = AppState {
            ssh_client_manager: node.route_client_manager.clone(),
            ssh_server: node,
            target_http_address: None,
            web_root: None,
        };

        let listed = list_schemas(
            State(state.clone()),
            Query(SchemaQuery::default()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(listed.status(), StatusCode::OK);
        let list_bytes = axum::body::to_bytes(listed.into_body(), usize::MAX)
            .await
            .unwrap();
        let list_json: Value = serde_json::from_slice(&list_bytes).unwrap();
        assert_eq!(list_json["schemas"][0]["component"], "demo");
        assert_eq!(list_json["schemas"][0]["versions"], json!(["2"]));

        let cbor_resp = get_schema(
            State(state.clone()),
            Path("demo".to_owned()),
            Query(SchemaQuery::default()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(cbor_resp.status(), StatusCode::OK);
        assert_eq!(
            cbor_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/cbor"
        );
        let cbor_bytes = axum::body::to_bytes(cbor_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let doc = mesh::api_schema::SchemaDoc::decode_cbor(&cbor_bytes).unwrap();
        assert_eq!(doc.format, mesh::api_schema::SCHEMA_FORMAT);
        assert_eq!(doc.methods[0].name, "demo.ping");

        let json_resp = get_schema_version(
            State(state.clone()),
            Path(("demo".to_owned(), "2".to_owned())),
            Query(SchemaQuery {
                apikey: None,
                format: Some("json".to_owned()),
            }),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(json_resp.status(), StatusCode::OK);
        let json_bytes = axum::body::to_bytes(json_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json_val: Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(json_val["format"], mesh::api_schema::SCHEMA_FORMAT);
        assert_eq!(json_val["methods"][0]["name"], "demo.ping");

        let tools_resp = get_schema(
            State(state),
            Path("demo".to_owned()),
            Query(SchemaQuery {
                apikey: None,
                format: Some("tools".to_owned()),
            }),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(tools_resp.status(), StatusCode::OK);
        let tools_bytes = axum::body::to_bytes(tools_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let tools_val: Value = serde_json::from_slice(&tools_bytes).unwrap();
        assert_eq!(tools_val[0]["name"], "demo.ping");
    }

    struct CborNumericReplyHandler;

    #[async_trait]
    impl TaggedRecordHandler for CborNumericReplyHandler {
        async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
            Ok(Some(TaggedRecord {
                id: record.id,
                result: Some(json!({"1": "ready", "2": 42})),
                ..Default::default()
            }))
        }
    }

    #[tokio::test]
    async fn post_call_projects_cbor_response_field_names_in_json_and_text() {
        let _env_lock = crate::test_utils::TEST_MUTEX.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let schema_dir = dir.path().join("schemas");
        let comp_dir = schema_dir.join("postcall_demo/1");
        std::fs::create_dir_all(&comp_dir).unwrap();
        let doc = mesh::api_schema::SchemaDoc {
            components: vec![mesh::api_schema::ComponentDef {
                name: "postcall_demo".to_owned(),
                index: Some(12),
                ..Default::default()
            }],
            methods: vec![mesh::api_schema::MethodDef {
                name: "postcall_demo.info".to_owned(),
                component: "postcall_demo".to_owned(),
                method: "info".to_owned(),
                index: Some(1),
                component_index: Some(12),
                summary: "Read info".to_owned(),
                doc: None,
                visibility: "public".to_owned(),
                request: mesh::api_schema::ShapeDef::default(),
                response: mesh::api_schema::ShapeDef {
                    type_ref: None,
                    fields: vec![
                        mesh::api_schema::FieldDef {
                            tag: 1,
                            name: "status".to_owned(),
                            field_type: "string".to_owned(),
                            ..Default::default()
                        },
                        mesh::api_schema::FieldDef {
                            tag: 2,
                            name: "uptime_ms".to_owned(),
                            field_type: "u64".to_owned(),
                            ..Default::default()
                        },
                    ],
                    max_encoded_size: None,
                },
                errors: Vec::new(),
                deprecated: false,
                options: std::collections::BTreeMap::new(),
            }],
            ..Default::default()
        };
        std::fs::write(comp_dir.join("api.cbor"), doc.encode_cbor().unwrap()).unwrap();
        let _schema_guard = SchemaDirGuard::set(&schema_dir);

        let node = Arc::new(crate::MeshNode::new(Some(dir.path().to_path_buf()), None));
        node.mesh_services.register(
            "postcall_demo",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(CborNumericReplyHandler)),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "postcall_demo".to_owned(),
            },
        );
        let state = AppState {
            ssh_client_manager: node.route_client_manager.clone(),
            ssh_server: node,
            target_http_address: None,
            web_root: None,
        };

        let json_resp = post_call(
            State(state.clone()),
            Path(("postcall_demo".to_owned(), "postcall_demo.info".to_owned())),
            Query(DeliveryQuery::default()),
            HeaderMap::new(),
            None,
            Bytes::from_static(b"{}"),
        )
        .await;
        assert_eq!(json_resp.status(), StatusCode::OK);
        let json_bytes = axum::body::to_bytes(json_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json_val: Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(json_val["method"], "postcall_demo.info");
        assert_eq!(json_val["result"]["status"], "ready");
        assert_eq!(json_val["result"]["uptime_ms"], 42);
        assert!(json_val["result"].get("1").is_none());
        assert!(json_val["result"].get("2").is_none());

        let text_resp = post_call(
            State(state),
            Path(("postcall_demo".to_owned(), "postcall_demo.info".to_owned())),
            Query(DeliveryQuery {
                format: Some("text".to_owned()),
                ..Default::default()
            }),
            HeaderMap::new(),
            None,
            Bytes::from_static(b"{}"),
        )
        .await;
        assert_eq!(text_resp.status(), StatusCode::OK);
        let text_bytes = axum::body::to_bytes(text_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(text_bytes.to_vec()).unwrap();
        assert!(text.contains("status=ready"), "unexpected text: {text}");
        assert!(text.contains("uptime_ms=42"), "unexpected text: {text}");
        assert!(!text.contains("1=ready"), "numeric tag leaked: {text}");
        assert!(!text.contains(" 2=42"), "numeric tag leaked: {text}");
    }

    #[tokio::test]
    async fn post_call_rejects_private_schema_methods() {
        let _env_lock = crate::test_utils::TEST_MUTEX.lock().await;
        let dir = tempfile::tempdir().unwrap();
        let schema_dir = dir.path().join("schemas");
        let comp_dir = schema_dir.join("visibility_demo/1");
        std::fs::create_dir_all(&comp_dir).unwrap();
        let doc = mesh::api_schema::SchemaDoc {
            components: vec![mesh::api_schema::ComponentDef {
                name: "visibility_demo".to_owned(),
                index: Some(13),
                ..Default::default()
            }],
            methods: vec![
                mesh::api_schema::MethodDef {
                    name: "visibility_demo.ping".to_owned(),
                    component: "visibility_demo".to_owned(),
                    method: "ping".to_owned(),
                    index: Some(1),
                    component_index: Some(13),
                    summary: "Public ping".to_owned(),
                    doc: None,
                    visibility: "public".to_owned(),
                    request: mesh::api_schema::ShapeDef::default(),
                    response: mesh::api_schema::ShapeDef::default(),
                    errors: Vec::new(),
                    deprecated: false,
                    options: std::collections::BTreeMap::new(),
                },
                mesh::api_schema::MethodDef {
                    name: "visibility_demo.internal".to_owned(),
                    component: "visibility_demo".to_owned(),
                    method: "internal".to_owned(),
                    index: Some(2),
                    component_index: Some(13),
                    summary: "Private internal method".to_owned(),
                    doc: None,
                    visibility: "private".to_owned(),
                    request: mesh::api_schema::ShapeDef::default(),
                    response: mesh::api_schema::ShapeDef::default(),
                    errors: Vec::new(),
                    deprecated: false,
                    options: std::collections::BTreeMap::new(),
                },
            ],
            ..Default::default()
        };
        std::fs::write(comp_dir.join("api.cbor"), doc.encode_cbor().unwrap()).unwrap();
        let _schema_guard = SchemaDirGuard::set(&schema_dir);

        let node = Arc::new(crate::MeshNode::new(Some(dir.path().to_path_buf()), None));
        node.mesh_services.register(
            "visibility_demo",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(Echo)),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "visibility_demo".to_owned(),
            },
        );
        let state = AppState {
            ssh_client_manager: node.route_client_manager.clone(),
            ssh_server: node,
            target_http_address: None,
            web_root: None,
        };

        let public_resp = post_call(
            State(state.clone()),
            Path(("visibility_demo".to_owned(), "visibility_demo.ping".to_owned())),
            Query(DeliveryQuery::default()),
            HeaderMap::new(),
            None,
            Bytes::from_static(b"{}"),
        )
        .await;
        assert_eq!(public_resp.status(), StatusCode::OK);

        let private_resp = post_call(
            State(state),
            Path((
                "visibility_demo".to_owned(),
                "visibility_demo.internal".to_owned(),
            )),
            Query(DeliveryQuery::default()),
            HeaderMap::new(),
            None,
            Bytes::from_static(b"{}"),
        )
        .await;
        assert_eq!(private_resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn post_record_stamps_and_overwrites_caller_identity() {
        struct CaptureFrom(Arc<std::sync::Mutex<Option<mesh::auth::PeerIdentity>>>);

        #[async_trait]
        impl TaggedRecordHandler for CaptureFrom {
            async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
                *self.0.lock().unwrap() = record.from.clone();
                Ok(Some(TaggedRecord {
                    id: record.id,
                    result: Some(json!({"ok": true})),
                    ..Default::default()
                }))
            }
        }

        let captured = Arc::new(std::sync::Mutex::new(None));
        let dir = tempfile::tempdir().unwrap();
        let node = Arc::new(crate::MeshNode::new(Some(dir.path().to_path_buf()), None));
        node.mesh_services.set_api_key(None);
        node.mesh_services.register(
            "cap",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(CaptureFrom(captured.clone()))),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "cap".to_owned(),
            },
        );
        let state = AppState {
            ssh_client_manager: node.route_client_manager.clone(),
            ssh_server: node.clone(),
            target_http_address: None,
            web_root: None,
        };

        let spoofed = TaggedRecord {
            component: mesh::tagged::NameOrTag::Name("cap".into()),
            method: mesh::tagged::NameOrTag::Name("ping".into()),
            id: Some(json!(1)),
            from: Some(mesh::auth::PeerIdentity::from_name("root@example.com")),
            ..Default::default()
        };
        let cbor_body = Bytes::from(encode_record(&spoofed).unwrap());
        let mut cbor_headers = HeaderMap::new();
        cbor_headers.insert(header::CONTENT_TYPE, "application/cbor".parse().unwrap());

        // Without identity or API key: stamped as anon, overwriting spoofed `from`
        let resp = post_record(
            State(state.clone()),
            Path("cap".to_owned()),
            Query(DeliveryQuery::default()),
            cbor_headers.clone(),
            None,
            cbor_body.clone(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            *captured.lock().unwrap(),
            Some(mesh::auth::PeerIdentity::anon())
        );

        // With API key configured, mTLS/httpauth Identity bypasses shared key and stamps identity
        node.mesh_services.set_api_key(Some("secret".to_owned()));
        let resp = post_record(
            State(state),
            Path("cap".to_owned()),
            Query(DeliveryQuery::default()),
            cbor_headers,
            Some(axum::Extension(crate::httpauth::Identity {
                name: "alice@example.com".to_owned(),
                method: crate::httpauth::AuthMethod::Mtls,
            })),
            cbor_body,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            *captured.lock().unwrap(),
            Some(mesh::auth::PeerIdentity::from_name("alice@example.com"))
        );
    }

    #[tokio::test]
    async fn post_record_forwards_via_gateway_including_oneway() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("remote.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let (oneway_tx, oneway_rx) = tokio::sync::oneshot::channel::<TaggedRecord>();
        let server_task = tokio::spawn(async move {
            // Request/response connection
            let (mut req_stream, _) = listener.accept().await.unwrap();
            let req = mesh::wire::read_cbor_record(&mut req_stream)
                .await
                .unwrap()
                .unwrap();
            assert!(req.to.is_none());
            let reply = response_ok(req.id.unwrap(), json!({"forwarded": true}));
            mesh::wire::write_cbor_record(&mut req_stream, &reply)
                .await
                .unwrap();

            // One-way message connection
            let (mut ow_stream, _) = listener.accept().await.unwrap();
            let ow = mesh::wire::read_cbor_record(&mut ow_stream)
                .await
                .unwrap()
                .unwrap();
            let _ = oneway_tx.send(ow);
        });

        let node = Arc::new(crate::MeshNode::new(Some(dir.path().to_path_buf()), None));
        node.mesh_services.set_api_key(None);
        let state = AppState {
            ssh_client_manager: node.route_client_manager.clone(),
            ssh_server: node,
            target_http_address: None,
            web_root: None,
        };
        let to = format!("uds://{}", sock_path.display());

        let mut cbor_headers = HeaderMap::new();
        cbor_headers.insert(header::CONTENT_TYPE, "application/cbor".parse().unwrap());

        let req_record = TaggedRecord {
            component: NameOrTag::Name("remote".into()),
            method: NameOrTag::Name("ping".into()),
            id: Some(json!(5)),
            ..Default::default()
        };
        let resp = post_record(
            State(state.clone()),
            Path("unregistered".to_owned()),
            Query(DeliveryQuery {
                to: Some(to.clone()),
                ..Default::default()
            }),
            cbor_headers.clone(),
            None,
            Bytes::from(encode_record(&req_record).unwrap()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["result"]["forwarded"], true);

        let ow_record = TaggedRecord {
            component: NameOrTag::Name("remote".into()),
            method: NameOrTag::Name("notify".into()),
            id: None,
            ..Default::default()
        };
        let ow_resp = post_record(
            State(state),
            Path("unregistered".to_owned()),
            Query(DeliveryQuery {
                to: Some(to),
                mode: Some("oneway".to_owned()),
                ..Default::default()
            }),
            cbor_headers,
            None,
            Bytes::from(encode_record(&ow_record).unwrap()),
        )
        .await;
        assert_eq!(ow_resp.status(), StatusCode::ACCEPTED);
        let ow_received = oneway_rx.await.unwrap();
        assert!(ow_received.id.is_none());
        assert!(ow_received.to.is_none());
        assert_eq!(ow_received.method.text(), "notify");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn post_record_and_json_rpc_dispatch_unregistered_gateway_builtins() {
        let dir = tempfile::tempdir().unwrap();
        let node = Arc::new(crate::MeshNode::new(Some(dir.path().to_path_buf()), None));
        node.mesh_services.set_api_key(None);
        let state = AppState {
            ssh_client_manager: node.route_client_manager.clone(),
            ssh_server: node,
            target_http_address: None,
            web_root: None,
        };

        let mut cbor_headers = HeaderMap::new();
        cbor_headers.insert(header::CONTENT_TYPE, "application/cbor".parse().unwrap());
        let record = TaggedRecord {
            component: NameOrTag::Name("files".into()),
            method: NameOrTag::Name("list".into()),
            id: Some(json!(1)),
            ..Default::default()
        };
        let resp = post_record(
            State(state.clone()),
            Path("files".to_owned()),
            Query(DeliveryQuery::default()),
            cbor_headers,
            None,
            Bytes::from(encode_record(&record).unwrap()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed["result"]["entries"].is_array(), "{parsed}");

        let rpc_body = Bytes::from(
            serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "files.list",
                "params": {}
            }))
            .unwrap(),
        );
        let rpc_resp = post_json_rpc(
            State(state),
            Query(DeliveryQuery::default()),
            HeaderMap::new(),
            None,
            rpc_body,
        )
        .await;
        assert_eq!(rpc_resp.status(), StatusCode::OK);
        let rpc_bytes = axum::body::to_bytes(rpc_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let rpc_parsed: Value = serde_json::from_slice(&rpc_bytes).unwrap();
        assert!(rpc_parsed["result"]["entries"].is_array(), "{rpc_parsed}");
    }

    #[tokio::test]
    async fn post_record_preserves_registered_service_precedence_for_bearer_to() {
        struct CaptureTo(Arc<std::sync::Mutex<Option<Value>>>);

        #[async_trait]
        impl TaggedRecordHandler for CaptureTo {
            async fn handle_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
                *self.0.lock().unwrap() = record.to.clone();
                Ok(Some(response_ok(record.id.unwrap(), json!({"ok": true}))))
            }

            async fn forward_record(&self, record: TaggedRecord) -> Result<Option<TaggedRecord>> {
                self.handle_record(record).await
            }
        }

        let captured = Arc::new(std::sync::Mutex::new(None));
        let dir = tempfile::tempdir().unwrap();
        let node = Arc::new(crate::MeshNode::new(Some(dir.path().to_path_buf()), None));
        node.mesh_services.set_api_key(None);
        node.mesh_services.register(
            "lmesh",
            MeshService {
                backend: MeshServiceBackend::Direct(Arc::new(CaptureTo(captured.clone()))),
                encoding: MeshServiceEncoding::TaggedCbor,
                component: "lmesh".to_owned(),
            },
        );
        let state = AppState {
            ssh_client_manager: node.route_client_manager.clone(),
            ssh_server: node,
            target_http_address: None,
            web_root: None,
        };

        let mut cbor_headers = HeaderMap::new();
        cbor_headers.insert(header::CONTENT_TYPE, "application/cbor".parse().unwrap());
        let record = TaggedRecord {
            component: NameOrTag::Name("discovery".into()),
            method: NameOrTag::Name("nodes".into()),
            id: Some(json!(3)),
            ..Default::default()
        };
        let resp = post_record(
            State(state),
            Path("lmesh".to_owned()),
            Query(DeliveryQuery {
                to: Some("espnow://aa:bb:cc:dd:ee:01".to_owned()),
                ..Default::default()
            }),
            cbor_headers,
            None,
            Bytes::from(encode_record(&record).unwrap()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            *captured.lock().unwrap(),
            Some(Value::String("espnow://aa:bb:cc:dd:ee:01".to_owned()))
        );
    }
}
