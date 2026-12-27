//! Protocol-neutral service identity, common handlers, and resource metadata.
//!
//! A worker can ship generated metadata without linking a gateway protocol.
//! JSON/text, tagged-CBOR, HTTP, CLI, or the optional `mesh-mcp` adapter may
//! all consume the same registry.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::paths::AppPaths;
use crate::protocol::Response;
use crate::tagged::NameOrTag;

/// Static or file-backed structured metadata.
#[derive(Debug, Clone)]
pub enum JsonSource {
    File(PathBuf),
    Static(Value),
}

/// A resource exposed through the service registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceSpec {
    pub uri: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip)]
    source: Option<ResourceSource>,
}

#[derive(Debug, Clone)]
enum ResourceSource {
    File(PathBuf),
    StaticText(String),
    StaticJson(Value),
}

/// Encoding- and transport-neutral metadata registry for a mesh service.
#[derive(Debug, Clone)]
pub struct ServiceRegistry {
    server_name: String,
    server_title: Option<String>,
    server_version: String,
    instructions: Option<String>,
    res_dirs: Vec<PathBuf>,
    tools: JsonSource,
    resources: Vec<ResourceSpec>,
}

impl ServiceRegistry {
    /// Create a registry using `MESH_RES_DIR` or the standard per-app overlay.
    pub fn new(server_name: impl Into<String>) -> Self {
        let server_name = server_name.into();
        let res_dirs = AppPaths::for_app(&server_name).resource_dirs();
        let tools = JsonSource::File(first_resource_dir(&res_dirs).join("tools.json"));
        Self {
            server_name,
            server_title: None,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            instructions: None,
            res_dirs,
            tools,
            resources: Vec::new(),
        }
    }

    /// Set the base directory for file-backed resources.
    pub fn with_res_dir(mut self, res_dir: impl Into<PathBuf>) -> Self {
        self.res_dirs = vec![res_dir.into()];
        if matches!(self.tools, JsonSource::File(_)) {
            self.tools = JsonSource::File(first_resource_dir(&self.res_dirs).join("tools.json"));
        }
        self
    }

    /// Set a non-default `tools.json` path.
    pub fn with_tools_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.tools = JsonSource::File(path.into());
        self
    }

    /// Set a static generated tools catalog.
    pub fn with_tools_json(mut self, tools: Value) -> Self {
        self.tools = JsonSource::Static(tools);
        self
    }

    /// Set optional display title.
    pub fn with_server_title(mut self, title: impl Into<String>) -> Self {
        self.server_title = Some(title.into());
        self
    }

    /// Set the version reported by the common service initialization method.
    pub fn with_server_version(mut self, version: impl Into<String>) -> Self {
        self.server_version = version.into();
        self
    }

    /// Set optional service instructions.
    pub fn with_instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(instructions.into());
        self
    }

    /// Register a file-backed resource.
    pub fn add_file_resource(
        mut self,
        uri: impl Into<String>,
        path: impl Into<PathBuf>,
        mime_type: Option<String>,
    ) -> Self {
        let uri = uri.into();
        let path = path.into();
        let name = Path::new(&uri)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("resource")
            .to_string();
        self.resources.push(ResourceSpec {
            uri,
            name,
            title: None,
            description: None,
            mime_type,
            size: std::fs::metadata(&path).ok().map(|m| m.len()),
            source: Some(ResourceSource::File(path)),
        });
        self
    }

    /// Register a static text resource.
    pub fn add_static_text_resource(
        mut self,
        uri: impl Into<String>,
        name: impl Into<String>,
        text: impl Into<String>,
        mime_type: Option<String>,
    ) -> Self {
        self.resources.push(ResourceSpec {
            uri: uri.into(),
            name: name.into(),
            title: None,
            description: None,
            mime_type,
            size: None,
            source: Some(ResourceSource::StaticText(text.into())),
        });
        self
    }

    /// Register a static JSON resource.
    pub fn add_static_json_resource(
        mut self,
        uri: impl Into<String>,
        name: impl Into<String>,
        value: Value,
    ) -> Self {
        self.resources.push(ResourceSpec {
            uri: uri.into(),
            name: name.into(),
            title: None,
            description: None,
            mime_type: Some("application/json".to_string()),
            size: None,
            source: Some(ResourceSource::StaticJson(value)),
        });
        self
    }

    /// Return common service identity independent of the calling protocol.
    pub fn initialize(&self) -> Response {
        let mut result = json!({
            "name": self.server_name,
            "version": self.server_version,
        });
        if let Some(title) = &self.server_title {
            result["title"] = json!(title);
        }
        if let Some(instructions) = &self.instructions {
            result["instructions"] = json!(instructions);
        }
        Response::ok_with_data(result)
    }

    /// Load the generated service tool catalog.
    pub async fn tools(&self) -> Response {
        match self.read_json_source(&self.tools).await {
            Ok(value) => {
                if value.get("tools").is_some() {
                    Response::ok_with_data(value)
                } else {
                    Response::ok_with_data(json!({ "tools": value }))
                }
            }
            Err(e) => {
                if let Some(Ok(resolved)) =
                    crate::catalog::service_catalog_resolver().resolve(&self.server_name)
                {
                    return Response::ok_with_data(json!({ "tools": (*resolved.tools).clone() }));
                }
                Response::err(e)
            }
        }
    }

    /// List resources registered with this service.
    pub async fn resources(&self) -> Response {
        let mut resources = Vec::new();
        for resource in &self.resources {
            resources.push(resource_public_json(resource));
        }
        for resource in self.scan_resource_dir().await {
            resources.push(resource_public_json(&resource));
        }
        Response::ok_with_data(json!({ "resources": resources }))
    }

    /// Read one registered resource by URI.
    pub async fn read_resource(&self, uri: &str) -> Response {
        for resource in &self.resources {
            if resource.uri == uri {
                return match read_registered_resource(resource).await {
                    Ok(content) => Response::ok_with_data(json!({ "contents": [content] })),
                    Err(e) => Response::err(e),
                };
            }
        }

        let Some(path) = uri.strip_prefix("file://").map(PathBuf::from) else {
            return Response::err("unsupported resource uri");
        };
        if !self.res_dirs.iter().any(|dir| path_is_under(&path, dir)) {
            return Response::err("resource is outside resource directories");
        }
        match read_file_resource(uri.to_string(), &path).await {
            Ok(content) => Response::ok_with_data(json!({ "contents": [content] })),
            Err(e) => Response::err(e),
        }
    }

    pub fn name(&self) -> &str {
        &self.server_name
    }

    pub fn title(&self) -> Option<&str> {
        self.server_title.as_deref()
    }

    pub fn version(&self) -> &str {
        &self.server_version
    }

    pub fn instructions(&self) -> Option<&str> {
        self.instructions.as_deref()
    }

    async fn read_json_source(&self, source: &JsonSource) -> Result<Value, String> {
        match source {
            JsonSource::Static(value) => Ok(value.clone()),
            JsonSource::File(path) => {
                let mut last_error = None;
                for candidate in self.json_source_candidates(path) {
                    match tokio::fs::read(&candidate).await {
                        Ok(bytes) => {
                            return serde_json::from_slice(&bytes)
                                .map_err(|e| format!("parse {}: {}", candidate.display(), e));
                        }
                        Err(e) => {
                            last_error = Some(format!("read {}: {}", candidate.display(), e));
                        }
                    }
                }
                Err(last_error.unwrap_or_else(|| "no JSON source candidates".to_string()))
            }
        }
    }

    fn json_source_candidates(&self, path: &Path) -> Vec<PathBuf> {
        if path.file_name().and_then(|s| s.to_str()) == Some("tools.json")
            && self
                .res_dirs
                .iter()
                .any(|dir| path == dir.join("tools.json"))
        {
            return self
                .res_dirs
                .iter()
                .map(|dir| dir.join("tools.json"))
                .collect();
        }
        vec![path.to_path_buf()]
    }

    async fn scan_resource_dir(&self) -> Vec<ResourceSpec> {
        let mut resources = Vec::new();
        let mut seen_names = std::collections::HashSet::new();
        for dir in &self.res_dirs {
            let mut entries = match tokio::fs::read_dir(dir).await {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            while let Ok(Some(entry)) = entries.next_entry().await {
                let path = entry.path();
                let Ok(meta) = entry.metadata().await else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let Some(name) = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string)
                else {
                    continue;
                };
                if !seen_names.insert(name.clone()) {
                    continue;
                }
                resources.push(ResourceSpec {
                    uri: file_uri(&path),
                    name,
                    title: None,
                    description: None,
                    mime_type: Some(mime_for_path(&path)),
                    size: Some(meta.len()),
                    source: Some(ResourceSource::File(path)),
                });
            }
        }
        resources
    }
}

fn first_resource_dir(res_dirs: &[PathBuf]) -> PathBuf {
    res_dirs
        .first()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("/opt/mesh/resources"))
}

fn resource_public_json(resource: &ResourceSpec) -> Value {
    let mut value = serde_json::to_value(resource).unwrap_or_else(|_| json!({}));
    if let Some(obj) = value.as_object_mut() {
        obj.remove("source");
    }
    value
}

async fn read_registered_resource(resource: &ResourceSpec) -> Result<Value, String> {
    match resource.source.as_ref() {
        Some(ResourceSource::StaticText(text)) => Ok(json!({
            "uri": resource.uri,
            "mimeType": resource.mime_type.clone().unwrap_or_else(|| "text/plain".to_string()),
            "text": text
        })),
        Some(ResourceSource::StaticJson(value)) => Ok(json!({
            "uri": resource.uri,
            "mimeType": resource.mime_type.clone().unwrap_or_else(|| "application/json".to_string()),
            "text": serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
        })),
        Some(ResourceSource::File(path)) => read_file_resource(resource.uri.clone(), path).await,
        None => Err("resource has no content source".to_string()),
    }
}

async fn read_file_resource(uri: String, path: &Path) -> Result<Value, String> {
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| format!("read {}: {}", path.display(), e))?;
    let mime_type = mime_for_path(path);
    if is_text_mime(&mime_type) {
        let text = String::from_utf8(bytes)
            .map_err(|e| format!("{} is not valid UTF-8: {}", path.display(), e))?;
        Ok(json!({
            "uri": uri,
            "mimeType": mime_type,
            "text": text
        }))
    } else {
        Ok(json!({
            "uri": uri,
            "mimeType": mime_type,
            "blob": base64_encode(&bytes)
        }))
    }
}

fn path_is_under(path: &Path, base: &Path) -> bool {
    let Ok(path) = std::fs::canonicalize(path) else {
        return false;
    };
    let Ok(base) = std::fs::canonicalize(base) else {
        return false;
    };
    path.starts_with(base)
}

pub fn file_uri(path: &Path) -> String {
    format!("file://{}", path.to_string_lossy())
}

pub fn mime_for_path(path: &Path) -> String {
    match path.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "json" => "application/json",
        "md" => "text/markdown",
        "txt" | "log" => "text/plain",
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" => "application/javascript",
        "toml" => "application/toml",
        "yaml" | "yml" => "application/yaml",
        "rs" => "text/x-rust",
        _ => "application/octet-stream",
    }
    .to_string()
}

pub fn is_text_mime(mime_type: &str) -> bool {
    mime_type.starts_with("text/")
        || matches!(
            mime_type,
            "application/json" | "application/javascript" | "application/toml" | "application/yaml"
        )
}

pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Numeric identity and name of every common method, from `API.md`
/// (`mesh` 2000, `trace` 2001). Numbers dispatch the CBOR form; names are the
/// JSON/JSONL form. A service registers these beside its own numbered methods.
pub const COMMON_METHODS: &[(u64, u64, &str)] = &[
    (
        crate::generated_api_ids::COMPONENT_MESH as u64,
        crate::generated_api_ids::METHOD_MESH_INITIALIZE as u64,
        "mesh.initialize",
    ),
    (
        crate::generated_api_ids::COMPONENT_MESH as u64,
        crate::generated_api_ids::METHOD_MESH_TOOLS as u64,
        "mesh.tools",
    ),
    (
        crate::generated_api_ids::COMPONENT_MESH as u64,
        crate::generated_api_ids::METHOD_MESH_LIFECYCLE as u64,
        "mesh.lifecycle",
    ),
    // Carries an accepted client socket FD via SCM_RIGHTS, so
    // `ServiceRegistry::dispatch` leaves it `NotHandled` for the seqpacket
    // accept loop.
    (
        crate::generated_api_ids::COMPONENT_MESH as u64,
        crate::generated_api_ids::METHOD_MESH_ACCEPTED_FD as u64,
        "mesh.accepted_fd",
    ),
    (
        crate::generated_api_ids::COMPONENT_TRACE as u64,
        crate::generated_api_ids::METHOD_TRACE_SUBSCRIBE as u64,
        "trace.subscribe",
    ),
    (
        crate::generated_api_ids::COMPONENT_TRACE as u64,
        crate::generated_api_ids::METHOD_TRACE_SET_LEVEL as u64,
        "trace.set_level",
    ),
    (
        crate::generated_api_ids::COMPONENT_TRACE as u64,
        crate::generated_api_ids::METHOD_TRACE_GET_LEVEL as u64,
        "trace.get_level",
    ),
];

/// The canonical name of a common method number, if it is one.
pub fn common_method_name(component: u64, method: u64) -> Option<&'static str> {
    COMMON_METHODS
        .iter()
        .find(|(c, m, _)| *c == component && *m == method)
        .map(|(_, _, name)| *name)
}

/// The number of a common method name (canonical or the short alias), for
/// gateways that translate names to numbers at the edge.
pub fn common_method_identity(name: &str) -> Option<(u64, u64)> {
    COMMON_METHODS
        .iter()
        .find(|(_, _, canonical)| *canonical == name)
        .map(|(c, m, _)| (*c, *m))
}

/// Result of offering one decoded method and field map to the common registry.
/// Transport adapters retain ownership of framing, correlation, and encoding.
pub enum CommonDispatch {
    Response(Response),
    NotHandled,
}

impl ServiceRegistry {
    /// Offer a tagged request to the built-in mesh handlers and preserve its
    /// correlation ID in the tagged response. `None` means the request belongs
    /// to an application handler.
    pub async fn dispatch_tagged(
        &self,
        request: &crate::tagged::TaggedRecord,
    ) -> anyhow::Result<Option<crate::tagged::TaggedRecord>> {
        use anyhow::Context;

        let mut decoded = crate::tagged::to_json(request, None);
        let fields = decoded
            .as_object_mut()
            .context("tagged request must decode to an object")?;
        // A numbered request is resolved by number; one that is not a common
        // method belongs to the service's own handlers.
        let method = match (&request.component, &request.method) {
            (NameOrTag::Tag(component), NameOrTag::Tag(method)) => {
                match common_method_name(u64::from(*component), u64::from(*method)) {
                    Some(name) => name.to_string(),
                    None => return Ok(None),
                }
            }
            _ => fields
                .get("method")
                .and_then(Value::as_str)
                .context("tagged request is missing its method")?
                .to_string(),
        };
        let tagged_fields: &[(&str, u32)] = match method.as_str() {
            "mesh.lifecycle" => &[("action", 1), ("cause", 2), ("observed", 3)],
            "trace.set_level" => &[("level", 1)],
            _ => &[],
        };
        for (name, tag) in tagged_fields {
            if let Some(value) = fields.remove(&format!("@{tag}")) {
                fields.entry((*name).to_string()).or_insert(value);
            }
        }
        let CommonDispatch::Response(response) = self.dispatch(&method, fields).await else {
            return Ok(None);
        };
        let id = request
            .id
            .clone()
            .context("common method requires a correlation id")?;
        let response_fields: &[(&str, u32)] = match method.as_str() {
            "mesh.initialize" => &[
                ("name", 1),
                ("version", 2),
                ("title", 3),
                ("instructions", 4),
            ],
            "mesh.tools" => &[("tools", 1)],
            "mesh.lifecycle" => &[("subscribers", 1)],
            "trace.set_level" | "trace.get_level" => &[("level", 1), ("message", 2)],
            "trace.subscribe" => &[("subscribed", 1), ("service", 2)],
            _ => &[],
        };
        Ok(Some(if response.success {
            let mut data = response.data.unwrap_or_default();
            if let Some(fields) = data.as_object_mut() {
                for (name, tag) in response_fields {
                    if let Some(value) = fields.remove(*name) {
                        fields.insert(tag.to_string(), value);
                    }
                }
            }
            crate::wire::response_ok(id, data)
        } else {
            crate::wire::response_error(id, response.error.unwrap_or_default().into())
        }))
    }

    /// Dispatch one tagged-CBOR request by number (or by name when the record
    /// carries text names) and return the encoded response. `None` means the
    /// request is not a common method. This is the form a numbered registry
    /// (for example `dmesh_server::registry`) registers for the common
    /// components; the name-keyed JSON entry points remain for gateways.
    pub async fn dispatch_cbor(&self, request: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
        let record = crate::cbor::decode_record(request)?;
        match self.dispatch_tagged(&record).await? {
            Some(response) => Ok(Some(crate::cbor::encode_record(&response)?)),
            None => Ok(None),
        }
    }

    /// Dispatch the handlers installed by every mesh service registry after an
    /// adapter has decoded its wire representation. These currently cover
    /// service discovery, supervisor lifecycle, and trace configuration.
    pub async fn dispatch(
        &self,
        method: &str,
        fields: &serde_json::Map<String, Value>,
    ) -> CommonDispatch {
        let response = match method {
            "mesh.lifecycle" | "lifecycle" => {
                match serde_json::from_value::<crate::lifecycle::LifecycleEvent>(Value::Object(
                    fields.clone(),
                )) {
                    Ok(event) => Response::ok_with_data(json!({
                        "subscribers": crate::lifecycle::publish(event),
                    })),
                    Err(error) => Response::err(format!("invalid mesh.lifecycle event: {error}")),
                }
            }
            "mesh.initialize" | "initialize" => self.initialize(),
            "mesh.tools" | "tools" => self.tools().await,
            "trace.set_level" | "set_level" | "set_trace_level" | "set_source_level" => {
                let level = fields
                    .get("level")
                    .and_then(Value::as_str)
                    .unwrap_or("info");
                let request = crate::local_trace::TraceLevelRequest {
                    level: level.to_string(),
                };
                match crate::local_trace::set_trace_level(&request) {
                    Ok(response) => {
                        Response::ok_with_data(serde_json::to_value(response).unwrap_or_default())
                    }
                    Err(response) => Response::err(
                        response
                            .message
                            .unwrap_or_else(|| "Failed to set trace level".to_string()),
                    ),
                }
            }
            "trace.get_level" | "get_level" | "get_trace_level" => Response::ok_with_data(
                serde_json::to_value(crate::local_trace::get_trace_level()).unwrap_or_default(),
            ),
            "trace.subscribe" | "subscribe" => Response::ok_with_data(json!({
                "subscribed": true,
                "service": self.name(),
            })),
            _ => return CommonDispatch::NotHandled,
        };
        CommonDispatch::Response(response)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tagged::{NameOrTag, TaggedRecord};

    #[tokio::test]
    async fn registry_dispatches_named_tagged_common_methods() {
        let registry = ServiceRegistry::new("demo");
        let request = TaggedRecord {
            component: NameOrTag::Name("mesh".to_string()),
            method: NameOrTag::Name("initialize".to_string()),
            id: Some(json!(7)),
            ..Default::default()
        };
        let response = registry.dispatch_tagged(&request).await.unwrap().unwrap();
        assert_eq!(response.id, Some(json!(7)));
        assert_eq!(response.result.unwrap()["1"], "demo");
    }

    #[tokio::test]
    async fn registry_dispatches_numbered_common_methods() {
        let registry = ServiceRegistry::new("demo");
        let request = TaggedRecord {
            component: NameOrTag::Tag(2000),
            method: NameOrTag::Tag(1),
            id: Some(json!(5)),
            ..Default::default()
        };
        let response = registry.dispatch_tagged(&request).await.unwrap().unwrap();
        assert_eq!(response.id, Some(json!(5)));
        assert_eq!(response.result.unwrap()["1"], "demo");

        // A number outside the common components is the service's own.
        let own = TaggedRecord {
            component: NameOrTag::Tag(1),
            method: NameOrTag::Tag(1),
            id: Some(json!(6)),
            ..Default::default()
        };
        assert!(registry.dispatch_tagged(&own).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn registry_dispatches_common_methods_as_cbor() {
        let registry = ServiceRegistry::new("demo");
        let request = TaggedRecord {
            component: NameOrTag::Tag(2001),
            method: NameOrTag::Tag(3),
            id: Some(json!(8)),
            ..Default::default()
        };
        let bytes = crate::cbor::encode_record(&request).unwrap();
        let response = registry.dispatch_cbor(&bytes).await.unwrap().unwrap();
        let response = crate::cbor::decode_record(&response).unwrap();
        assert_eq!(response.id, Some(json!(8)));
        assert!(response.result.unwrap().get("1").is_some());

        let unknown = TaggedRecord {
            component: NameOrTag::Tag(7),
            method: NameOrTag::Tag(7),
            id: Some(json!(9)),
            ..Default::default()
        };
        let bytes = crate::cbor::encode_record(&unknown).unwrap();
        assert!(registry.dispatch_cbor(&bytes).await.unwrap().is_none());
    }

    #[test]
    fn common_methods_have_unique_numbers_and_resolve_both_ways() {
        for (component, method, name) in COMMON_METHODS {
            assert_eq!(common_method_name(*component, *method), Some(*name));
            assert_eq!(common_method_identity(name), Some((*component, *method)));
        }
        assert_eq!(common_method_identity("mesh.initialize"), Some((2000, 1)));
        assert_eq!(common_method_name(1, 1), None);
    }

    fn write(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn env_lock() -> &'static std::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
    }

    #[tokio::test]
    async fn tools_json_prefers_explicit_resource_dir() {
        let temp = tempfile::tempdir().unwrap();
        let explicit = temp.path().join("explicit");
        let home_base = temp.path().join("home");
        let opt_base = temp.path().join("opt");
        write(
            &explicit.join("tools.json"),
            r#"{"tools":[{"name":"explicit"}]}"#,
        );
        write(
            &home_base.join("demo/etc/resources/tools.json"),
            r#"{"tools":[{"name":"home"}]}"#,
        );
        write(
            &opt_base.join("demo/resources/tools.json"),
            r#"{"tools":[{"name":"opt"}]}"#,
        );

        let registry = {
            let _guard = env_lock().lock().unwrap();
            unsafe {
                std::env::set_var("MESH_RES_DIR", &explicit);
                std::env::set_var("MESH_HOME_BASE", &home_base);
                std::env::set_var("MESH_OPT_BASE", &opt_base);
            }
            let registry = ServiceRegistry::new("demo");
            unsafe {
                std::env::remove_var("MESH_RES_DIR");
                std::env::remove_var("MESH_HOME_BASE");
                std::env::remove_var("MESH_OPT_BASE");
            }
            registry
        };
        let response = registry.tools().await;

        assert!(response.success);
        let data = response.data.unwrap();
        assert_eq!(data["tools"][0]["name"], "explicit");
    }

    #[tokio::test]
    async fn tools_json_prefers_home_overlay_before_package() {
        let temp = tempfile::tempdir().unwrap();
        let home_base = temp.path().join("home");
        let opt_base = temp.path().join("opt");
        write(
            &home_base.join("demo/etc/resources/tools.json"),
            r#"{"tools":[{"name":"home"}]}"#,
        );
        write(
            &opt_base.join("demo/resources/tools.json"),
            r#"{"tools":[{"name":"opt"}]}"#,
        );

        let registry = {
            let _guard = env_lock().lock().unwrap();
            unsafe {
                std::env::remove_var("MESH_RES_DIR");
                std::env::set_var("MESH_HOME_BASE", &home_base);
                std::env::set_var("MESH_OPT_BASE", &opt_base);
            }
            let registry = ServiceRegistry::new("demo");
            unsafe {
                std::env::remove_var("MESH_HOME_BASE");
                std::env::remove_var("MESH_OPT_BASE");
            }
            registry
        };
        let response = registry.tools().await;

        assert!(response.success);
        let data = response.data.unwrap();
        assert_eq!(data["tools"][0]["name"], "home");
    }

    #[tokio::test]
    async fn resources_list_overlays_home_over_package_by_name() {
        let temp = tempfile::tempdir().unwrap();
        let home_base = temp.path().join("home");
        let opt_base = temp.path().join("opt");
        write(&home_base.join("lmesh/etc/resources/readme.md"), "home");
        write(&opt_base.join("lmesh/resources/readme.md"), "opt");
        write(&opt_base.join("lmesh/resources/other.md"), "other");

        let registry = {
            let _guard = env_lock().lock().unwrap();
            unsafe {
                std::env::remove_var("MESH_RES_DIR");
                std::env::set_var("MESH_HOME_BASE", &home_base);
                std::env::set_var("MESH_OPT_BASE", &opt_base);
            }
            let registry = ServiceRegistry::new("lmesh");
            unsafe {
                std::env::remove_var("MESH_HOME_BASE");
                std::env::remove_var("MESH_OPT_BASE");
            }
            registry
        };
        let response = registry.resources().await;

        assert!(response.success);
        let data = response.data.unwrap();
        let resources = data["resources"].as_array().unwrap();
        let names: Vec<_> = resources
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["readme.md".to_string(), "other.md".to_string()]);
        assert!(
            resources[0]["uri"].as_str().unwrap().contains(
                &home_base
                    .join("lmesh/etc/resources/readme.md")
                    .to_string_lossy()
                    .to_string()
            )
        );
    }
}
