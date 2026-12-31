//! Optional MCP adapter over protocol-neutral mesh service registries and
//! dynamic file-backed resource directories.

use std::collections::HashSet;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};

use mesh::catalog::{MAX_SCHEMA_FILE_BYTES, schema_roots, validate_component, validate_version};
use mesh::jsonl::ProtocolFormat;
use mesh::paths::AppPaths;
use mesh::protocol::Response;
use mesh::registry::{ServiceRegistry, base64_encode, file_uri, is_text_mime, mime_for_path};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Metadata and resource catalog source consumed by the MCP adapter.
pub trait McpCatalog: Sync {
    fn name(&self) -> &str;
    fn version(&self) -> &str;
    fn title(&self) -> Option<&str> {
        None
    }
    fn instructions(&self) -> Option<&str> {
        None
    }
    fn tools(&self) -> impl Future<Output = Response> + Send;
    fn resources(&self) -> impl Future<Output = Response> + Send;
    fn read_resource(&self, uri: &str) -> impl Future<Output = Response> + Send;

    /// Optional underlying [`ServiceRegistry`] for common non-MCP methods.
    fn service_registry(&self) -> Option<&ServiceRegistry> {
        None
    }
}

impl McpCatalog for ServiceRegistry {
    fn name(&self) -> &str {
        ServiceRegistry::name(self)
    }

    fn version(&self) -> &str {
        ServiceRegistry::version(self)
    }

    fn title(&self) -> Option<&str> {
        ServiceRegistry::title(self)
    }

    fn instructions(&self) -> Option<&str> {
        ServiceRegistry::instructions(self)
    }

    fn tools(&self) -> impl Future<Output = Response> + Send {
        ServiceRegistry::tools(self)
    }

    fn resources(&self) -> impl Future<Output = Response> + Send {
        ServiceRegistry::resources(self)
    }

    fn read_resource(&self, uri: &str) -> impl Future<Output = Response> + Send {
        ServiceRegistry::read_resource(self, uri)
    }

    fn service_registry(&self) -> Option<&ServiceRegistry> {
        Some(self)
    }
}

/// Dynamic, uncached MCP catalog that rescans configured directories on every
/// request so `tools.json` and dropped resource files take effect without restart.
#[derive(Debug, Clone)]
pub struct DynamicMcpCatalog {
    server_name: String,
    server_title: Option<String>,
    server_version: String,
    instructions: Option<String>,
    /// Roots scanned for both top-level files and component subdirectories.
    top_level_dirs: Vec<PathBuf>,
    /// Shared schema roots scanned only for `<root>/<component>/...` subdirectories.
    component_only_dirs: Vec<PathBuf>,
    component_filter: Option<String>,
}

impl DynamicMcpCatalog {
    /// Create a dynamic catalog scanning the given directories directly.
    pub fn new(server_name: impl Into<String>, dirs: Vec<PathBuf>) -> Self {
        Self {
            server_name: server_name.into(),
            server_title: None,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            instructions: None,
            top_level_dirs: dedup_paths(dirs),
            component_only_dirs: Vec::new(),
            component_filter: None,
        }
    }

    /// Create a dynamic catalog from `MESH_MCP_DIR` (colon-separated override) or
    /// the app's resource directories followed by standard schema roots.
    pub fn from_env(server_name: impl Into<String>) -> Self {
        let server_name = server_name.into();
        let dirs = if let Some(override_dirs) = std::env::var_os("MESH_MCP_DIR") {
            let parsed: Vec<PathBuf> = std::env::split_paths(&override_dirs)
                .filter(|path| !path.as_os_str().is_empty())
                .collect();
            if !parsed.is_empty() {
                parsed
            } else {
                default_env_dirs(&server_name)
            }
        } else {
            default_env_dirs(&server_name)
        };
        Self::new(server_name, dirs)
    }

    /// Create a dynamic catalog scoped to one app: top-level files come from the
    /// app's own `resource_dirs()`, and shared `schema_roots()` contribute only
    /// `<root>/<app>/...` entries.
    pub fn for_app(app: impl Into<String>) -> Self {
        let app = app.into();
        let top_level_dirs = dedup_paths(AppPaths::for_accessible_app(&app).resource_dirs());
        let seen: HashSet<PathBuf> = top_level_dirs.iter().cloned().collect();
        let component_only_dirs = dedup_paths(
            schema_roots()
                .into_iter()
                .filter(|dir| !seen.contains(dir)),
        );
        Self {
            server_name: app.clone(),
            server_title: None,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            instructions: None,
            top_level_dirs,
            component_only_dirs,
            component_filter: Some(app),
        }
    }

    /// Restrict component subdirectory discovery (and `read_resource` under
    /// shared roots) to a single component name.
    pub fn with_component_filter(mut self, component: impl Into<String>) -> Self {
        self.component_filter = Some(component.into());
        self
    }

    pub fn with_server_title(mut self, title: impl Into<String>) -> Self {
        self.server_title = Some(title.into());
        self
    }

    pub fn with_server_version(mut self, version: impl Into<String>) -> Self {
        self.server_version = version.into();
        self
    }

    pub fn with_instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(instructions.into());
        self
    }

    fn collect_tools(&self) -> Vec<Value> {
        let mut merged = Vec::new();
        let mut seen_names = HashSet::new();

        for root in &self.top_level_dirs {
            let Some(root_canon) = canonical_root(root) else {
                continue;
            };
            for tool in load_dir_tools(root, &root_canon) {
                push_unique_tool(&mut merged, &mut seen_names, tool);
            }
            for (name, path) in sorted_dir_entries(root) {
                if name.starts_with('.') || name == "config.toml" {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let is_dir = meta.file_type().is_dir()
                    || (meta.file_type().is_symlink()
                        && fs::canonicalize(&path)
                            .ok()
                            .filter(|p| p.starts_with(&root_canon))
                            .is_some_and(|p| p.is_dir()));
                if !is_dir || !self.allows_component(&name) {
                    continue;
                }
                for tool in collect_component_tools(root, &root_canon, &name) {
                    push_unique_tool(&mut merged, &mut seen_names, tool);
                }
            }
        }

        for root in &self.component_only_dirs {
            let Some(root_canon) = canonical_root(root) else {
                continue;
            };
            let components = match &self.component_filter {
                Some(comp) => vec![comp.clone()],
                None => sorted_dir_entries(root)
                    .into_iter()
                    .filter(|(name, path)| {
                        !name.starts_with('.')
                            && fs::canonicalize(path)
                                .ok()
                                .filter(|p| p.starts_with(&root_canon))
                                .is_some_and(|p| p.is_dir())
                    })
                    .map(|(name, _)| name)
                    .collect(),
            };
            for component in components {
                if !self.allows_component(&component) {
                    continue;
                }
                for tool in collect_component_tools(root, &root_canon, &component) {
                    push_unique_tool(&mut merged, &mut seen_names, tool);
                }
            }
        }

        merged
    }

    fn collect_resources(&self) -> Vec<Value> {
        let mut resources = Vec::new();
        let mut seen_names = HashSet::new();

        for root in &self.top_level_dirs {
            let Some(root_canon) = canonical_root(root) else {
                continue;
            };
            let entries = sorted_dir_entries(root);
            let mut subdirs = Vec::new();

            for (name, path) in entries {
                if name.starts_with('.') || name == "config.toml" {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_dir() {
                    subdirs.push(name);
                    continue;
                }
                if let Some((_, target_meta)) = ensure_contained_file(&path, &root_canon) {
                    if seen_names.insert(name.clone()) {
                        resources.push(file_resource_json(name, &path, target_meta.len()));
                    }
                } else if meta.file_type().is_symlink() {
                    let target_is_dir = fs::canonicalize(&path)
                        .ok()
                        .filter(|p| p.starts_with(&root_canon))
                        .is_some_and(|p| p.is_dir());
                    if target_is_dir {
                        subdirs.push(name);
                    }
                }
            }

            for component in subdirs {
                if !self.allows_component(&component) {
                    continue;
                }
                for res in collect_component_resources(root, &root_canon, &component) {
                    let name = res
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if seen_names.insert(name) {
                        resources.push(res);
                    }
                }
            }
        }

        for root in &self.component_only_dirs {
            let Some(root_canon) = canonical_root(root) else {
                continue;
            };
            let components = match &self.component_filter {
                Some(comp) => vec![comp.clone()],
                None => sorted_dir_entries(root)
                    .into_iter()
                    .filter(|(name, path)| {
                        !name.starts_with('.')
                            && fs::canonicalize(path)
                                .ok()
                                .filter(|p| p.starts_with(&root_canon))
                                .is_some_and(|p| p.is_dir())
                    })
                    .map(|(name, _)| name)
                    .collect(),
            };
            for component in components {
                if !self.allows_component(&component) {
                    continue;
                }
                for res in collect_component_resources(root, &root_canon, &component) {
                    let name = res
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if seen_names.insert(name) {
                        resources.push(res);
                    }
                }
            }
        }

        resources
    }

    fn allows_component(&self, component: &str) -> bool {
        if validate_component(component).is_err() {
            return false;
        }
        match &self.component_filter {
            Some(filter) => component == filter,
            None => true,
        }
    }

    fn is_uri_allowed(&self, resolved: &Path) -> bool {
        for root in &self.top_level_dirs {
            let Some(root_canon) = canonical_root(root) else {
                continue;
            };
            if !resolved.starts_with(&root_canon) {
                continue;
            }
            match &self.component_filter {
                None => return true,
                Some(comp) => {
                    if resolved.parent() == Some(root_canon.as_path()) {
                        return true;
                    }
                    if validate_component(comp).is_ok()
                        && let Some(comp_canon) = canonical_root(&root.join(comp))
                        && comp_canon.starts_with(&root_canon)
                        && resolved.starts_with(&comp_canon)
                    {
                        return true;
                    }
                }
            }
        }

        for root in &self.component_only_dirs {
            let Some(root_canon) = canonical_root(root) else {
                continue;
            };
            match &self.component_filter {
                Some(comp) => {
                    if validate_component(comp).is_ok()
                        && let Some(comp_canon) = canonical_root(&root.join(comp))
                        && comp_canon.starts_with(&root_canon)
                        && resolved.starts_with(&comp_canon)
                    {
                        return true;
                    }
                }
                None => {
                    if resolved.starts_with(&root_canon) {
                        return true;
                    }
                }
            }
        }

        false
    }
}

impl McpCatalog for DynamicMcpCatalog {
    fn name(&self) -> &str {
        &self.server_name
    }

    fn version(&self) -> &str {
        &self.server_version
    }

    fn title(&self) -> Option<&str> {
        self.server_title.as_deref()
    }

    fn instructions(&self) -> Option<&str> {
        self.instructions.as_deref()
    }

    async fn tools(&self) -> Response {
        let catalog = self.clone();
        match tokio::task::spawn_blocking(move || catalog.collect_tools()).await {
            Ok(tools) => Response::ok_with_data(json!({ "tools": tools })),
            Err(error) => Response::err(format!("failed to scan MCP tools: {error}")),
        }
    }

    async fn resources(&self) -> Response {
        let catalog = self.clone();
        match tokio::task::spawn_blocking(move || catalog.collect_resources()).await {
            Ok(resources) => Response::ok_with_data(json!({ "resources": resources })),
            Err(error) => Response::err(format!("failed to scan MCP resources: {error}")),
        }
    }

    async fn read_resource(&self, uri: &str) -> Response {
        let catalog = self.clone();
        let uri = uri.to_owned();
        match tokio::task::spawn_blocking(move || catalog.read_resource_blocking(&uri)).await {
            Ok(response) => response,
            Err(error) => Response::err(format!("failed to read MCP resource: {error}")),
        }
    }
}

impl DynamicMcpCatalog {
    fn read_resource_blocking(&self, uri: &str) -> Response {
        let Some(raw_path) = uri.strip_prefix("file://") else {
            return Response::err("unsupported resource uri");
        };
        if raw_path.is_empty() || !Path::new(raw_path).is_absolute() {
            return Response::err("resource uri must be an absolute file:// path");
        }
        let Ok(resolved) = fs::canonicalize(raw_path) else {
            return Response::err("resource not found");
        };
        if !self.is_uri_allowed(&resolved) {
            return Response::err("resource is outside resource directories");
        }
        let Ok(meta) = fs::metadata(&resolved) else {
            return Response::err("resource metadata unavailable");
        };
        if !meta.is_file() {
            return Response::err("resource is not a regular file");
        }
        if meta.len() > MAX_SCHEMA_FILE_BYTES as u64 {
            return Response::err(format!(
                "resource exceeds {MAX_SCHEMA_FILE_BYTES} byte limit"
            ));
        }
        let bytes = match fs::read(&resolved) {
            Ok(bytes) => bytes,
            Err(error) => return Response::err(format!("read {}: {error}", resolved.display())),
        };
        if bytes.len() > MAX_SCHEMA_FILE_BYTES {
            return Response::err(format!(
                "resource exceeds {MAX_SCHEMA_FILE_BYTES} byte limit"
            ));
        }
        let mime_type = mime_for_path(&resolved);
        let content = if is_text_mime(&mime_type) {
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(error) => {
                    return Response::err(format!(
                        "{} is not valid UTF-8: {error}",
                        resolved.display()
                    ));
                }
            };
            json!({
                "uri": uri,
                "mimeType": mime_type,
                "text": text
            })
        } else {
            json!({
                "uri": uri,
                "mimeType": mime_type,
                "blob": base64_encode(&bytes)
            })
        };
        Response::ok_with_data(json!({ "contents": [content] }))
    }
}

fn default_env_dirs(server_name: &str) -> Vec<PathBuf> {
    let mut dirs = AppPaths::for_accessible_app(server_name).resource_dirs();
    dirs.extend(schema_roots());
    dedup_paths(dirs)
}

fn dedup_paths(paths: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for path in paths {
        if seen.insert(path.clone()) {
            out.push(path);
        }
    }
    out
}

fn canonical_root(dir: &Path) -> Option<PathBuf> {
    fs::canonicalize(dir).ok().filter(|p| p.is_dir())
}

fn sorted_dir_entries(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

fn ensure_contained_file(path: &Path, root_canon: &Path) -> Option<(PathBuf, fs::Metadata)> {
    let resolved = fs::canonicalize(path).ok()?;
    if !resolved.starts_with(root_canon) {
        return None;
    }
    let meta = fs::metadata(&resolved).ok()?;
    if !meta.is_file() || meta.len() > MAX_SCHEMA_FILE_BYTES as u64 {
        return None;
    }
    Some((resolved, meta))
}

fn read_bounded_bytes(path: &Path, root_canon: &Path) -> Result<Vec<u8>, String> {
    let (resolved, _) = ensure_contained_file(path, root_canon)
        .ok_or_else(|| format!("file outside root or exceeds size limit: {}", path.display()))?;
    let bytes = fs::read(&resolved).map_err(|e| format!("read {}: {e}", resolved.display()))?;
    if bytes.len() > MAX_SCHEMA_FILE_BYTES {
        return Err(format!(
            "file {} exceeds {MAX_SCHEMA_FILE_BYTES} byte limit",
            resolved.display()
        ));
    }
    Ok(bytes)
}

fn is_tool_json_file(name: &str, path: &Path) -> bool {
    name != "schema.json"
        && path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
}

fn parse_tools_json_file(path: &Path, root_canon: &Path) -> Option<Vec<Value>> {
    let bytes = match read_bounded_bytes(path, root_canon) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "skipping unreadable MCP tool catalog");
            return None;
        }
    };
    let value: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "skipping malformed MCP tool catalog");
            return None;
        }
    };
    if let Value::Array(arr) = value {
        return Some(arr);
    }
    if value.get("$schema").is_some() {
        return None;
    }
    if let Some(arr) = value.get("tools").and_then(Value::as_array) {
        return Some(arr.clone());
    }
    if matches!(
        value.get("format").and_then(Value::as_str),
        Some("fval-schema/1" | "mesh-api/2" | "mesh-api/1")
    ) {
        return match mesh::catalog::tools_from_api_json(&value) {
            Ok(tools) => Some(tools),
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "skipping invalid MCP schema catalog");
                None
            }
        };
    }
    tracing::warn!(path = %path.display(), "skipping unrecognized MCP JSON catalog");
    None
}

fn push_unique_tool(out: &mut Vec<Value>, seen_names: &mut HashSet<String>, tool: Value) {
    if let Some(name) = tool.get("name").and_then(Value::as_str) {
        if !seen_names.insert(name.to_string()) {
            return;
        }
    }
    out.push(tool);
}

fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    match (a.parse::<u64>().ok(), b.parse::<u64>().ok()) {
        (Some(an), Some(bn)) => an.cmp(&bn).then_with(|| a.cmp(b)),
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

fn best_component_dir(comp_dir: &Path, root_canon: &Path) -> Option<PathBuf> {
    let comp_canon = canonical_root(comp_dir)?;
    if !comp_canon.starts_with(root_canon) {
        return None;
    }
    let mut best: Option<(String, PathBuf)> = None;
    for (name, path) in sorted_dir_entries(comp_dir) {
        if validate_version(&name).is_err() {
            continue;
        }
        let Some(ver_canon) = canonical_root(&path) else {
            continue;
        };
        if !ver_canon.starts_with(root_canon) {
            continue;
        }
        let has_regular_file = sorted_dir_entries(&path).into_iter().any(|(fname, fpath)| {
            !fname.starts_with('.')
                && fname != "config.toml"
                && ensure_contained_file(&fpath, root_canon).is_some()
        });
        if !has_regular_file {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(best_name, _)| compare_versions(&name, best_name) == std::cmp::Ordering::Greater)
        {
            best = Some((name, path));
        }
    }
    Some(best.map(|(_, path)| path).unwrap_or_else(|| comp_dir.to_path_buf()))
}

fn collect_component_resources(root: &Path, root_canon: &Path, component: &str) -> Vec<Value> {
    let Some(chosen) = best_component_dir(&root.join(component), root_canon) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (filename, path) in sorted_dir_entries(&chosen) {
        if filename.starts_with('.') || filename == "config.toml" {
            continue;
        }
        if let Some((_, meta)) = ensure_contained_file(&path, root_canon) {
            out.push(file_resource_json(
                format!("{component}/{filename}"),
                &path,
                meta.len(),
            ));
        }
    }
    out
}

fn filter_mcp_schema_tools(tools: Vec<Value>) -> Vec<Value> {
    let has_mcp_annotation = tools.iter().any(|t| t.get("x-mcp").is_some());
    if has_mcp_annotation {
        tools
            .into_iter()
            .filter(|t| t.get("x-mcp").and_then(Value::as_bool) == Some(true))
            .collect()
    } else {
        tools
    }
}

fn load_dir_tools(dir: &Path, root_canon: &Path) -> Vec<Value> {
    let mut tools = Vec::new();
    let mut seen_names = HashSet::new();
    let mut loaded_canonical = false;
    let mut attempted_api_json = false;

    for candidate in ["schema.fval", "api.cbor", "api.json"] {
        let path = dir.join(candidate);
        if fs::symlink_metadata(&path).is_err() {
            continue;
        }
        if candidate == "api.json" {
            attempted_api_json = true;
            if let Some(parsed) = parse_tools_json_file(&path, root_canon) {
                loaded_canonical = true;
                for tool in filter_mcp_schema_tools(parsed) {
                    push_unique_tool(&mut tools, &mut seen_names, tool);
                }
                break;
            }
            continue;
        }
        let bytes = match read_bounded_bytes(&path, root_canon) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "skipping unreadable MCP binary schema");
                continue;
            }
        };
        match mesh::catalog::mcp_tools_from_binary_schema(&bytes, &path) {
            Ok(parsed) => {
                loaded_canonical = true;
                for tool in parsed {
                    push_unique_tool(&mut tools, &mut seen_names, tool);
                }
                break;
            }
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "skipping invalid MCP binary schema");
            }
        }
    }

    let mut json_files: Vec<(String, PathBuf)> = sorted_dir_entries(dir)
        .into_iter()
        .filter(|(name, path)| {
            !name.starts_with('.')
                && name != "config.toml"
                && !(attempted_api_json && name == "api.json")
                && !(loaded_canonical && name == "tools.json")
                && is_tool_json_file(name, path)
                && ensure_contained_file(path, root_canon).is_some()
        })
        .collect();
    if !loaded_canonical {
        json_files.sort_by(|a, b| {
            let a_first = a.0 != "tools.json";
            let b_first = b.0 != "tools.json";
            a_first.cmp(&b_first).then_with(|| a.0.cmp(&b.0))
        });
    }

    for (_, path) in json_files {
        if let Some(parsed) = parse_tools_json_file(&path, root_canon) {
            for tool in parsed {
                push_unique_tool(&mut tools, &mut seen_names, tool);
            }
        }
    }
    tools
}

fn collect_component_tools(root: &Path, root_canon: &Path, component: &str) -> Vec<Value> {
    let Some(chosen) = best_component_dir(&root.join(component), root_canon) else {
        return Vec::new();
    };
    load_dir_tools(&chosen, root_canon)
}

fn file_resource_json(name: String, path: &Path, size: u64) -> Value {
    json!({
        "uri": file_uri(path),
        "name": name,
        "mimeType": mime_for_path(path),
        "size": size
    })
}

/// Dispatch MCP methods, translating `tools/call` into the worker's ordinary
/// typed handler. Non-MCP methods fall through to the common mesh dispatcher.
pub async fn dispatch_request<T, C, F, Fut>(
    trimmed: &str,
    catalog: &C,
    handler: F,
) -> (ProtocolFormat, Option<Response>)
where
    T: DeserializeOwned,
    C: McpCatalog + ?Sized,
    F: Fn(T) -> Fut,
    Fut: Future<Output = Response>,
{
    let (format, raw) = mesh::jsonl::parse_raw_request(trimmed);
    let raw = match raw {
        Ok(raw) => raw,
        Err(error) => return (format, Some(Response::err(error))),
    };

    let response = match raw.method.as_str() {
        "initialize" => initialize(catalog, &raw.params),
        "notifications/initialized" => return (format, None),
        "tools/list" => catalog.tools().await,
        "resources/list" => catalog.resources().await,
        "resources/read" => match raw.params.get("uri").and_then(Value::as_str) {
            Some(uri) => catalog.read_resource(uri).await,
            None => Response::err("resources/read requires uri"),
        },
        "tools/call" => {
            let Some(name) = raw.params.get("name").and_then(Value::as_str) else {
                return (format, Some(Response::err("tools/call requires name")));
            };
            let service_prefix = format!("{}.", catalog.name());
            let name = name.strip_prefix(&service_prefix).unwrap_or(name);
            let arguments = raw
                .params
                .get("arguments")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let mut direct = serde_json::Map::new();
            direct.insert("method".to_string(), json!(name));
            direct.extend(arguments);
            match serde_json::from_value::<T>(Value::Object(direct)) {
                Ok(request) => tool_response(handler(request).await),
                Err(error) => Response::err(format!("tools/call request mapping failed: {error}")),
            }
        }
        _ => {
            if let Some(registry) = catalog.service_registry() {
                return mesh::jsonl::dispatch_request(trimmed, registry, handler).await;
            }
            let service_prefix = format!("{}.", catalog.name());
            let method = raw
                .method
                .strip_prefix(&service_prefix)
                .unwrap_or(&raw.method);
            match method {
                "mesh.initialize" | "initialize" => {
                    let mut info = json!({
                        "name": catalog.name(),
                        "version": catalog.version(),
                    });
                    if let Some(title) = catalog.title() {
                        info["title"] = json!(title);
                    }
                    if let Some(instructions) = catalog.instructions() {
                        info["instructions"] = json!(instructions);
                    }
                    Response::ok_with_data(info)
                }
                _ => {
                    let mut direct = raw.params;
                    direct.insert("method".to_string(), json!(method));
                    match serde_json::from_value::<T>(Value::Object(direct)) {
                        Ok(request) => handler(request).await,
                        Err(e) => Response::err(format!("Failed to deserialize request: {e}")),
                    }
                }
            }
        }
    };
    (format, Some(response))
}

fn initialize<C: McpCatalog + ?Sized>(
    catalog: &C,
    params: &serde_json::Map<String, Value>,
) -> Response {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(PROTOCOL_VERSION);
    let protocol_version = if requested == PROTOCOL_VERSION {
        requested
    } else {
        PROTOCOL_VERSION
    };
    let mut result = json!({
        "protocolVersion": protocol_version,
        "capabilities": {
            "resources": { "listChanged": false },
            "tools": { "listChanged": false }
        },
        "serverInfo": {
            "name": catalog.name(),
            "version": catalog.version()
        }
    });
    if let Some(title) = catalog.title() {
        result["serverInfo"]["title"] = json!(title);
    }
    if let Some(instructions) = catalog.instructions() {
        result["instructions"] = json!(instructions);
    }
    Response::ok_with_data(result)
}

fn tool_response(response: Response) -> Response {
    if response.success {
        let structured = response.data.unwrap_or(Value::Null);
        Response::ok_with_data(json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string(&structured).unwrap_or_else(|_| "null".to_string())
            }],
            "structuredContent": structured,
            "isError": false
        }))
    } else {
        let error = response
            .error
            .unwrap_or_else(|| "tool call failed".to_string());
        Response::ok_with_data(json!({
            "content": [{ "type": "text", "text": error }],
            "isError": true
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Deserialize)]
    #[serde(tag = "method")]
    enum Request {
        #[serde(rename = "echo")]
        Echo { value: String },
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "mesh-mcp-test-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tool_names(response: Response) -> Vec<String> {
        assert!(response.success, "unexpected error: {response:?}");
        response.data.unwrap()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    }

    #[tokio::test]
    async fn initializes_as_mcp_only_when_adapter_is_used() {
        let registry = ServiceRegistry::new("worker");
        let (format, response) = dispatch_request::<Request, _, _, _>(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
            &registry,
            |_| async { Response::err("native handler called") },
        )
        .await;
        let encoded = mesh::jsonl::format_response(response.unwrap(), &format).unwrap();
        let value: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(value["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(value["result"]["serverInfo"]["name"], "worker");
    }

    #[tokio::test]
    async fn maps_mcp_tool_call_to_native_handler() {
        let registry = ServiceRegistry::new("worker");
        let (_, response) = dispatch_request::<Request, _, _, _>(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"worker.echo","arguments":{"value":"hello"}}}"#,
            &registry,
            |request| async move {
                match request {
                    Request::Echo { value } => Response::ok_with_data(json!({"echo": value})),
                }
            },
        )
        .await;
        let data = response.unwrap().data.unwrap();
        assert_eq!(data["structuredContent"]["echo"], "hello");
        assert_eq!(data["isError"], false);
    }

    #[tokio::test]
    async fn live_edit_updates_tools_and_resources_without_restart() {
        let dir = TempDir::new();
        let tools_path = dir.path().join("tools.json");
        fs::write(
            &tools_path,
            json!([{"name": "alpha", "description": "v1"}]).to_string(),
        )
        .unwrap();
        let catalog = DynamicMcpCatalog::new("svc", vec![dir.path().to_path_buf()]);
        assert_eq!(tool_names(catalog.tools().await), vec!["alpha"]);
        let uri = file_uri(&tools_path);
        let read_v1 = catalog.read_resource(&uri).await;
        assert!(read_v1.data.unwrap()["contents"][0]["text"].as_str().unwrap().contains("v1"));

        fs::write(
            &tools_path,
            json!([{"name": "alpha", "description": "v2"}, {"name": "beta"}]).to_string(),
        )
        .unwrap();
        assert_eq!(tool_names(catalog.tools().await), vec!["alpha", "beta"]);
        let read_v2 = catalog.read_resource(&uri).await;
        assert!(read_v2.data.unwrap()["contents"][0]["text"].as_str().unwrap().contains("v2"));
    }

    #[tokio::test]
    async fn drop_in_and_delete_add_and_remove_tools_and_resources() {
        let dir = TempDir::new();
        let extra = dir.path().join("extra.json");
        let comp_dir = dir.path().join("myservice/1");
        fs::create_dir_all(&comp_dir).unwrap();
        let comp_tools = comp_dir.join("tools.json");
        fs::write(&extra, json!({"tools": [{"name": "extra.ping"}]}).to_string()).unwrap();
        fs::write(&comp_tools, json!([{"name": "myservice.status"}]).to_string()).unwrap();

        let catalog = DynamicMcpCatalog::new("svc", vec![dir.path().to_path_buf()]);
        let names = tool_names(catalog.tools().await);
        assert!(names.contains(&"extra.ping".to_string()));
        assert!(names.contains(&"myservice.status".to_string()));
        let resources = catalog.resources().await.data.unwrap()["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r.get("name").and_then(Value::as_str))
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert!(resources.contains(&"extra.json".to_string()));
        assert!(resources.contains(&"myservice/tools.json".to_string()));

        fs::remove_file(&extra).unwrap();
        fs::remove_file(&comp_tools).unwrap();
        assert!(tool_names(catalog.tools().await).is_empty());
        assert!(
            catalog.resources().await.data.unwrap()["resources"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn overlay_precedence_prefers_first_dir() {
        let high = TempDir::new();
        let low = TempDir::new();
        fs::write(
            high.path().join("tools.json"),
            json!([{"name": "shared", "description": "high"}]).to_string(),
        )
        .unwrap();
        fs::write(
            low.path().join("tools.json"),
            json!([
                {"name": "shared", "description": "low"},
                {"name": "only_low", "description": "low"}
            ])
            .to_string(),
        )
        .unwrap();
        let catalog = DynamicMcpCatalog::new(
            "svc",
            vec![high.path().to_path_buf(), low.path().to_path_buf()],
        );
        let tools = catalog.tools().await.data.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(tools.len(), 2);
        let shared = tools.iter().find(|t| t["name"] == "shared").unwrap();
        assert_eq!(shared["description"], "high");

        let resources = catalog.resources().await.data.unwrap()["resources"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(resources.len(), 1);
        assert!(
            resources[0]["uri"]
                .as_str()
                .unwrap()
                .starts_with(&file_uri(high.path()))
        );
    }

    #[tokio::test]
    async fn malformed_json_is_skipped_without_breaking_valid_files() {
        let dir = TempDir::new();
        fs::write(dir.path().join("broken.json"), "{not json").unwrap();
        fs::write(
            dir.path().join("schema.json"),
            json!({"$schema": "https://json-schema.org/draft/2020-12/schema"}).to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("good.json"),
            json!([{"name": "good.op"}]).to_string(),
        )
        .unwrap();
        let catalog = DynamicMcpCatalog::new("svc", vec![dir.path().to_path_buf()]);
        assert_eq!(tool_names(catalog.tools().await), vec!["good.op"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_resource_rejects_outside_paths_and_escaping_symlinks() {
        let allowed = TempDir::new();
        let outside = TempDir::new();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, "top-secret").unwrap();
        let link = allowed.path().join("escape.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        let catalog = DynamicMcpCatalog::new("svc", vec![allowed.path().to_path_buf()]);
        assert!(!catalog.read_resource(&file_uri(&secret)).await.success);
        assert!(!catalog.read_resource(&file_uri(&link)).await.success);
        assert!(
            catalog
                .resources()
                .await
                .data
                .unwrap()["resources"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn falls_back_to_schema_fval_when_tools_json_is_absent() {
        let dir = TempDir::new();
        let comp_dir = dir.path().join("demo/1");
        fs::create_dir_all(&comp_dir).unwrap();
        let doc = mesh::api_schema::schema_from_tools_json(
            "demo",
            &[json!({
                "name": "demo.ping",
                "description": "Ping demo",
                "x-component-index": 42,
                "x-method-index": 1,
                "inputSchema": {"type": "object", "properties": {}}
            })],
        );
        fs::write(
            comp_dir.join("schema.fval"),
            mesh::api_schema::encode_schema_bytes(&doc).unwrap(),
        )
        .unwrap();

        let catalog = DynamicMcpCatalog::new("svc", vec![dir.path().to_path_buf()]);
        let names = tool_names(catalog.tools().await);
        assert!(names.contains(&"demo.ping".to_string()), "{names:?}");
    }

    #[tokio::test]
    async fn schema_fval_takes_precedence_over_stale_tools_json_in_same_dir() {
        let dir = TempDir::new();
        let comp_dir = dir.path().join("demo/1");
        fs::create_dir_all(&comp_dir).unwrap();
        let doc = mesh::api_schema::schema_from_tools_json(
            "demo",
            &[json!({
                "name": "demo.ping",
                "description": "canonical",
                "x-component-index": 42,
                "x-method-index": 1,
                "inputSchema": {"type": "object", "properties": {}}
            })],
        );
        fs::write(
            comp_dir.join("schema.fval"),
            mesh::api_schema::encode_schema_bytes(&doc).unwrap(),
        )
        .unwrap();
        fs::write(
            comp_dir.join("tools.json"),
            json!([
                {"name": "demo.ping", "description": "stale"},
                {"name": "demo.removed", "description": "stale"}
            ])
            .to_string(),
        )
        .unwrap();
        fs::write(
            comp_dir.join("extra.json"),
            json!([{"name": "demo.extra", "description": "dropped"}]).to_string(),
        )
        .unwrap();

        let catalog = DynamicMcpCatalog::new("svc", vec![dir.path().to_path_buf()]);
        let tools = catalog.tools().await.data.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"demo.ping"), "{names:?}");
        assert!(names.contains(&"demo.extra"), "{names:?}");
        assert!(!names.contains(&"demo.removed"), "{names:?}");
        let ping = tools.iter().find(|t| t["name"] == "demo.ping").unwrap();
        assert_eq!(ping["description"], "canonical");
    }

    #[tokio::test]
    async fn overlay_tools_json_overrides_lower_priority_schema_fval() {
        let high = TempDir::new();
        let low = TempDir::new();
        let low_comp = low.path().join("demo/1");
        fs::create_dir_all(&low_comp).unwrap();
        let doc = mesh::api_schema::schema_from_tools_json(
            "demo",
            &[json!({
                "name": "demo.ping",
                "description": "packaged",
                "x-component-index": 42,
                "x-method-index": 1,
                "inputSchema": {"type": "object", "properties": {}}
            })],
        );
        fs::write(
            low_comp.join("schema.fval"),
            mesh::api_schema::encode_schema_bytes(&doc).unwrap(),
        )
        .unwrap();
        fs::write(
            high.path().join("tools.json"),
            json!([{"name": "demo.ping", "description": "override"}]).to_string(),
        )
        .unwrap();

        let catalog = DynamicMcpCatalog::new(
            "svc",
            vec![high.path().to_path_buf(), low.path().to_path_buf()],
        );
        let tools = catalog.tools().await.data.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "demo.ping");
        assert_eq!(tools[0]["description"], "override");
    }

    #[tokio::test]
    async fn schema_fval_filters_by_x_mcp_annotation_when_present() {
        let high = TempDir::new();
        let low = TempDir::new();
        let comp_dir = low.path().join("demo/1");
        fs::create_dir_all(&comp_dir).unwrap();
        let doc = mesh::api_schema::schema_from_tools_json(
            "demo",
            &[
                json!({
                    "name": "demo.public_mcp",
                    "description": "exposed",
                    "x-component-index": 42,
                    "x-method-index": 1,
                    "x-mcp": true,
                    "inputSchema": {"type": "object", "properties": {}}
                }),
                json!({
                    "name": "demo.hidden_false",
                    "description": "hidden",
                    "x-component-index": 42,
                    "x-method-index": 2,
                    "x-mcp": false,
                    "inputSchema": {"type": "object", "properties": {}}
                }),
                json!({
                    "name": "demo.unannotated",
                    "description": "not exposed when schema uses x-mcp",
                    "x-component-index": 42,
                    "x-method-index": 3,
                    "inputSchema": {"type": "object", "properties": {}}
                }),
            ],
        );
        fs::write(
            comp_dir.join("schema.fval"),
            mesh::api_schema::encode_schema_bytes(&doc).unwrap(),
        )
        .unwrap();

        let catalog_only_schema = DynamicMcpCatalog::new("svc", vec![low.path().to_path_buf()]);
        assert_eq!(
            tool_names(catalog_only_schema.tools().await),
            vec!["demo.public_mcp"]
        );

        fs::write(
            high.path().join("tools.json"),
            json!([{"name": "demo.file_override", "description": "file"}]).to_string(),
        )
        .unwrap();
        let catalog_with_override = DynamicMcpCatalog::new(
            "svc",
            vec![high.path().to_path_buf(), low.path().to_path_buf()],
        );
        assert_eq!(
            tool_names(catalog_with_override.tools().await),
            vec!["demo.file_override", "demo.public_mcp"]
        );
    }
}
