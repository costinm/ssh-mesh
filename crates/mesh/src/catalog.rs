//! Client-owned schema catalog cache discovery, validation, and import.
//!
//! Runtime resolution searches roots in priority order:
//!
//! 1. `MESH_SCHEMA_DIR` (optional, colon-separated) — replaces the default
//!    roots when set and non-empty;
//! 2. `$HOME/opt/*/share/mesh/schemas`, then `/opt/*/share/mesh/schemas`;
//! 3. `$HOME/var/schemas` and `/var/schemas` — fallback caches.
//!
//! Inside each root, schemas live under `<component>/<version>/` (or directly
//! under `<component>/` when no version subdirectories contain schemas):
//!
//! - `schema.fval`: preferred binary catalog
//! - `api.cbor`: compatibility catalog (legacy `mesh-api/2` / `mesh-api/1` accepted on read)
//! - `api.json`: optional `fval-schema/1` (or legacy `mesh-api/2` / `mesh-api/1`) JSON form
//! - `tools.json`: optional MCP/form projection (fallback if `api.*` is absent)
//! - `API.md`, `schema.json`: optional documentation / inspection artifacts
//!   (`$schema` JSON Schema files are skipped during catalog loading).
//!
//! Within one component, the first root containing the component (or requested
//! version) wins. Within one component directory, the highest numeric version
//! subdirectory wins (falling back to the highest lexicographical subdirectory,
//! and only to unversioned top-level files when no version subdirectory has
//! schema files).

use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    sync::{Arc, OnceLock, RwLock},
    time::SystemTime,
};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    api_schema::{
        SCHEMA_FORMAT, Schema, decode_schema_bytes, encode_schema_bytes, is_schema_json,
        schema_from_json, schema_from_tools_json, schema_to_json, schema_to_mcp_tools_json,
        schema_to_tools_json,
    },
    tagged::{NameOrTag, TaggedRecord, TaggedSchema},
};

/// Maximum accepted size (4 MiB) for an imported or cached schema artifact.
pub use crate::api_schema::MAX_SCHEMA_FILE_BYTES;

const COMPANION_ARTIFACTS: &[&str] = &["tools.json", "api.json", "schema.json", "API.md"];

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileStamp {
    path: PathBuf,
    modified: Option<SystemTime>,
    len: u64,
}

impl FileStamp {
    /// Capture file size and modification timestamp. Note: a same-size edit within
    /// a single filesystem timestamp tick keeps the same stamp and is not reloaded,
    /// which is an acceptable trade-off to avoid hashing every file on each lookup.
    fn of(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        Some(Self {
            path: path.to_path_buf(),
            modified: meta.modified().ok(),
            len: meta.len(),
        })
    }
}

/// One parsed catalog together with its source provenance and optional
/// canonical FVal 1.0 [`Schema`].
#[derive(Debug)]
pub struct ResolvedCatalog {
    pub component: String,
    pub version: Option<String>,
    pub dir: PathBuf,
    pub path: PathBuf,
    pub schema: Option<Arc<Schema>>,
    pub api: Option<Arc<Value>>,
    pub tools: Arc<Value>,
    pub catalog: Arc<TaggedSchema>,
}

impl ResolvedCatalog {
    /// Locate a companion artifact (for example `"tools.json"` or `"schema.json"`)
    /// inside this resolved schema directory.
    pub fn artifact(&self, name: &str) -> Option<PathBuf> {
        if !is_safe_segment(name) {
            return None;
        }
        let path = self.dir.join(name);
        path.is_file().then_some(path)
    }

    /// Encode this catalog as canonical FVal4 (`schema.fval`).
    pub fn api_cbor_bytes(&self) -> Result<Vec<u8>> {
        if let Some(schema) = &self.schema {
            return encode_schema_bytes(schema);
        }
        if let Some(api) = &self.api {
            return encode_schema_bytes(&schema_from_json(api)?);
        }
        let tools = self
            .tools
            .as_array()
            .or_else(|| self.tools.get("tools").and_then(Value::as_array))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let normalized = normalize_legacy_tools(tools);
        encode_schema_bytes(&schema_from_tools_json(&self.component, &normalized))
    }
}

#[derive(Clone)]
struct CachedCatalog {
    resolved: Arc<ResolvedCatalog>,
    stamps: Vec<Option<FileStamp>>,
}

/// Lazy resolver shared by general clients and mesh gateway implementations.
///
/// Successful parses remain cached while underlying schema files keep the same
/// modification time and size. Updating, adding, or replacing a schema file
/// reloads it on the next access without restarting the gateway. If an in-place
/// edit leaves a file temporarily unreadable or malformed, the last valid
/// cached catalog is retained until a valid replacement lands.
#[derive(Clone, Default)]
pub struct CatalogResolver {
    cache: Arc<RwLock<HashMap<(String, Option<String>, Vec<PathBuf>), CachedCatalog>>>,
}

impl CatalogResolver {
    /// Resolve a required installed catalog using the standard search path.
    pub fn require(&self, component: &str) -> Result<Arc<ResolvedCatalog>> {
        self.resolve(component).ok_or_else(|| {
            anyhow!(
                "no {component} schema found in MESH_SCHEMA_DIR, $HOME/var/schemas, or /var/schemas; \
                 run `mesh-schema import` or `mesh-schema get {component}`"
            )
        })?
    }

    /// Resolve a component using the standard schema cache roots.
    pub fn resolve(&self, component: &str) -> Option<Result<Arc<ResolvedCatalog>>> {
        self.resolve_with(component, None, |key| std::env::var_os(key))
    }

    /// Resolve an explicit `(component, version)` from the schema cache roots.
    pub fn resolve_version(
        &self,
        component: &str,
        version: &str,
    ) -> Option<Result<Arc<ResolvedCatalog>>> {
        if let Err(error) = validate_version(version) {
            return Some(Err(error));
        }
        self.resolve_with(component, Some(version), |key| std::env::var_os(key))
    }

    /// Resolve a component (and optional version) from an explicit slice of roots.
    pub fn resolve_in(
        &self,
        roots: &[PathBuf],
        component: &str,
        version: Option<&str>,
    ) -> Option<Result<Arc<ResolvedCatalog>>> {
        if let Err(error) = validate_component(component) {
            return Some(Err(error));
        }
        if let Some(ver) = version
            && let Err(error) = validate_version(ver)
        {
            return Some(Err(error));
        }
        let (resolved_ver, dir, files) = resolve_files_in_roots(component, version, roots)?;
        Some(self.load_files_with_meta(component, resolved_ver, dir, files))
    }

    fn resolve_with<F>(
        &self,
        component: &str,
        version: Option<&str>,
        mut env: F,
    ) -> Option<Result<Arc<ResolvedCatalog>>>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        if let Err(error) = validate_component(component) {
            return Some(Err(error));
        }
        if let Some(ver) = version
            && let Err(error) = validate_version(ver)
        {
            return Some(Err(error));
        }

        let roots = schema_roots_with(&mut env);
        let (resolved_ver, dir, files) = resolve_files_in_roots(component, version, &roots)?;
        Some(self.load_files_with_meta(component, resolved_ver, dir, files))
    }

    /// Resolve the catalog defining a dotted method name (for example `"flash.info"`
    /// or `"test.ping"`).
    ///
    /// Checks `<prefix>` and `xip-<prefix>` first, then scans installed cache
    /// components in sorted order.
    pub fn resolve_method(&self, method: &str) -> Option<Result<Arc<ResolvedCatalog>>> {
        let roots = schema_roots();
        self.resolve_method_in(&roots, method)
    }

    /// Resolve the catalog defining `method` from explicit schema roots.
    pub fn resolve_method_in(
        &self,
        roots: &[PathBuf],
        method: &str,
    ) -> Option<Result<Arc<ResolvedCatalog>>> {
        let mut checked = HashSet::new();
        let mut first_error = None;

        if let Some((prefix, _)) = method.split_once('.') {
            for candidate in [prefix.to_owned(), format!("xip-{prefix}")] {
                if validate_component(&candidate).is_err() || !checked.insert(candidate.clone()) {
                    continue;
                }
                match self.resolve_in(roots, &candidate, None) {
                    Some(Ok(resolved)) if resolved.catalog.method(method).is_some() => {
                        return Some(Ok(resolved));
                    }
                    Some(Err(err)) if first_error.is_none() => first_error = Some(err),
                    _ => {}
                }
            }
        }

        for component in self.list_components_in(roots) {
            if !checked.insert(component.clone()) {
                continue;
            }
            if let Some(Ok(resolved)) = self.resolve_in(roots, &component, None)
                && resolved.catalog.method(method).is_some()
            {
                return Some(Ok(resolved));
            }
        }

        first_error.map(Err)
    }

    #[cfg(test)]
    fn resolve_method_with<F>(
        &self,
        method: &str,
        mut env: F,
    ) -> Option<Result<Arc<ResolvedCatalog>>>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        let roots = schema_roots_with(&mut env);
        self.resolve_method_in(&roots, method)
    }

    /// Resolve the catalog declaring numeric `component_id`.
    pub fn resolve_by_component_id(
        &self,
        component_id: u32,
    ) -> Option<Result<Arc<ResolvedCatalog>>> {
        self.resolve_by_component_id_with(component_id, |key| std::env::var_os(key))
    }

    fn resolve_by_component_id_with<F>(
        &self,
        component_id: u32,
        mut env: F,
    ) -> Option<Result<Arc<ResolvedCatalog>>>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        for component in self.list_components_with(&mut env) {
            if let Some(Ok(resolved)) = self.resolve_with(&component, None, &mut env)
                && catalog_has_component_id(&resolved, component_id)
            {
                return Some(Ok(resolved));
            }
        }
        None
    }

    /// Resolve the catalog matching a numeric `record.component` tag, using
    /// `record.method` to disambiguate component IDs shared across multiple
    /// catalogs (such as component 4). Falls back to the first catalog declaring
    /// the component ID when no catalog matches the method.
    pub fn resolve_by_record(
        &self,
        record: &TaggedRecord,
    ) -> Option<Result<Arc<ResolvedCatalog>>> {
        self.resolve_by_record_with(record, |key| std::env::var_os(key))
    }

    fn resolve_by_record_with<F>(
        &self,
        record: &TaggedRecord,
        mut env: F,
    ) -> Option<Result<Arc<ResolvedCatalog>>>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        let NameOrTag::Tag(component_id) = &record.component else {
            return None;
        };
        let mut fallback: Option<Arc<ResolvedCatalog>> = None;
        for component in self.list_components_with(&mut env) {
            if let Some(Ok(resolved)) = self.resolve_with(&component, None, &mut env)
                && catalog_has_component_id(&resolved, *component_id)
            {
                if resolved.catalog.method_name(record).is_some() {
                    return Some(Ok(resolved));
                }
                if fallback.is_none() {
                    fallback = Some(resolved);
                }
            }
        }
        fallback.map(Ok)
    }

    /// List unique valid component names across active schema roots.
    pub fn list_components(&self) -> Vec<String> {
        let roots = schema_roots();
        self.list_components_in(&roots)
    }

    /// List unique valid component names across explicit schema roots.
    pub fn list_components_in(&self, roots: &[PathBuf]) -> Vec<String> {
        let mut names = HashSet::new();
        for root in roots {
            let Ok(entries) = fs::read_dir(root) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if validate_component(&name).is_err() {
                    continue;
                }
                if best_version_dir(&path).is_some()
                    || !select_catalog_files_in_dir(&path).is_empty()
                {
                    names.insert(name);
                }
            }
        }
        let mut sorted: Vec<String> = names.into_iter().collect();
        sorted.sort();
        sorted
    }

    fn list_components_with<F>(&self, mut env: F) -> Vec<String>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        let roots = schema_roots_with(&mut env);
        self.list_components_in(&roots)
    }

    /// List sorted valid version subdirectories for `component` across active roots.
    pub fn list_versions(&self, component: &str) -> Vec<String> {
        let roots = schema_roots();
        self.list_versions_in(&roots, component)
    }

    /// List sorted valid version subdirectories for `component` across explicit roots.
    pub fn list_versions_in(&self, roots: &[PathBuf], component: &str) -> Vec<String> {
        if validate_component(component).is_err() {
            return Vec::new();
        }
        let mut versions = HashSet::new();
        for root in roots {
            let comp_dir = root.join(component);
            let Ok(entries) = fs::read_dir(&comp_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if validate_version(&name).is_ok() && !select_catalog_files_in_dir(&path).is_empty()
                {
                    versions.insert(name);
                }
            }
        }
        let mut sorted: Vec<String> = versions.into_iter().collect();
        sorted.sort_by(|a, b| compare_versions(a, b));
        sorted
    }

    #[cfg(test)]
    fn list_versions_with<F>(&self, component: &str, mut env: F) -> Vec<String>
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        let roots = schema_roots_with(&mut env);
        self.list_versions_in(&roots, component)
    }

    /// Load and cache one explicit catalog path.
    pub fn load_path(
        &self,
        component: &str,
        path: impl Into<PathBuf>,
    ) -> Result<Arc<ResolvedCatalog>> {
        self.load_files(component, vec![path.into()])
    }

    /// Load and cache the union of several catalog files, in priority order.
    pub fn load_files(&self, component: &str, files: Vec<PathBuf>) -> Result<Arc<ResolvedCatalog>> {
        let dir = files
            .first()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf)
            .unwrap_or_default();
        self.load_files_with_meta(component, None, dir, files)
    }

    fn load_files_with_meta(
        &self,
        component: &str,
        version: Option<String>,
        dir: PathBuf,
        files: Vec<PathBuf>,
    ) -> Result<Arc<ResolvedCatalog>> {
        validate_component(component)?;
        let key = (component.to_owned(), version.clone(), files.clone());
        let raw_stamps: Vec<Option<FileStamp>> = files.iter().map(|p| FileStamp::of(p)).collect();
        let existing = self
            .cache
            .read()
            .expect("schema catalog lock poisoned")
            .get(&key)
            .cloned();
        if let Some(cached) = &existing
            && cached.stamps == raw_stamps
        {
            return Ok(cached.resolved.clone());
        }

        match parse_catalog_files(component, version, dir, &files) {
            Ok(resolved) => {
                let resolved = Arc::new(resolved);
                let mut cache = self.cache.write().expect("schema catalog lock poisoned");
                cache.insert(
                    key,
                    CachedCatalog {
                        resolved: resolved.clone(),
                        stamps: raw_stamps,
                    },
                );
                Ok(resolved)
            }
            Err(error) => {
                if let Some(cached) = existing {
                    tracing::warn!(
                        component,
                        error = %format!("{error:#}"),
                        "failed to reload schema catalog; retaining cached catalog"
                    );
                    // Record the attempted stamps so we do not re-read and re-parse
                    // the same broken file revision on every subsequent call.
                    let mut cache = self.cache.write().expect("schema catalog lock poisoned");
                    cache.insert(
                        key,
                        CachedCatalog {
                            resolved: cached.resolved.clone(),
                            stamps: raw_stamps,
                        },
                    );
                    return Ok(cached.resolved);
                }
                Err(error)
            }
        }
    }
}

fn catalog_has_component_id(resolved: &ResolvedCatalog, component_id: u32) -> bool {
    if let Some(schema) = &resolved.schema
        && schema.services.iter().any(|s| s.id == Some(component_id))
    {
        return true;
    }
    if let Some(api) = &resolved.api
        && api
            .get("services")
            .and_then(Value::as_array)
            .is_some_and(|svcs| {
                svcs.iter()
                    .any(|s| s.get("id").and_then(Value::as_u64) == Some(u64::from(component_id)))
            })
    {
        return true;
    }
    resolved.catalog.method_names().any(|method| {
        resolved
            .catalog
            .method(method)
            .is_some_and(|m| m.component == crate::tagged::NameOrTag::Tag(component_id))
    })
}

fn parse_catalog_files(
    component: &str,
    version: Option<String>,
    dir: PathBuf,
    files: &[PathBuf],
) -> Result<ResolvedCatalog> {
    let mut merged_tools: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut merged_schema = TaggedSchema::default();
    let mut primary_schema: Option<Arc<Schema>> = None;
    let mut primary_api: Option<Arc<Value>> = None;
    let mut primary_path: Option<PathBuf> = None;

    for path in files {
        let bytes = read_bounded_schema_bytes(path)?;
        let is_binary = path.extension().is_some_and(|ext| {
            ext.eq_ignore_ascii_case("fval") || ext.eq_ignore_ascii_case("cbor")
        });

        let (file_tools, file_schema) = if is_binary {
            if let Ok(doc) = decode_schema_bytes(&bytes) {
                if primary_path.is_none() {
                    primary_path = Some(path.clone());
                }
                let tools = schema_to_tools_json(&doc);
                let schema = TaggedSchema::from_schema(&doc);
                if primary_schema.is_none() {
                    primary_api = Some(Arc::new(schema_to_json(&doc)));
                    primary_schema = Some(Arc::new(doc));
                }
                (tools, schema)
            } else {
                let value = crate::cbor::decode_flat_value_bytes(&bytes)
                    .with_context(|| format!("decode binary schema catalog {}", path.display()))?;
                if value.get("$schema").is_some() {
                    continue;
                }
                if primary_path.is_none() {
                    primary_path = Some(path.clone());
                }
                if is_schema_json(&value) {
                    let doc = schema_from_json(&value)
                        .with_context(|| format!("parse {} schema catalog", path.display()))?;
                    let tools = schema_to_tools_json(&doc);
                    let schema = TaggedSchema::from_schema(&doc);
                    if primary_schema.is_none() {
                        primary_api = Some(Arc::new(schema_to_json(&doc)));
                        primary_schema = Some(Arc::new(doc));
                    }
                    (tools, schema)
                } else {
                    let tools = extract_tools_array(&value, path)?;
                    let schema = TaggedSchema::from_tools_json(&Value::Array(tools.clone()))
                        .with_context(|| format!("parse {} tools catalog", path.display()))?;
                    (tools, schema)
                }
            }
        } else {
            let value: Value = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse schema catalog {}", path.display()))?;
            if value.get("$schema").is_some() {
                continue;
            }
            if primary_path.is_none() {
                primary_path = Some(path.clone());
            }
            if is_schema_json(&value) {
                let doc = schema_from_json(&value)
                    .with_context(|| format!("parse {} schema catalog", path.display()))?;
                let tools = schema_to_tools_json(&doc);
                let schema = TaggedSchema::from_schema(&doc);
                if primary_schema.is_none() {
                    primary_api = Some(Arc::new(schema_to_json(&doc)));
                    primary_schema = Some(Arc::new(doc));
                }
                (tools, schema)
            } else {
                let tools = extract_tools_array(&value, path)?;
                let schema = TaggedSchema::from_tools_json(&Value::Array(tools.clone()))
                    .with_context(|| format!("parse {} tools catalog", path.display()))?;
                (tools, schema)
            }
        };

        merged_schema.extend_missing(file_schema);
        for tool in file_tools {
            if let Some(name) = tool.get("name").and_then(Value::as_str)
                && !seen.insert(name.to_owned())
            {
                continue;
            }
            merged_tools.push(tool);
        }
    }
    let path = primary_path
        .or_else(|| files.first().cloned())
        .ok_or_else(|| anyhow!("no catalog files provided for {component}"))?;
    Ok(ResolvedCatalog {
        component: component.to_owned(),
        version,
        dir,
        path,
        schema: primary_schema,
        api: primary_api,
        tools: Arc::new(Value::Array(merged_tools)),
        catalog: Arc::new(merged_schema),
    })
}

fn read_bounded_schema_bytes(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::metadata(path).with_context(|| format!("stat schema {}", path.display()))?;
    if meta.len() > MAX_SCHEMA_FILE_BYTES as u64 {
        bail!(
            "schema file {} exceeds {} byte limit ({} bytes)",
            path.display(),
            MAX_SCHEMA_FILE_BYTES,
            meta.len()
        );
    }
    let bytes = fs::read(path).with_context(|| format!("read schema catalog {}", path.display()))?;
    if bytes.len() > MAX_SCHEMA_FILE_BYTES {
        bail!(
            "schema file {} exceeds {} byte limit ({} bytes)",
            path.display(),
            MAX_SCHEMA_FILE_BYTES,
            bytes.len()
        );
    }
    Ok(bytes)
}

fn extract_tools_array(value: &Value, path: &Path) -> Result<Vec<Value>> {
    value
        .as_array()
        .cloned()
        .or_else(|| value.get("tools").and_then(Value::as_array).cloned())
        .with_context(|| {
            format!(
                "{} is not a schema catalog (mesh-api/2, mesh-api/1, tools array, or object with tools)",
                path.display()
            )
        })
}

fn normalize_legacy_schema_node(node: &mut Value) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
        for prop_val in props.values_mut() {
            if let Some(prop) = prop_val.as_object_mut() {
                if !prop.contains_key("x-fval-type") {
                    if let Some(legacy_ty) = prop
                        .get("x-mesh-cbor-type")
                        .or_else(|| prop.get("x-dmesh-kind"))
                        .cloned()
                    {
                        prop.insert("x-fval-type".to_owned(), legacy_ty);
                    }
                }
                if !prop.contains_key("x-enum-values") {
                    if let Some(legacy_vals) = prop
                        .get("x-mesh-values")
                        .or_else(|| prop.get("x-dmesh-values"))
                        .cloned()
                    {
                        prop.insert("x-enum-values".to_owned(), legacy_vals);
                    }
                }
            }
            normalize_legacy_schema_node(prop_val);
        }
    }
    if let Some(items) = obj.get_mut("items") {
        normalize_legacy_schema_node(items);
    }
    if let Some(add) = obj.get_mut("additionalProperties") {
        normalize_legacy_schema_node(add);
    }
}

pub(crate) fn normalize_legacy_tools(tools: &[Value]) -> Vec<Value> {
    tools
        .iter()
        .map(|tool| {
            let mut cloned = tool.clone();
            if let Some(obj) = cloned.as_object_mut() {
                if let Some(input) = obj.get_mut("inputSchema") {
                    normalize_legacy_schema_node(input);
                }
                if let Some(output) = obj.get_mut("outputSchema") {
                    normalize_legacy_schema_node(output);
                }
            }
            cloned
        })
        .collect()
}

/// Project a JSON `fval-schema/1` document into the tool descriptor array served by
/// HTTP `/tools` and CLI `help` surfaces.
pub fn tools_from_api_json(api: &Value) -> Result<Vec<Value>> {
    Ok(schema_to_tools_json(&schema_from_json(api)?))
}

/// Convert a legacy `tools.json` tool array into a canonical `fval-schema/1` JSON document.
pub fn tools_to_api_json(component: &str, tools: &[Value]) -> Value {
    let normalized = normalize_legacy_tools(tools);
    schema_to_json(&schema_from_tools_json(component, &normalized))
}

/// Decode a bounded binary schema payload (`schema.fval` / `api.cbor`) into a
/// tool descriptor array, skipping `$schema` inspection documents.
pub fn tools_from_binary_schema(bytes: &[u8], path: &Path) -> Result<Vec<Value>> {
    if bytes.len() > MAX_SCHEMA_FILE_BYTES {
        bail!(
            "schema file {} exceeds {} byte limit ({} bytes)",
            path.display(),
            MAX_SCHEMA_FILE_BYTES,
            bytes.len()
        );
    }
    if let Ok(schema) = decode_schema_bytes(bytes) {
        return Ok(schema_to_tools_json(&schema));
    }
    let value = crate::cbor::decode_flat_value_bytes(bytes)
        .with_context(|| format!("decode binary schema catalog {}", path.display()))?;
    if value.get("$schema").is_some() {
        return Ok(Vec::new());
    }
    if is_schema_json(&value) {
        return Ok(schema_to_tools_json(&schema_from_json(&value)?));
    }
    extract_tools_array(&value, path)
}

/// Decode a bounded binary schema payload (`schema.fval`) into MCP-projected tool descriptors
/// (exporting only `@mcp:` methods and fields when `@mcp:` annotations are present).
pub fn mcp_tools_from_binary_schema(bytes: &[u8], path: &Path) -> Result<Vec<Value>> {
    if bytes.len() > MAX_SCHEMA_FILE_BYTES {
        bail!(
            "schema file {} exceeds {} byte limit ({} bytes)",
            path.display(),
            MAX_SCHEMA_FILE_BYTES,
            bytes.len()
        );
    }
    if let Ok(schema) = decode_schema_bytes(bytes) {
        return Ok(schema_to_mcp_tools_json(&schema));
    }
    tools_from_binary_schema(bytes, path)
}

/// Process-wide resolver used by compatibility helpers and gateway registries.
pub fn service_catalog_resolver() -> &'static CatalogResolver {
    static RESOLVER: OnceLock<CatalogResolver> = OnceLock::new();
    RESOLVER.get_or_init(CatalogResolver::default)
}

fn is_safe_segment(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && {
            let mut parts = Path::new(value).components();
            matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none()
        }
}

/// Validate a schema component name (single normal path segment, no leading dot).
pub fn validate_component(component: &str) -> Result<()> {
    if !is_safe_segment(component) {
        bail!("invalid schema component {component:?}");
    }
    Ok(())
}

/// Validate a schema version directory name (single normal path segment, no leading dot).
pub fn validate_version(version: &str) -> Result<()> {
    if !is_safe_segment(version) {
        bail!("invalid schema version {version:?}");
    }
    Ok(())
}

/// Active schema roots. Installed packages precede stale imported copies.
pub fn schema_roots() -> Vec<PathBuf> {
    schema_roots_with(&mut |key| std::env::var_os(key))
}

fn schema_roots_with<F>(env: &mut F) -> Vec<PathBuf>
where
    F: FnMut(&str) -> Option<OsString>,
{
    schema_roots_under(env, Path::new("/opt"))
}

fn schema_roots_under<F>(env: &mut F, system_opt: &Path) -> Vec<PathBuf>
where
    F: FnMut(&str) -> Option<OsString>,
{
    let caches = cache_roots_with(env);
    if env("MESH_SCHEMA_DIR").is_some_and(|v| std::env::split_paths(&v).any(|p| !p.as_os_str().is_empty())) {
        return caches;
    }
    let user_opt = env("HOME").filter(|v| !v.is_empty()).map(|v| PathBuf::from(v).join("opt"));
    let mut roots = Vec::new();
    for opt in user_opt.iter().map(PathBuf::as_path).chain([system_opt]) {
        if let Ok(entries) = fs::read_dir(opt) {
            let mut packages: Vec<_> = entries.flatten()
                .map(|e| e.path().join("share/mesh/schemas"))
                .filter(|dir| dir.is_dir())
                .collect();
            packages.sort();
            roots.extend(packages);
        }
    }
    roots.extend(caches);
    roots
}

fn cache_roots_with<F>(env: &mut F) -> Vec<PathBuf>
where
    F: FnMut(&str) -> Option<OsString>,
{
    if let Some(dir) = env("MESH_SCHEMA_DIR").filter(|val| !val.is_empty()) {
        let roots: Vec<PathBuf> = std::env::split_paths(&dir)
            .filter(|path| !path.as_os_str().is_empty())
            .collect();
        if !roots.is_empty() {
            return roots;
        }
    }
    let mut roots = Vec::new();
    if let Some(home) = env("HOME").filter(|val| !val.is_empty()) {
        roots.push(PathBuf::from(home).join("var").join("schemas"));
    }
    roots.push(PathBuf::from("/var/schemas"));
    roots
}

/// Default writable cache root (`MESH_SCHEMA_DIR`'s first entry, else `$HOME/var/schemas`).
pub fn default_writable_cache_dir() -> Result<PathBuf> {
    default_writable_cache_dir_with(&mut |key| std::env::var_os(key))
}

fn default_writable_cache_dir_with<F>(env: &mut F) -> Result<PathBuf>
where
    F: FnMut(&str) -> Option<OsString>,
{
    if let Some(dir) = env("MESH_SCHEMA_DIR").filter(|val| !val.is_empty())
        && let Some(first) = std::env::split_paths(&dir).find(|p| !p.as_os_str().is_empty())
    {
        return Ok(first);
    }
    if let Some(home) = env("HOME").filter(|val| !val.is_empty()) {
        return Ok(PathBuf::from(home).join("var").join("schemas"));
    }
    bail!("cannot determine writable schema cache directory: set MESH_SCHEMA_DIR or HOME");
}

fn compare_versions(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>().ok(), b.parse::<u64>().ok()) {
        (Some(an), Some(bn)) => an.cmp(&bn).then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

fn best_version_dir(comp_dir: &Path) -> Option<(String, PathBuf)> {
    let entries = fs::read_dir(comp_dir).ok()?;
    let mut best: Option<(String, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_version(&name).is_err() || select_catalog_files_in_dir(&path).is_empty() {
            continue;
        }
        if best
            .as_ref()
            .is_none_or(|(best_name, _)| compare_versions(&name, best_name) == Ordering::Greater)
        {
            best = Some((name, path));
        }
    }
    best
}

fn select_catalog_files_in_dir(dir: &Path) -> Vec<PathBuf> {
    let schema_fval = dir.join("schema.fval");
    if schema_fval.is_file() {
        return vec![schema_fval];
    }
    let api_cbor = dir.join("api.cbor");
    if api_cbor.is_file() {
        return vec![api_cbor];
    }
    let api_json = dir.join("api.json");
    if api_json.is_file() {
        return vec![api_json];
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path.file_name().and_then(|n| n.to_str()) != Some("schema.json")
                && path.extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("fval")
                        || ext.eq_ignore_ascii_case("cbor")
                        || ext.eq_ignore_ascii_case("json")
                })
        })
        .collect();
    files.sort();
    files
}

fn resolve_files_in_roots(
    component: &str,
    version: Option<&str>,
    roots: &[PathBuf],
) -> Option<(Option<String>, PathBuf, Vec<PathBuf>)> {
    for root in roots {
        let comp_dir = root.join(component);
        if !comp_dir.is_dir() {
            continue;
        }
        if let Some(ver) = version {
            let ver_dir = comp_dir.join(ver);
            if ver_dir.is_dir() {
                let files = select_catalog_files_in_dir(&ver_dir);
                if !files.is_empty() {
                    return Some((Some(ver.to_owned()), ver_dir, files));
                }
            }
            continue;
        }
        if let Some((ver, ver_dir)) = best_version_dir(&comp_dir) {
            let files = select_catalog_files_in_dir(&ver_dir);
            if !files.is_empty() {
                return Some((Some(ver), ver_dir, files));
            }
        }
        let files = select_catalog_files_in_dir(&comp_dir);
        if !files.is_empty() {
            return Some((None, comp_dir, files));
        }
    }
    None
}

// ============================================================================
// Cache Config & Passive Importer
// ============================================================================

/// Configuration loaded from `<schema-root>/config.toml`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SchemaCacheConfig {
    #[serde(default, rename = "source")]
    pub sources: Vec<SchemaSource>,
}

/// One on-demand schema source entry in `<schema-root>/config.toml`.
///
/// Canonical TOML uses flat `uri` + optional `match`:
/// - `file:///abs/path` (or bare `/abs/path`) → local directory
/// - `http://...` or `https://...` → discovery/gateway HTTP schema endpoint
/// - `github://<owner>/<repo>/<path>[?ref=<ref>]` → raw GitHub content (default ref `main`)
///
/// Legacy `{ type = "dir"|"discovery"|"github", ... }` entries remain accepted on read.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SchemaSource {
    /// Passive local directory (for example `/opt/*/share/mesh/schemas`).
    Dir {
        path: String,
        #[serde(default, rename = "match")]
        pattern: Option<String>,
    },
    /// Remote HTTP mesh discovery/gateway schema endpoint.
    Discovery {
        url: String,
        #[serde(default, rename = "match")]
        pattern: Option<String>,
    },
    /// Raw GitHub content path mapping with `{name}` and `{version}` placeholders.
    Github {
        repo: String,
        #[serde(default = "default_git_ref", rename = "ref")]
        git_ref: String,
        path: String,
        #[serde(default, rename = "match")]
        pattern: Option<String>,
    },
}

impl SchemaSource {
    /// Parse a canonical flat URI (`file://`, `/...`, `http://`, `https://`, or
    /// `github://owner/repo/path[?ref=...]`) into a [`SchemaSource`].
    pub fn from_uri(uri: &str, pattern: Option<String>) -> Result<Self> {
        let trimmed = uri.trim();
        if trimmed.is_empty() {
            bail!("schema source uri must not be empty");
        }
        if let Some(rest) = trimmed.strip_prefix("file://") {
            if rest.is_empty() {
                bail!("file:// schema source uri must include a path");
            }
            return Ok(Self::Dir {
                path: rest.to_owned(),
                pattern,
            });
        }
        if trimmed.starts_with('/') {
            return Ok(Self::Dir {
                path: trimmed.to_owned(),
                pattern,
            });
        }
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            return Ok(Self::Discovery {
                url: trimmed.to_owned(),
                pattern,
            });
        }
        if let Some(rest) = trimmed.strip_prefix("github://") {
            let (base, query) = match rest.split_once('?') {
                Some((b, q)) => (b, Some(q)),
                None => (rest, None),
            };
            let mut parts = base.splitn(3, '/');
            let owner = parts.next().unwrap_or("").trim();
            let repo_name = parts.next().unwrap_or("").trim();
            let path = parts.next().unwrap_or("").trim();
            if owner.is_empty() || repo_name.is_empty() || path.is_empty() {
                bail!("github:// schema source uri must have form github://<owner>/<repo>/<path>[?ref=<ref>]");
            }
            let mut git_ref = default_git_ref();
            if let Some(q) = query {
                for pair in q.split('&') {
                    if let Some((k, v)) = pair.split_once('=')
                        && k == "ref"
                        && !v.trim().is_empty()
                    {
                        git_ref = v.trim().to_owned();
                    }
                }
            }
            return Ok(Self::Github {
                repo: format!("{owner}/{repo_name}"),
                git_ref,
                path: path.to_owned(),
                pattern,
            });
        }
        bail!("unsupported schema source uri scheme in {trimmed:?} (expected file://, http(s)://, or github://)")
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SchemaSourceWire {
    Uri {
        uri: String,
        #[serde(default, rename = "match")]
        pattern: Option<String>,
    },
    Legacy(LegacySchemaSource),
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum LegacySchemaSource {
    Dir {
        path: String,
        #[serde(default, rename = "match")]
        pattern: Option<String>,
    },
    Discovery {
        url: String,
        #[serde(default, rename = "match")]
        pattern: Option<String>,
    },
    Github {
        repo: String,
        #[serde(default = "default_git_ref", rename = "ref")]
        git_ref: String,
        path: String,
        #[serde(default, rename = "match")]
        pattern: Option<String>,
    },
}

impl<'de> Deserialize<'de> for SchemaSource {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match SchemaSourceWire::deserialize(deserializer)? {
            SchemaSourceWire::Uri { uri, pattern } => {
                Self::from_uri(&uri, pattern).map_err(serde::de::Error::custom)
            }
            SchemaSourceWire::Legacy(LegacySchemaSource::Dir { path, pattern }) => {
                Ok(Self::Dir { path, pattern })
            }
            SchemaSourceWire::Legacy(LegacySchemaSource::Discovery { url, pattern }) => {
                Ok(Self::Discovery { url, pattern })
            }
            SchemaSourceWire::Legacy(LegacySchemaSource::Github {
                repo,
                git_ref,
                path,
                pattern,
            }) => Ok(Self::Github {
                repo,
                git_ref,
                path,
                pattern,
            }),
        }
    }
}

fn default_git_ref() -> String {
    "main".to_owned()
}

/// Glob match supporting `*` wildcards against a schema component name.
pub fn pattern_matches(pattern: Option<&str>, component: &str) -> bool {
    let Some(pat) = pattern else {
        return true;
    };
    glob_match(pat.as_bytes(), component.as_bytes())
}

fn glob_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while t < text.len() {
        if p < pat.len() && pat[p] == text[t] {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(sp) = star_p {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

/// Load `<root>/config.toml` if present.
pub fn load_cache_config(root: &Path) -> Result<Option<SchemaCacheConfig>> {
    let path = root.join("config.toml");
    if !path.exists() {
        return Ok(None);
    }
    let meta = fs::metadata(&path).with_context(|| format!("stat {}", path.display()))?;
    if meta.len() > MAX_SCHEMA_FILE_BYTES as u64 {
        bail!("config {} exceeds {} byte limit", path.display(), MAX_SCHEMA_FILE_BYTES);
    }
    let contents = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let cfg: SchemaCacheConfig =
        toml::from_str(&contents).with_context(|| format!("parse {}", path.display()))?;
    Ok(Some(cfg))
}

/// Load every `config.toml` present across active schema roots, in priority order.
pub fn load_active_configs() -> Result<Vec<(PathBuf, SchemaCacheConfig)>> {
    let mut configs = Vec::new();
    // Package schemas are passive data, never configuration sources.
    for root in cache_roots_with(&mut |key| std::env::var_os(key)) {
        if let Some(cfg) = load_cache_config(&root)? {
            configs.push((root, cfg));
        }
    }
    Ok(configs)
}

/// Options controlling [`import_path_to_cache`].
#[derive(Clone, Debug, Default)]
pub struct ImportOptions {
    pub component: Option<String>,
    pub version: Option<String>,
    pub force: bool,
}

/// Summary of one imported schema version in a cache root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedSchema {
    pub component: String,
    pub version: String,
    pub dir: PathBuf,
    pub api_cbor: PathBuf,
    pub updated: bool,
}

fn ensure_contained(root_canon: &Path, path: &Path) -> Result<u64> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let target_meta = if meta.file_type().is_symlink() {
        let resolved =
            fs::canonicalize(path).with_context(|| format!("resolve symlink {}", path.display()))?;
        if !resolved.starts_with(root_canon) {
            bail!(
                "refusing symlink {} escaping source root {}",
                path.display(),
                root_canon.display()
            );
        }
        fs::metadata(&resolved).with_context(|| format!("stat {}", resolved.display()))?
    } else {
        meta
    };
    if target_meta.is_file() && target_meta.len() > MAX_SCHEMA_FILE_BYTES as u64 {
        bail!(
            "schema file {} exceeds {} byte limit ({} bytes)",
            path.display(),
            MAX_SCHEMA_FILE_BYTES,
            target_meta.len()
        );
    }
    Ok(target_meta.len())
}

fn normalize_schema_payload(
    component: &str,
    format_hint: &str,
    bytes: &[u8],
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    if bytes.len() > MAX_SCHEMA_FILE_BYTES {
        bail!(
            "schema payload for {component} exceeds {} byte limit",
            MAX_SCHEMA_FILE_BYTES
        );
    }
    let lower_hint = format_hint.to_ascii_lowercase();
    let is_proto_text = lower_hint == "proto" || lower_hint.ends_with(".proto");
    let is_proto = matches!(lower_hint.as_str(), "pb" | "desc")
        || lower_hint.ends_with(".pb")
        || lower_hint.ends_with(".pb.bin")
        || lower_hint.ends_with(".desc");
    if is_proto_text || is_proto {
        let _ = bytes;
        bail!(
            "importing raw .proto or .pb descriptors for {component} is a build-time operation; convert to schema.fval with fval-gen"
        );
    }

    let is_fval_or_cbor = format_hint.eq_ignore_ascii_case("fval")
        || format_hint.eq_ignore_ascii_case("cbor")
        || lower_hint.ends_with(".fval")
        || lower_hint.ends_with(".cbor");
    if is_fval_or_cbor {
        if let Ok(schema) = decode_schema_bytes(bytes) {
            let _ = TaggedSchema::from_schema(&schema);
            return Ok((encode_schema_bytes(&schema)?, None));
        }
        let value = crate::cbor::decode_flat_value_bytes(bytes)
            .with_context(|| format!("decode FVal4 schema for {component}"))?;
        if value.get("$schema").is_some() {
            bail!("JSON Schema inspection document cannot be imported as a catalog");
        }
        if is_schema_json(&value) {
            let schema = schema_from_json(&value)?;
            let _ = TaggedSchema::from_schema(&schema);
            return Ok((encode_schema_bytes(&schema)?, None));
        }
        let tools = value
            .as_array()
            .cloned()
            .or_else(|| value.get("tools").and_then(Value::as_array).cloned())
            .with_context(|| {
                format!("{component}: expected {SCHEMA_FORMAT}, tools array, or {{\"tools\": [...]}}")
            })?;
        TaggedSchema::from_tools_json(&Value::Array(tools.clone()))?;
        let normalized = normalize_legacy_tools(&tools);
        let schema = schema_from_tools_json(component, &normalized);
        return Ok((encode_schema_bytes(&schema)?, Some(serde_json::to_vec_pretty(&tools)?)));
    }

    let value: Value = serde_json::from_slice(bytes)
        .with_context(|| format!("parse JSON schema for {component}"))?;
    if value.get("$schema").is_some() {
        bail!("JSON Schema inspection document cannot be imported as a catalog");
    }
    if is_schema_json(&value) {
        let schema = schema_from_json(&value)?;
        let _ = TaggedSchema::from_schema(&schema);
        return Ok((encode_schema_bytes(&schema)?, None));
    }

    let tools = value
        .as_array()
        .cloned()
        .or_else(|| value.get("tools").and_then(Value::as_array).cloned())
        .with_context(|| {
            format!("{component}: expected {SCHEMA_FORMAT}, tools array, or {{\"tools\": [...]}}")
        })?;
    TaggedSchema::from_tools_json(&Value::Array(tools.clone()))?;
    let normalized = normalize_legacy_tools(&tools);
    let schema = schema_from_tools_json(component, &normalized);
    let fval_bytes = encode_schema_bytes(&schema)?;
    Ok((fval_bytes, Some(bytes.to_vec())))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("missing parent directory for {}", path.display()))?;
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid target filename {}", path.display()))?;
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("write temporary {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))
}

/// Validate and import an in-memory schema payload into `<cache_root>/<component>/<version>/`.
pub fn import_bytes_to_cache(
    component: &str,
    version: &str,
    format_hint: &str,
    bytes: &[u8],
    companions: &[(&str, &[u8])],
    cache_root: &Path,
    force: bool,
) -> Result<ImportedSchema> {
    validate_component(component)?;
    validate_version(version)?;

    let (cbor, generated_tools) = normalize_schema_payload(component, format_hint, bytes)?;
    let dst_dir = cache_root.join(component).join(version);
    let dst_cbor = dst_dir.join("api.cbor");
    let mut updated = true;

    if dst_cbor.exists() {
        let existing = fs::read(&dst_cbor)
            .with_context(|| format!("read existing {}", dst_cbor.display()))?;
        if existing == cbor {
            updated = false;
        } else if !force {
            bail!(
                "schema {component}@{version} already exists in {} with different content (use --force to overwrite)",
                dst_dir.display()
            );
        }
    }

    if updated || !dst_cbor.exists() {
        write_atomic(&dst_cbor, &cbor)?;
    }

    let mut wrote_tools = false;
    for (name, data) in companions {
        if !is_safe_segment(name) || *name == "api.cbor" {
            continue;
        }
        if data.len() > MAX_SCHEMA_FILE_BYTES {
            bail!("companion artifact {name} exceeds {} byte limit", MAX_SCHEMA_FILE_BYTES);
        }
        if *name == "tools.json" {
            wrote_tools = true;
        }
        let dst = dst_dir.join(name);
        if updated || !dst.exists() {
            write_atomic(&dst, data)?;
        }
    }
    if !wrote_tools && let Some(tools_bytes) = generated_tools {
        let dst_tools = dst_dir.join("tools.json");
        if updated || !dst_tools.exists() {
            write_atomic(&dst_tools, &tools_bytes)?;
        }
    }

    Ok(ImportedSchema {
        component: component.to_owned(),
        version: version.to_owned(),
        dir: dst_dir,
        api_cbor: dst_cbor,
        updated,
    })
}

fn infer_component_from_file(path: &Path) -> Option<String> {
    if let Some(parent) = path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str())
        && !matches!(parent, "schemas" | "resources" | "." | "")
        && validate_component(parent).is_ok()
    {
        return Some(parent.to_owned());
    }
    let stem = path.file_stem()?.to_str()?;
    let stem = stem
        .strip_suffix(".api")
        .or_else(|| stem.strip_suffix(".pb"))
        .unwrap_or(stem);
    validate_component(stem).ok()?;
    Some(stem.to_owned())
}

fn import_one_dir(
    root_canon: &Path,
    src_dir: &Path,
    component: &str,
    version: &str,
    cache_root: &Path,
    force: bool,
) -> Result<ImportedSchema> {
    ensure_contained(root_canon, src_dir)?;
    let files = select_catalog_files_in_dir(src_dir);
    let primary = files
        .first()
        .ok_or_else(|| anyhow!("no schema files in {}", src_dir.display()))?;
    ensure_contained(root_canon, primary)?;
    let primary_bytes =
        fs::read(primary).with_context(|| format!("read {}", primary.display()))?;
    let format_hint = primary
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("json");

    let mut owned_companions: Vec<(&'static str, Vec<u8>)> = Vec::new();
    for &name in COMPANION_ARTIFACTS {
        let cand = src_dir.join(name);
        if cand == *primary || !cand.exists() {
            continue;
        }
        ensure_contained(root_canon, &cand)?;
        if cand.is_file() {
            owned_companions.push((name, fs::read(&cand)?));
        }
    }
    let companion_refs: Vec<(&str, &[u8])> = owned_companions
        .iter()
        .map(|(n, b)| (*n, b.as_slice()))
        .collect();
    import_bytes_to_cache(
        component,
        version,
        format_hint,
        &primary_bytes,
        &companion_refs,
        cache_root,
        force,
    )
}

/// Safely validate and import passive schemas from a file, component directory,
/// or schema root directory into `cache_root`.
pub fn import_path_to_cache(
    src: &Path,
    cache_root: &Path,
    opts: &ImportOptions,
) -> Result<Vec<ImportedSchema>> {
    if !src.exists() {
        bail!("import source does not exist: {}", src.display());
    }
    let src_canon =
        fs::canonicalize(src).with_context(|| format!("canonicalize {}", src.display()))?;
    if let Some(comp) = &opts.component {
        validate_component(comp)?;
    }
    if let Some(ver) = &opts.version {
        validate_version(ver)?;
    }

    if src.is_file() {
        ensure_contained(&src_canon, src)?;
        let component = opts
            .component
            .clone()
            .or_else(|| infer_component_from_file(src))
            .ok_or_else(|| {
                anyhow!(
                    "cannot infer component name for {}; pass --component",
                    src.display()
                )
            })?;
        let version = opts.version.clone().unwrap_or_else(|| "1".to_owned());
        let bytes = fs::read(src).with_context(|| format!("read {}", src.display()))?;
        let file_lower = src
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let format_hint = if file_lower.ends_with(".pb.bin") {
            "pb"
        } else {
            src.extension().and_then(|e| e.to_str()).unwrap_or("json")
        };
        let imported = import_bytes_to_cache(
            &component,
            &version,
            format_hint,
            &bytes,
            &[],
            cache_root,
            opts.force,
        )?;
        return Ok(vec![imported]);
    }

    if !src.is_dir() {
        bail!("import source must be a file or directory: {}", src.display());
    }

    let mut imported = Vec::new();
    let direct_files = select_catalog_files_in_dir(src);
    if !direct_files.is_empty() {
        let dir_name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("cannot determine name of {}", src.display()))?;
        let (component, version) = if opts.component.is_none()
            && opts.version.is_none()
            && dir_name.parse::<u64>().is_ok()
            && let Some(parent_name) = src
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .filter(|name| validate_component(name).is_ok() && name.parse::<u64>().is_err())
        {
            (parent_name.to_owned(), dir_name.to_owned())
        } else {
            (
                opts.component.clone().unwrap_or_else(|| dir_name.to_owned()),
                opts.version.clone().unwrap_or_else(|| "1".to_owned()),
            )
        };
        validate_component(&component)?;
        validate_version(&version)?;
        imported.push(import_one_dir(
            &src_canon,
            src,
            &component,
            &version,
            cache_root,
            opts.force,
        )?);
        return Ok(imported);
    }

    let mut child_dirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(src).with_context(|| format!("read dir {}", src.display()))? {
        let entry = entry?;
        let path = entry.path();
        ensure_contained(&src_canon, &path)?;
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if validate_component(&name).is_ok() {
            child_dirs.push((name, path));
        }
    }
    child_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let looks_like_versioned_component = opts.component.is_some()
        || (!child_dirs.is_empty()
            && child_dirs.iter().all(|(name, p)| {
                name.parse::<u64>().is_ok() && !select_catalog_files_in_dir(p).is_empty()
            }));

    if looks_like_versioned_component {
        let component = match &opts.component {
            Some(c) => c.clone(),
            None => src
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow!("cannot determine component name of {}", src.display()))?
                .to_owned(),
        };
        validate_component(&component)?;
        for (ver_name, ver_dir) in &child_dirs {
            if let Some(only_ver) = &opts.version
                && ver_name != only_ver
            {
                continue;
            }
            if !select_catalog_files_in_dir(ver_dir).is_empty() {
                imported.push(import_one_dir(
                    &src_canon,
                    ver_dir,
                    &component,
                    ver_name,
                    cache_root,
                    opts.force,
                )?);
            }
        }
    } else {
        for (comp_name, comp_dir) in child_dirs {
            if !select_catalog_files_in_dir(&comp_dir).is_empty() {
                let version = opts.version.clone().unwrap_or_else(|| "1".to_owned());
                imported.push(import_one_dir(
                    &src_canon,
                    &comp_dir,
                    &comp_name,
                    &version,
                    cache_root,
                    opts.force,
                )?);
            }
            let mut ver_dirs: Vec<(String, PathBuf)> = Vec::new();
            for entry in fs::read_dir(&comp_dir)? {
                let entry = entry?;
                let vpath = entry.path();
                ensure_contained(&src_canon, &vpath)?;
                if !vpath.is_dir() {
                    continue;
                }
                let Some(vname) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if validate_version(&vname).is_ok()
                    && !select_catalog_files_in_dir(&vpath).is_empty()
                {
                    ver_dirs.push((vname, vpath));
                }
            }
            ver_dirs.sort_by(|a, b| compare_versions(&a.0, &b.0));
            for (vname, vdir) in ver_dirs {
                if let Some(only_ver) = &opts.version
                    && &vname != only_ver
                {
                    continue;
                }
                imported.push(import_one_dir(
                    &src_canon,
                    &vdir,
                    &comp_name,
                    &vname,
                    cache_root,
                    opts.force,
                )?);
            }
        }
    }

    if imported.is_empty() {
        bail!("no schemas found to import under {}", src.display());
    }
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn package_roots_precede_caches_and_respect_explicit_override() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let opt = tmp.path().join("opt");
        let private = home.join("opt/example/share/mesh/schemas");
        let system = opt.join("sample/share/mesh/schemas");
        for path in [&private, &system] {
            fs::create_dir_all(path).unwrap();
        }
        assert_eq!(
            schema_roots_under(&mut |key| match key {
                "MESH_SCHEMA_DIR" => Some(OsString::from("/custom/a:/custom/b")),
                "HOME" => Some(home.clone().into_os_string()),
                _ => None,
            }, &opt),
            vec![PathBuf::from("/custom/a"), PathBuf::from("/custom/b")]
        );
        assert_eq!(
            schema_roots_under(&mut |key| match key {
                "HOME" => Some(home.clone().into_os_string()),
                _ => None,
            }, &opt),
            vec![
                private, system.clone(), home.join("var/schemas"),
                PathBuf::from("/var/schemas"),
            ]
        );
        assert_eq!(
            schema_roots_under(&mut |_| None, &opt),
            vec![system, PathBuf::from("/var/schemas")]
        );
    }

    #[test]
    fn api_cbor_takes_precedence_over_tools_and_companion_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let ver_dir = temp.path().join("demo").join("2");
        fs::create_dir_all(&ver_dir).unwrap();
        let schema = Schema {
            package: "mesh.demo".into(),
            types: Vec::new(),
            services: vec![crate::api_schema::ServiceDef {
                name: "Demo".into(),
                id: Some(42),
                version: 1,
                methods: vec![crate::api_schema::MethodDef {
                    name: "FromCbor".into(),
                    id: 7,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        fs::write(
            ver_dir.join("api.cbor"),
            encode_schema_bytes(&schema).unwrap(),
        )
        .unwrap();
        fs::write(
            ver_dir.join("tools.json"),
            r#"[{"name":"demo.from_tools","x-component-index":1,"x-method-index":1}]"#,
        )
        .unwrap();
        fs::write(ver_dir.join("API.md"), "# `demo` API (42)\n").unwrap();
        fs::write(
            ver_dir.join("schema.json"),
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema"}"#,
        )
        .unwrap();

        let resolver = CatalogResolver::default();
        let resolved = resolver
            .resolve_with("demo", None, |key| match key {
                "MESH_SCHEMA_DIR" => Some(temp.path().as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap()
            .unwrap();
        assert_eq!(resolved.version.as_deref(), Some("2"));
        assert_eq!(resolved.path, ver_dir.join("api.cbor"));
        assert!(resolved.api.is_some());
        assert!(resolved.catalog.method("demo.from_cbor").is_some());
        assert!(resolved.catalog.method("demo.from_tools").is_none());
        assert_eq!(resolved.artifact("API.md"), Some(ver_dir.join("API.md")));
        assert_eq!(resolved.artifact("../API.md"), None);
    }

    #[test]
    fn versioned_subdir_does_not_merge_stale_top_level_files() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        for version in ["1", "20", "abc"] {
            fs::create_dir_all(root.join("demo").join(version)).unwrap();
        }
        fs::write(
            root.join("demo/1/tools.json"),
            r#"[{"name":"demo.v1","x-component-index":1,"x-method-index":1}]"#,
        )
        .unwrap();
        fs::write(
            root.join("demo/20/tools.json"),
            r#"[{"name":"demo.v20","x-component-index":1,"x-method-index":20}]"#,
        )
        .unwrap();
        fs::write(
            root.join("demo/stale.json"),
            r#"[{"name":"demo.stale","x-component-index":1,"x-method-index":99}]"#,
        )
        .unwrap();

        let resolver = CatalogResolver::default();
        let resolved = resolver
            .resolve_with("demo", None, |key| match key {
                "MESH_SCHEMA_DIR" => Some(root.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap()
            .unwrap();
        assert_eq!(resolved.version.as_deref(), Some("20"));
        assert!(resolved.catalog.method("demo.v20").is_some());
        assert!(resolved.catalog.method("demo.stale").is_none());
        assert!(resolved.catalog.method("demo.v1").is_none());
    }

    #[test]
    fn resolver_supports_versions_listing_method_and_id_lookup() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir_all(root.join("xip-rtest/1")).unwrap();
        fs::create_dir_all(root.join("xip-rtest/2")).unwrap();
        fs::write(
            root.join("xip-rtest/1/tools.json"),
            r#"[{"name":"test.old","x-component-index":45,"x-method-index":1}]"#,
        )
        .unwrap();
        fs::write(
            root.join("xip-rtest/2/tools.json"),
            r#"[{"name":"test.ping","x-component-index":45,"x-method-index":2}]"#,
        )
        .unwrap();

        let resolver = CatalogResolver::default();
        let mut env = |key: &str| match key {
            "MESH_SCHEMA_DIR" => Some(root.as_os_str().to_os_string()),
            _ => None,
        };
        assert_eq!(
            resolver.list_components_with(&mut env),
            vec!["xip-rtest".to_owned()]
        );
        assert_eq!(
            resolver.list_versions_with("xip-rtest", &mut env),
            vec!["1".to_owned(), "2".to_owned()]
        );
        let v1 = resolver
            .resolve_with("xip-rtest", Some("1"), &mut env)
            .unwrap()
            .unwrap();
        assert!(v1.catalog.method("test.old").is_some());

        let by_method = resolver
            .resolve_method_with("test.ping", &mut env)
            .unwrap()
            .unwrap();
        assert_eq!(by_method.component, "xip-rtest");

        let by_id = resolver
            .resolve_by_component_id_with(45, &mut env)
            .unwrap()
            .unwrap();
        assert_eq!(by_id.component, "xip-rtest");
    }

    #[test]
    fn json_schema_files_are_skipped_as_inspection_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let schema = temp.path().join("schema.json");
        fs::write(
            &schema,
            r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","oneOf":[]}"#,
        )
        .unwrap();
        let tools = temp.path().join("tools.json");
        fs::write(
            &tools,
            r#"[{"name":"demo.ping","x-component-index":1,"x-method-index":2}]"#,
        )
        .unwrap();
        let resolver = CatalogResolver::default();
        let resolved = resolver.load_files("demo", vec![schema, tools.clone()]).unwrap();
        assert_eq!(resolved.path, tools);
        assert!(resolved.catalog.method("demo.ping").is_some());
    }

    #[test]
    fn component_and_version_cannot_escape_schema_root() {
        for bad in ["", ".", "..", ".hidden", "../demo", "demo/other", "/demo"] {
            assert!(validate_component(bad).is_err(), "accepted {bad:?}");
            assert!(validate_version(bad).is_err(), "accepted {bad:?}");
        }
        assert!(validate_component("mesh-init").is_ok());
        assert!(validate_version("1.2.3").is_ok());
    }

    #[test]
    fn successful_catalog_is_cached_and_recovers_on_invalid_reload() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("tools.json");
        fs::write(
            &path,
            r#"[{"name":"demo.ping","x-component-index":1,"x-method-index":2}]"#,
        )
        .unwrap();
        let resolver = CatalogResolver::default();
        let first = resolver.load_path("demo", &path).unwrap();

        fs::write(&path, "not json").unwrap();
        let broken_stamp = FileStamp::of(&path);
        let second = resolver.load_path("demo", &path).unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        {
            let cache = resolver.cache.read().unwrap();
            let cached = cache
                .get(&("demo".to_owned(), None, vec![path.clone()]))
                .unwrap();
            assert_eq!(cached.stamps, vec![broken_stamp]);
        }

        fs::write(
            &path,
            r#"[{"name":"demo.pong","x-component-index":1,"x-method-index":3}]"#,
        )
        .unwrap();
        let fourth = resolver.load_path("demo", &path).unwrap();
        assert!(!Arc::ptr_eq(&first, &fourth));
        assert!(fourth.catalog.method("demo.pong").is_some());
    }

    #[test]
    fn merged_catalog_keeps_higher_priority_tool_on_name_conflict() {
        let temp = tempfile::tempdir().unwrap();
        let high = temp.path().join("high.json");
        let low = temp.path().join("low.json");
        fs::write(
            &high,
            r#"[{"name":"demo.ping","x-component-index":1,"x-method-index":2}]"#,
        )
        .unwrap();
        fs::write(
            &low,
            r#"[{"name":"demo.ping","x-component-index":9,"x-method-index":9},
                {"name":"demo.pong","x-component-index":1,"x-method-index":3}]"#,
        )
        .unwrap();
        let resolved = CatalogResolver::default()
            .load_files("demo", vec![high, low])
            .unwrap();
        let methods: Vec<String> = resolved
            .tools
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(methods, vec!["demo.ping", "demo.pong"]);
        assert_eq!(
            resolved.catalog.method("demo.ping").unwrap().method,
            crate::tagged::NameOrTag::Tag(2)
        );
    }

    #[test]
    fn tools_to_api_cbor_round_trips_tags_kinds_and_enums() {
        let tools = vec![
            json!({
                "name": "wifi.set",
                "description": "Configure wifi",
                "x-component-index": 4,
                "x-method-index": 2,
                "x-dmesh-device": true,
                "inputSchema": {
                    "type": "object",
                    "required": ["ssid"],
                    "properties": {
                        "ssid": {"type": "string", "x-protobuf-index": 6, "x-dmesh-kind": "text"},
                        "frame": {"type": "string", "x-protobuf-index": 8, "x-dmesh-kind": "hex"},
                        "mode": {
                            "type": "string",
                            "x-protobuf-index": 9,
                            "x-dmesh-kind": "enum",
                            "x-dmesh-values": {"sta": 1, "ap": 2}
                        }
                    }
                },
                "outputSchema": {"type": "object", "properties": {}}
            }),
            json!({
                "name": "wifi.interface.list",
                "description": "List interfaces",
                "x-component-index": 5,
                "x-method-index": 30,
                "inputSchema": {"type": "object", "properties": {}},
                "outputSchema": {"type": "object", "properties": {}}
            }),
        ];
        let api = tools_to_api_json("lmesh", &tools);
        let cbor = crate::cbor::encode_flat_plain_value_bytes(&api).unwrap();
        let schema = TaggedSchema::from_api_cbor(&cbor).unwrap();

        let rec = schema
            .parse_argv(
                "wifi.set",
                &[
                    "--ssid=00123".into(),
                    "--frame=0a0b".into(),
                    "--mode=ap".into(),
                ],
            )
            .unwrap();
        assert_eq!(rec.component, crate::tagged::NameOrTag::Tag(4));
        assert_eq!(rec.env[&crate::tagged::NameOrTag::Tag(6)], json!("00123"));
        assert_eq!(
            rec.env[&crate::tagged::NameOrTag::Tag(8)],
            json!("hex:0a0b")
        );
        assert_eq!(rec.env[&crate::tagged::NameOrTag::Tag(9)], json!(2));

        let iface = schema.parse_argv("wifi.interface.list", &[]).unwrap();
        assert_eq!(iface.component, crate::tagged::NameOrTag::Tag(5));
        assert_eq!(iface.method, crate::tagged::NameOrTag::Tag(30));
    }

    #[test]
    fn cache_config_parses_flat_uri_and_legacy_sources() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("config.toml"),
            r#"
[[source]]
uri = "file:///opt/*/share/mesh/schemas"

[[source]]
uri = "http://127.0.0.1:8080/_m/mesh/schemas"

[[source]]
uri = "github://costinm/esp-xip-modules/api/{name}.API.md?ref=v2"
match = "xip-*"

[[source]]
type = "dir"
path = "/var/schemas"
"#,
        )
        .unwrap();
        let cfg = load_cache_config(temp.path()).unwrap().unwrap();
        assert_eq!(cfg.sources.len(), 4);
        assert_eq!(
            cfg.sources[0],
            SchemaSource::Dir {
                path: "/opt/*/share/mesh/schemas".into(),
                pattern: None,
            }
        );
        assert_eq!(
            cfg.sources[1],
            SchemaSource::Discovery {
                url: "http://127.0.0.1:8080/_m/mesh/schemas".into(),
                pattern: None,
            }
        );
        assert_eq!(
            cfg.sources[2],
            SchemaSource::Github {
                repo: "costinm/esp-xip-modules".into(),
                git_ref: "v2".into(),
                path: "api/{name}.API.md".into(),
                pattern: Some("xip-*".into()),
            }
        );
        assert_eq!(
            cfg.sources[3],
            SchemaSource::Dir {
                path: "/var/schemas".into(),
                pattern: None,
            }
        );
        assert!(pattern_matches(Some("xip-*"), "xip-flash"));
        assert!(!pattern_matches(Some("xip-*"), "lmesh"));
    }

    #[test]
    fn import_validates_converts_preserves_companions_and_guards_conflicts() {
        let temp = tempfile::tempdir().unwrap();
        let src = temp.path().join("src");
        let cache = temp.path().join("cache");
        fs::create_dir_all(src.join("demo/1")).unwrap();
        fs::write(
            src.join("demo/1/tools.json"),
            r#"[{"name":"demo.ping","x-component-index":12,"x-method-index":3}]"#,
        )
        .unwrap();
        fs::write(src.join("demo/1/API.md"), "# `demo` API (12)\n").unwrap();

        let imported = import_path_to_cache(&src, &cache, &ImportOptions::default()).unwrap();
        assert_eq!(imported.len(), 1);
        assert!(imported[0].updated);
        assert!(cache.join("demo/1/api.cbor").is_file());
        assert!(cache.join("demo/1/tools.json").is_file());
        assert!(cache.join("demo/1/API.md").is_file());

        // Re-importing identical data is an idempotent no-op.
        let again = import_path_to_cache(&src, &cache, &ImportOptions::default()).unwrap();
        assert!(!again[0].updated);

        // Conflicting content is refused unless --force is passed.
        fs::write(
            src.join("demo/1/tools.json"),
            r#"[{"name":"demo.pong","x-component-index":12,"x-method-index":4}]"#,
        )
        .unwrap();
        assert!(import_path_to_cache(&src, &cache, &ImportOptions::default()).is_err());
        let forced = import_path_to_cache(
            &src,
            &cache,
            &ImportOptions {
                force: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(forced[0].updated);

        let resolver = CatalogResolver::default();
        let resolved = resolver
            .resolve_with("demo", None, |key| match key {
                "MESH_SCHEMA_DIR" => Some(cache.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap()
            .unwrap();
        assert!(resolved.catalog.method("demo.pong").is_some());
    }

    #[cfg(unix)]
    #[test]
    fn import_rejects_symlink_escaping_source_root() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("secret.json");
        fs::write(&outside, r#"[]"#).unwrap();
        let src = temp.path().join("src/demo/1");
        fs::create_dir_all(&src).unwrap();
        std::os::unix::fs::symlink(&outside, src.join("tools.json")).unwrap();
        let cache = temp.path().join("cache");
        assert!(import_path_to_cache(&temp.path().join("src"), &cache, &ImportOptions::default()).is_err());
    }

    #[test]
    fn importing_legacy_tools_and_schema_json_writes_fval4_schema() {
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("cache");
        let tools_bytes = br#"[{"name":"demo.ping","x-component-index":12,"x-method-index":1}]"#;
        let imp1 =
            import_bytes_to_cache("demo", "1", "json", tools_bytes, &[], &cache, false).unwrap();
        let fval1 = fs::read(&imp1.api_cbor).unwrap();
        let decoded1 = decode_schema_bytes(&fval1).unwrap();
        assert_eq!(decoded1.services.len(), 1);
        assert_eq!(decoded1.services[0].id, Some(12));

        let schema_json = serde_json::to_vec(&json!({
            "format": SCHEMA_FORMAT,
            "package": "mesh.demo",
            "types": [
                {
                    "kind": "enum",
                    "name": "ErrCode",
                    "values": [{"id": -2, "name": "ERR_IO"}]
                },
                {
                    "kind": "tagged",
                    "name": "CheckRequest",
                    "fields": [{"tag": 1, "name": "code", "ftype": "enum", "target": 0}]
                }
            ],
            "services": [{
                "name": "Demo",
                "id": 12,
                "version": 1,
                "methods": [{
                    "name": "Check",
                    "id": 2,
                    "request_type": 1
                }]
            }]
        }))
        .unwrap();
        let imp2 =
            import_bytes_to_cache("demo", "2", "json", &schema_json, &[], &cache, false).unwrap();
        let fval2 = fs::read(&imp2.api_cbor).unwrap();
        let decoded2 = decode_schema_bytes(&fval2).unwrap();
        assert_eq!(decoded2.package, "mesh.demo");

        let resolver = CatalogResolver::default();
        let resolved = resolver
            .resolve_with("demo", Some("2"), |key| match key {
                "MESH_SCHEMA_DIR" => Some(cache.as_os_str().to_os_string()),
                _ => None,
            })
            .unwrap()
            .unwrap();
        assert!(resolved.schema.is_some());
        assert_eq!(
            resolved.api.as_ref().unwrap().get("format").and_then(Value::as_str),
            Some(SCHEMA_FORMAT)
        );
        let rec = resolved
            .catalog
            .parse_argv("demo.check", &["code=ERR_IO".into()])
            .unwrap();
        assert_eq!(rec.env.get(&crate::tagged::NameOrTag::Tag(1)), Some(&json!(-2)));
    }

    #[test]
    fn resolve_by_record_disambiguates_shared_component_id_by_method() {
        let temp = tempfile::tempdir().unwrap();
        let alpha = temp.path().join("alpha/1");
        let zeta = temp.path().join("zeta/1");
        fs::create_dir_all(&alpha).unwrap();
        fs::create_dir_all(&zeta).unwrap();
        fs::write(
            alpha.join("tools.json"),
            r#"[{"name":"alpha.one","x-component-index":4,"x-method-index":2}]"#,
        )
        .unwrap();
        fs::write(
            zeta.join("tools.json"),
            r#"[{"name":"zeta.two","x-component-index":4,"x-method-index":8}]"#,
        )
        .unwrap();

        let resolver = CatalogResolver::default();
        let env = |key: &str| match key {
            "MESH_SCHEMA_DIR" => Some(temp.path().as_os_str().to_os_string()),
            _ => None,
        };

        let zeta_req = TaggedRecord {
            component: NameOrTag::Tag(4),
            method: NameOrTag::Tag(8),
            ..Default::default()
        };
        let resolved_zeta = resolver.resolve_by_record_with(&zeta_req, env).unwrap().unwrap();
        assert_eq!(resolved_zeta.component, "zeta");

        let alpha_req = TaggedRecord {
            component: NameOrTag::Tag(4),
            method: NameOrTag::Tag(2),
            ..Default::default()
        };
        let resolved_alpha = resolver.resolve_by_record_with(&alpha_req, env).unwrap().unwrap();
        assert_eq!(resolved_alpha.component, "alpha");
    }
}
