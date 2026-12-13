//! Schema cache manager (`import`, `get`, `export`, `list`, `show`).

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use mesh::catalog::{
    CatalogResolver, ImportOptions, MAX_SCHEMA_FILE_BYTES, ResolvedCatalog, SchemaCacheConfig,
    SchemaSource, default_writable_cache_dir, import_bytes_to_cache, import_path_to_cache,
    load_active_configs, load_cache_config, pattern_matches, schema_roots, tools_to_api_json,
    validate_component, validate_version,
};
use serde_json::json;

const SYSTEM_SCHEMA_DIR: &str = "/var/schemas";

#[derive(Debug, Parser)]
#[command(name = "mesh-schema", about = "Manage local mesh schema caches")]
struct Cli {
    #[command(subcommand)]
    command: Sub,
}

#[derive(Debug, Subcommand)]
enum Sub {
    /// Import schemas from passive package dirs or files into the schema cache.
    Import {
        /// Write into /var/schemas instead of $HOME/var/schemas.
        #[arg(long, conflicts_with = "dir")]
        system: bool,
        /// Write into an explicit schema cache directory.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Override component name (for single-file or unversioned imports).
        #[arg(long)]
        component: Option<String>,
        /// Override or filter version directory (defaults to "1" for unversioned imports).
        #[arg(long)]
        version: Option<String>,
        /// Overwrite existing schema version when content differs.
        #[arg(long)]
        force: bool,
        /// Source files or directories (for example /opt/PKG/share/mesh/schemas).
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Fetch a missing schema on demand using config.toml sources.
    Get {
        /// Write into /var/schemas instead of $HOME/var/schemas.
        #[arg(long, conflicts_with = "dir")]
        system: bool,
        /// Target schema cache directory (also reads <dir>/config.toml).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Overwrite existing cached version when content differs.
        #[arg(long)]
        force: bool,
        /// Component spec: COMPONENT or COMPONENT@VERSION.
        spec: String,
    },
    /// List cached schema components and versions.
    List {
        /// Inspect only this schema cache root instead of all active roots.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Inspect one cached schema component (and its artifacts).
    Show {
        /// Inspect only this schema cache root instead of all active roots.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Component spec: COMPONENT or COMPONENT@VERSION.
        spec: String,
    },
    /// Export a cached schema as canonical mesh-api/2 CBOR, JSON, tools.json, or .proto.
    Export {
        /// Inspect only this schema cache root instead of all active roots.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = ExportFormat::Json)]
        format: ExportFormat,
        /// Component spec: COMPONENT or COMPONENT@VERSION.
        spec: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ExportFormat {
    Cbor,
    Json,
    Tools,
    Proto,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Sub::Import {
            system,
            dir,
            component,
            version,
            force,
            paths,
        } => {
            let cache_root = resolve_target_cache(system, dir)?;
            let opts = ImportOptions {
                component,
                version,
                force,
            };
            for path in paths {
                let imported = import_path_to_cache(&path, &cache_root, &opts)?;
                for item in imported {
                    let state = if item.updated { "imported" } else { "unchanged" };
                    println!(
                        "{state} {}@{} -> {}",
                        item.component,
                        item.version,
                        item.dir.display()
                    );
                }
            }
        }
        Sub::Get {
            system,
            dir,
            force,
            spec,
        } => {
            let cache_root = resolve_target_cache(system, dir)?;
            let imported = run_get(&spec, &cache_root, force).await?;
            let state = if imported.updated { "cached" } else { "unchanged" };
            println!(
                "{state} {}@{} -> {}",
                imported.component,
                imported.version,
                imported.dir.display()
            );
        }
        Sub::List { dir } => {
            let roots = lookup_roots(dir);
            let resolver = CatalogResolver::default();
            for component in resolver.list_components_in(&roots) {
                let versions = resolver.list_versions_in(&roots, &component);
                match resolver.resolve_in(&roots, &component, None) {
                    Some(Ok(resolved)) => {
                        let active_ver = resolved.version.as_deref().unwrap_or("-");
                        let vers = if versions.is_empty() {
                            "-".to_owned()
                        } else {
                            versions.join(",")
                        };
                        println!(
                            "{component}\tactive={active_ver}\tversions={vers}\t{}",
                            resolved.path.display()
                        );
                    }
                    Some(Err(err)) => {
                        println!("{component}\terror={err:#}");
                    }
                    None => {}
                }
            }
        }
        Sub::Show { dir, spec } => {
            let roots = lookup_roots(dir);
            let resolved = resolve_spec_in(&roots, &spec)?;
            let versions = CatalogResolver::default().list_versions_in(&roots, &resolved.component);
            let mut artifacts = Vec::new();
            for candidate in ["api.cbor", "api.json", "tools.json", "API.md", "schema.json"] {
                if resolved.artifact(candidate).is_some() {
                    artifacts.push(candidate);
                }
            }
            let methods = resolved.catalog.method_names().count();
            let info = json!({
                "component": resolved.component,
                "version": resolved.version,
                "dir": resolved.dir,
                "path": resolved.path,
                "format": if resolved.schema.is_some() || resolved.api.is_some() { mesh::api_schema::SCHEMA_FORMAT } else { "tools" },
                "methods": methods,
                "versions": versions,
                "artifacts": artifacts,
            });
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        Sub::Export { dir, format, spec } => {
            let resolved = resolve_spec(dir, &spec)?;
            let bytes = export_bytes(&resolved, format)?;
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&bytes)?;
        }
    }
    Ok(())
}

fn resolve_target_cache(system: bool, dir: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = dir {
        return Ok(dir);
    }
    if system {
        return Ok(PathBuf::from(SYSTEM_SCHEMA_DIR));
    }
    default_writable_cache_dir()
}

fn lookup_roots(dir: Option<PathBuf>) -> Vec<PathBuf> {
    match dir {
        Some(d) => vec![d],
        None => schema_roots(),
    }
}

fn parse_spec(spec: &str) -> Result<(String, Option<String>)> {
    match spec.split_once('@') {
        Some((comp, ver)) => {
            validate_component(comp)?;
            validate_version(ver)?;
            Ok((comp.to_owned(), Some(ver.to_owned())))
        }
        None => {
            validate_component(spec)?;
            Ok((spec.to_owned(), None))
        }
    }
}

fn resolve_spec(dir: Option<PathBuf>, spec: &str) -> Result<std::sync::Arc<ResolvedCatalog>> {
    let roots = lookup_roots(dir);
    resolve_spec_in(&roots, spec)
}

fn resolve_spec_in(roots: &[PathBuf], spec: &str) -> Result<std::sync::Arc<ResolvedCatalog>> {
    let (component, version) = parse_spec(spec)?;
    let resolver = CatalogResolver::default();
    match resolver.resolve_in(roots, &component, version.as_deref()) {
        Some(res) => res,
        None => match version {
            Some(ver) => bail!("schema {component}@{ver} not found"),
            None => bail!("schema {component} not found"),
        },
    }
}

fn export_bytes(resolved: &ResolvedCatalog, format: ExportFormat) -> Result<Vec<u8>> {
    match format {
        ExportFormat::Cbor => resolved.api_cbor_bytes(),
        ExportFormat::Json => {
            let api = match &resolved.api {
                Some(api) => (**api).clone(),
                None => {
                    let tools = resolved
                        .tools
                        .as_array()
                        .or_else(|| resolved.tools.get("tools").and_then(|v| v.as_array()))
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    tools_to_api_json(&resolved.component, tools)
                }
            };
            let mut out = serde_json::to_vec_pretty(&api)?;
            out.push(b'\n');
            Ok(out)
        }
        ExportFormat::Tools => {
            let mut out = serde_json::to_vec_pretty(resolved.tools.as_ref())?;
            out.push(b'\n');
            Ok(out)
        }
        ExportFormat::Proto => {
            let cbor = resolved.api_cbor_bytes()?;
            let tmp = std::env::temp_dir().join(format!("mesh-schema-proto-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp)?;
            let in_path = tmp.join("schema.fval");
            let out_path = tmp.join("schema.proto");
            std::fs::write(&in_path, &cbor)?;
            let status = match Command::new("fval-gen")
                .args([
                    std::ffi::OsStr::new("--schema"),
                    in_path.as_os_str(),
                    std::ffi::OsStr::new("--out-proto"),
                    out_path.as_os_str(),
                ])
                .status()
            {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Command::new("mesh-api-gen")
                    .args([
                        std::ffi::OsStr::new("--schema"),
                        in_path.as_os_str(),
                        std::ffi::OsStr::new("--out-proto"),
                        out_path.as_os_str(),
                    ])
                    .status(),
                other => other,
            }
            .context("failed to run fval-gen to export .proto")?;
            let res = if status.success() {
                std::fs::read(&out_path).context("read generated .proto output")
            } else {
                Err(anyhow::anyhow!("fval-gen --out-proto failed with {status}"))
            };
            let _ = std::fs::remove_dir_all(&tmp);
            res
        }
    }
}

async fn run_get(
    spec: &str,
    cache_root: &Path,
    force: bool,
) -> Result<mesh::catalog::ImportedSchema> {
    let (component, version) = parse_spec(spec)?;
    let configs = collect_configs(cache_root)?;
    if configs.is_empty() {
        bail!(
            "no config.toml found in {} or active schema roots; cannot fetch {spec}",
            cache_root.display()
        );
    }

    let mut errors = Vec::new();
    for (_root, config) in configs {
        for source in config.sources {
            let matches = match &source {
                SchemaSource::Dir { pattern, .. }
                | SchemaSource::Discovery { pattern, .. }
                | SchemaSource::Github { pattern, .. } => {
                    pattern_matches(pattern.as_deref(), &component)
                }
            };
            if !matches {
                continue;
            }
            match fetch_from_source(&source, &component, version.as_deref(), cache_root, force)
                .await
            {
                Ok(Some(imported)) => return Ok(imported),
                Ok(None) => {}
                Err(err) => errors.push(format!("{err:#}")),
            }
        }
    }

    if errors.is_empty() {
        bail!("no matching source provided {spec}");
    }
    bail!("failed to fetch {spec}:\n  {}", errors.join("\n  "))
}

fn collect_configs(cache_root: &Path) -> Result<Vec<(PathBuf, SchemaCacheConfig)>> {
    let mut configs = Vec::new();
    let mut seen = HashSet::new();
    if let Some(cfg) = load_cache_config(cache_root)? {
        seen.insert(cache_root.to_path_buf());
        configs.push((cache_root.to_path_buf(), cfg));
    }
    for (root, cfg) in load_active_configs()? {
        if seen.insert(root.clone()) {
            configs.push((root, cfg));
        }
    }
    Ok(configs)
}

async fn fetch_from_source(
    source: &SchemaSource,
    component: &str,
    version: Option<&str>,
    cache_root: &Path,
    force: bool,
) -> Result<Option<mesh::catalog::ImportedSchema>> {
    match source {
        SchemaSource::Dir { path, .. } => {
            for base in expand_dir_glob(path) {
                let candidate = match version {
                    Some(ver) => base.join(component).join(ver),
                    None => base.join(component),
                };
                if !candidate.exists() {
                    continue;
                }
                let imported = import_path_to_cache(
                    &candidate,
                    cache_root,
                    &ImportOptions {
                        component: Some(component.to_owned()),
                        version: version.map(str::to_owned),
                        force,
                    },
                )?;
                if let Some(last) = imported.into_iter().last() {
                    return Ok(Some(last));
                }
            }
            Ok(None)
        }
        SchemaSource::Discovery { url, .. } => {
            let base = url.trim_end_matches('/');
            let req_url = match version {
                Some(ver) => format!("{base}/{component}/{ver}"),
                None => format!("{base}/{component}"),
            };
            let client = reqwest::Client::new();
            let resp = client
                .get(&req_url)
                .header(reqwest::header::ACCEPT, "application/cbor, application/json")
                .send()
                .await
                .with_context(|| format!("GET {req_url}"))?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !resp.status().is_success() {
                bail!("GET {req_url} returned HTTP {}", resp.status());
            }
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let bytes = read_bounded_response(resp, &req_url).await?;
            let hint = if content_type.contains("application/cbor") {
                "cbor"
            } else if content_type.contains("application/x-protobuf")
                || content_type.contains("application/protobuf")
            {
                "pb"
            } else {
                "json"
            };
            let target_ver = version.unwrap_or("1");
            let imported =
                import_bytes_to_cache(component, target_ver, hint, &bytes, &[], cache_root, force)?;
            Ok(Some(imported))
        }
        SchemaSource::Github {
            repo,
            git_ref,
            path,
            ..
        } => {
            validate_github_repo(repo)?;
            validate_git_ref(git_ref)?;
            let ver = version.unwrap_or("1");
            let expanded = path
                .replace("{name}", component)
                .replace("{version}", ver);
            let url = format!(
                "https://raw.githubusercontent.com/{repo}/{git_ref}/{}",
                expanded.trim_start_matches('/')
            );
            let client = reqwest::Client::new();
            let resp = client
                .get(&url)
                .send()
                .await
                .with_context(|| format!("GET {url}"))?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !resp.status().is_success() {
                bail!("GET {url} returned HTTP {}", resp.status());
            }
            let bytes = read_bounded_response(resp, &url).await?;
            let expanded_lower = expanded.to_ascii_lowercase();
            if expanded_lower.ends_with(".md") {
                let imported =
                    import_markdown_via_api_gen(component, ver, &bytes, cache_root, force)?;
                return Ok(Some(imported));
            }
            let hint = if expanded_lower.ends_with(".cbor") {
                "cbor"
            } else if expanded_lower.ends_with(".pb")
                || expanded_lower.ends_with(".pb.bin")
                || expanded_lower.ends_with(".desc")
            {
                "pb"
            } else {
                "json"
            };
            let imported =
                import_bytes_to_cache(component, ver, hint, &bytes, &[], cache_root, force)?;
            Ok(Some(imported))
        }
    }
}

async fn read_bounded_response(resp: reqwest::Response, url: &str) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > MAX_SCHEMA_FILE_BYTES as u64
    {
        bail!("response from {url} exceeds {} byte limit", MAX_SCHEMA_FILE_BYTES);
    }
    let bytes = resp
        .bytes()
        .await
        .with_context(|| format!("read response body from {url}"))?;
    if bytes.len() > MAX_SCHEMA_FILE_BYTES {
        bail!("response from {url} exceeds {} byte limit", MAX_SCHEMA_FILE_BYTES);
    }
    Ok(bytes.to_vec())
}

fn import_markdown_via_api_gen(
    component: &str,
    version: &str,
    markdown: &[u8],
    cache_root: &Path,
    force: bool,
) -> Result<mesh::catalog::ImportedSchema> {
    let tmp = std::env::temp_dir().join(format!("mesh-schema-md-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let md_path = tmp.join("API.md");
    let cbor_path = tmp.join("api.cbor");
    let tools_path = tmp.join("tools.json");
    std::fs::write(&md_path, markdown)?;
    let run_gen = |args: &[&std::ffi::OsStr]| -> std::io::Result<std::process::ExitStatus> {
        match Command::new("fval-gen").args(args).status() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Command::new("mesh-api-gen").args(args).status()
            }
            other => other,
        }
    };
    let status = run_gen(&[
        std::ffi::OsStr::new("--api"),
        md_path.as_os_str(),
        std::ffi::OsStr::new("--out-api-cbor"),
        cbor_path.as_os_str(),
        std::ffi::OsStr::new("--out-tools"),
        tools_path.as_os_str(),
    ])
    .context("failed to run fval-gen to convert fetched API.md")?;
    let result = if status.success() {
        let cbor = std::fs::read(&cbor_path)?;
        let tools = std::fs::read(&tools_path)?;
        import_bytes_to_cache(
            component,
            version,
            "cbor",
            &cbor,
            &[("tools.json", &tools), ("API.md", markdown)],
            cache_root,
            force,
        )
    } else {
        let fallback = run_gen(&[
            std::ffi::OsStr::new("--api"),
            md_path.as_os_str(),
            std::ffi::OsStr::new("--out-tools"),
            tools_path.as_os_str(),
        ])
        .context("failed to run fval-gen --out-tools fallback")?;
        if !fallback.success() {
            let _ = std::fs::remove_dir_all(&tmp);
            bail!("fval-gen failed converting API.md for {component}");
        }
        let tools = std::fs::read(&tools_path)?;
        import_bytes_to_cache(
            component,
            version,
            "json",
            &tools,
            &[("API.md", markdown)],
            cache_root,
            force,
        )
    };
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

fn validate_github_repo(repo: &str) -> Result<()> {
    let Some((owner, name)) = repo.split_once('/') else {
        bail!("invalid github repo {repo:?}; expected owner/name");
    };
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_part(owner) || !valid_part(name) {
        bail!("invalid github repo {repo:?}");
    }
    Ok(())
}

fn validate_git_ref(git_ref: &str) -> Result<()> {
    if git_ref.is_empty()
        || git_ref.contains("..")
        || !git_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        bail!("invalid git ref {git_ref:?}");
    }
    Ok(())
}

fn expand_dir_glob(pattern: &str) -> Vec<PathBuf> {
    let is_abs = pattern.starts_with('/');
    let mut current = vec![if is_abs {
        PathBuf::from("/")
    } else {
        PathBuf::from(".")
    }];
    for segment in pattern.split('/').filter(|s| !s.is_empty() && *s != ".") {
        let mut next = Vec::new();
        if segment.contains('*') {
            for base in &current {
                let Ok(entries) = std::fs::read_dir(base) else {
                    continue;
                };
                let mut matched = Vec::new();
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_dir() {
                        continue;
                    }
                    if let Some(name) = entry.file_name().to_str()
                        && pattern_matches(Some(segment), name)
                    {
                        matched.push(path);
                    }
                }
                matched.sort();
                next.extend(matched);
            }
        } else {
            for base in &current {
                let cand = base.join(segment);
                if cand.is_dir() {
                    next.push(cand);
                }
            }
        }
        current = next;
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_spec_supports_optional_version_and_validates_names() {
        assert_eq!(parse_spec("lmesh").unwrap(), ("lmesh".to_owned(), None));
        assert_eq!(
            parse_spec("xip-flash@2").unwrap(),
            ("xip-flash".to_owned(), Some("2".to_owned()))
        );
        assert!(parse_spec("../escape").is_err());
        assert!(parse_spec("demo@../1").is_err());
        assert!(parse_spec("demo@").is_err());
    }

    #[test]
    fn expand_dir_glob_matches_opt_versioned_packages() {
        let temp = tempfile::tempdir().unwrap();
        let pkg1 = temp.path().join("opt/pkg-v1/share/mesh/schemas");
        let pkg2 = temp.path().join("opt/pkg-v2/share/mesh/schemas");
        std::fs::create_dir_all(&pkg1).unwrap();
        std::fs::create_dir_all(&pkg2).unwrap();
        std::fs::create_dir_all(temp.path().join("opt/other/etc")).unwrap();

        let pat = format!("{}/opt/*/share/mesh/schemas", temp.path().display());
        assert_eq!(expand_dir_glob(&pat), vec![pkg1, pkg2]);
    }

    #[tokio::test]
    async fn get_pulls_from_passive_dir_source_into_cache_and_exports_formats() {
        let temp = tempfile::tempdir().unwrap();
        let pkg_schemas = temp.path().join("opt/demo-1.0/share/mesh/schemas/demo/3");
        std::fs::create_dir_all(&pkg_schemas).unwrap();
        std::fs::write(
            pkg_schemas.join("tools.json"),
            r#"[{"name":"demo.status","x-component-index":7,"x-method-index":1}]"#,
        )
        .unwrap();
        std::fs::write(pkg_schemas.join("API.md"), "# `demo` API (7)\n").unwrap();

        let cache = temp.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(
            cache.join("config.toml"),
            format!(
                "[[source]]\ntype = \"dir\"\npath = \"{}/opt/*/share/mesh/schemas\"\n",
                temp.path().display()
            ),
        )
        .unwrap();

        let imported = run_get("demo@3", &cache, false).await.unwrap();
        assert_eq!(imported.component, "demo");
        assert_eq!(imported.version, "3");
        assert!(cache.join("demo/3/api.cbor").is_file());
        assert!(cache.join("demo/3/API.md").is_file());

        let resolved = resolve_spec(Some(cache.clone()), "demo@3").unwrap();
        let cbor = export_bytes(&resolved, ExportFormat::Cbor).unwrap();
        assert!(!cbor.is_empty());
        let doc = mesh::api_schema::SchemaDoc::decode_cbor(&cbor).unwrap();
        assert_eq!(doc.format, mesh::api_schema::SCHEMA_FORMAT);
        assert_eq!(doc.methods[0].name, "demo.status");
        let json_bytes = export_bytes(&resolved, ExportFormat::Json).unwrap();
        let api: serde_json::Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(api["format"], mesh::api_schema::SCHEMA_FORMAT);
        let tools_bytes = export_bytes(&resolved, ExportFormat::Tools).unwrap();
        let tools: serde_json::Value = serde_json::from_slice(&tools_bytes).unwrap();
        assert_eq!(tools[0]["name"], "demo.status");
    }
}
