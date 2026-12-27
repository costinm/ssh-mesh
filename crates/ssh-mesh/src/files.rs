//! Generic versioned file store and sync service (`files`, component 15) for `ssh-mesh`.
//!
//! Designed to match the minimal ESP `mod_flash` / `api/files.API.md` protocol (component 15,
//! methods `stat`, `read`, `write`, `remove`, `list`, `sync`, `get`, `put`, namespaces `0=disk`,
//! `1=ram`, monotonic `u32` versions, optimistic `expect` checks, `kind`, `cache`) while adding
//! minimal optional sync metadata (`mtime_ms`, `sha256`, `origin`) so hosts can sync arbitrary
//! files — including discovery records under `discovery/`, device configs, and future `mod_flash`
//! payloads — without a discovery-specific filesystem.
//!
//! On disk (namespace 0), files are stored as ordinary real files under `<root_dir>` so same-UID
//! local services (such as `lmesh`) can update files directly via atomic rename without IPC.
//! Direct disk changes are detected automatically via `(len, mtime_ns)` stamps, hashing content
//! and advancing `version`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use mesh::tagged::{NameOrTag, TaggedRecord};
use ring::digest::{SHA256, digest as sha256_digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::debug;

/// Component ID matching `api/files.API.md` (`files`).
pub const FILES_COMPONENT: u64 = 15;
pub const METHOD_STAT: u64 = 2;
pub const METHOD_READ: u64 = 3;
pub const METHOD_WRITE: u64 = 4;
pub const METHOD_REMOVE: u64 = 5;
pub const METHOD_LIST: u64 = 6;
pub const METHOD_SYNC: u64 = 7;
pub const METHOD_GET: u64 = 17;
pub const METHOD_PUT: u64 = 18;

/// Persistent filesystem namespace (matches `mod_flash` flash namespace 0).
pub const NS_DISK: u8 = 0;
/// Volatile RAM namespace (matches `mod_flash` RAM namespace 1).
pub const NS_RAM: u8 = 1;

/// Default inline read/write chunk size for `files.get` / `files.put` on hosts
/// (ESP `mod_flash` uses 1024; hosts allow larger inline records while staying bounded).
pub const DEFAULT_HOST_INLINE_MAX: usize = 65_536;
/// Default page size for `files.list`.
pub const DEFAULT_LIST_MAX: usize = 64;
/// Upper bound on one `files.list` page.
pub const MAX_LIST_PAGE: usize = 256;

/// Environment variable overriding the host `files` root directory.
pub const ENV_FILES_DIR: &str = "SSH_MESH_FILES_DIR";

/// Error code matching `api/files.API.md` / `xip-abi` (`ERR_NOTFOUND`).
pub const ERR_NOTFOUND: i64 = -7;
/// Error code matching `api/files.API.md` (`VERSION` mismatch / non-increasing version).
pub const ERR_VERSION: i64 = -21;

/// Configuration for `ssh-mesh`'s generic file store in [`crate::MeshNodeConfig`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FilesConfig {
    /// Root directory for namespace 0 (`disk`) files. Defaults to `<base_dir>/files`
    /// unless overridden here or via `SSH_MESH_FILES_DIR`.
    #[serde(default)]
    pub root_dir: Option<PathBuf>,
}

/// Sync-capable metadata for one stored file.
///
/// The first five fields (`name`, `version`, `size`, `kind`, `cache`) match `api/files.API.md`
/// and `mod_flash` 1-to-1; `mtime_ms`, `sha256`, and `origin` are minimal optional sync metadata
/// used by host-to-host sync (and skipped gracefully when syncing with constrained ESPs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub name: String,
    pub version: u32,
    pub size: u64,
    pub kind: u32,
    pub cache: bool,
    pub mtime_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

impl FileMeta {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "version": self.version,
            "size": self.size,
            "kind": self.kind,
            "cache": self.cache,
            "mtime_ms": self.mtime_ms,
            "sha256": self.sha256,
            "origin": self.origin,
        })
    }
}

/// Errors produced by [`FileStore`] operations, preserving `files` API error codes.
#[derive(Debug, Clone)]
pub struct FileError {
    pub code: i64,
    pub message: String,
}

impl FileError {
    pub fn not_found(name: &str) -> Self {
        Self {
            code: ERR_NOTFOUND,
            message: format!("file {name:?} not found"),
        }
    }

    pub fn version(msg: impl Into<String>) -> Self {
        Self {
            code: ERR_VERSION,
            message: msg.into(),
        }
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Self {
            code: -2,
            message: msg.into(),
        }
    }

    pub fn io(msg: impl Into<String>) -> Self {
        Self {
            code: -1,
            message: msg.into(),
        }
    }
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (code {})", self.message, self.code)
    }
}

impl std::error::Error for FileError {}

/// Parameters for writing a file (`files.put` / `files.write`).
#[derive(Clone, Debug, Default)]
pub struct PutOptions {
    pub kind: Option<u32>,
    pub cache: Option<bool>,
    pub expect: Option<u32>,
    pub version: Option<u32>,
    pub origin: Option<String>,
    pub mtime_ms: Option<u64>,
}

/// Result of `files.list`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileListPage {
    pub entries: Vec<FileMeta>,
    pub more: bool,
    pub cursor_ms: u64,
}

/// Result of `files.get` / `files.read` metadata.
#[derive(Clone, Debug)]
pub struct FileReadResult {
    pub meta: FileMeta,
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Direction for [`run_files_sync`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncDirection {
    Pull,
    Push,
    Both,
}

impl SyncDirection {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pull" | "in" | "read" => Ok(Self::Pull),
            "push" | "out" | "write" => Ok(Self::Push),
            "both" | "bidirectional" | "all" => Ok(Self::Both),
            other => bail!("invalid files.sync direction {other:?} (expected pull, push, or both)"),
        }
    }
}

/// Parameters for [`run_files_sync`].
#[derive(Clone, Debug)]
pub struct FilesSyncRequest {
    pub servers: Vec<String>,
    pub namespace: u8,
    pub prefix: Option<String>,
    pub direction: SyncDirection,
    pub since_ms: Option<u64>,
}

/// Per-server outcome of [`run_files_sync`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FilesSyncServerReport {
    pub server: String,
    pub status: String,
    pub pulled: usize,
    pub pushed: usize,
    pub skipped: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_cursor_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_cursor_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate result of [`run_files_sync`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FilesSyncReport {
    pub direction: SyncDirection,
    pub namespace: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    pub pulled: usize,
    pub pushed: usize,
    pub skipped: usize,
    pub servers: Vec<FilesSyncServerReport>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiskMetaEntry {
    meta: FileMeta,
    stamp_len: u64,
    stamp_mtime_ns: u128,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DiskMetaIndex {
    entries: BTreeMap<String, DiskMetaEntry>,
}

#[derive(Clone, Debug)]
struct RamFile {
    meta: FileMeta,
    data: Vec<u8>,
}

/// Thread-safe generic file store (namespace 0 on disk, namespace 1 in RAM) owned by `ssh-mesh`.
#[derive(Clone, Debug)]
pub struct FileStore {
    root_dir: PathBuf,
    disk_index: Arc<RwLock<DiskMetaIndex>>,
    ram_files: Arc<RwLock<BTreeMap<String, RamFile>>>,
    pull_cursors: Arc<RwLock<HashMap<String, u64>>>,
    push_cursors: Arc<RwLock<HashMap<String, u64>>>,
}

impl FileStore {
    /// Open or initialize a [`FileStore`] rooted at `root_dir`.
    pub fn new(root_dir: PathBuf) -> Self {
        let index = load_disk_index(&root_dir).unwrap_or_default();
        let store = Self {
            root_dir,
            disk_index: Arc::new(RwLock::new(index)),
            ram_files: Arc::new(RwLock::new(BTreeMap::new())),
            pull_cursors: Arc::new(RwLock::new(HashMap::new())),
            push_cursors: Arc::new(RwLock::new(HashMap::new())),
        };
        let _ = store.refresh_disk();
        store
    }

    /// Resolve effective root directory from config, `SSH_MESH_FILES_DIR`, or `<base_dir>/files`.
    pub fn new_in_base(cfg: &FilesConfig, base_dir: &Path) -> Self {
        let root_dir = cfg
            .root_dir
            .clone()
            .or_else(|| {
                std::env::var(ENV_FILES_DIR)
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| base_dir.join("files"));
        Self::new(root_dir)
    }

    /// Root directory for namespace 0 (`disk`) files.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Reconcile the in-memory metadata index with real files under `root_dir`, automatically
    /// detecting files added, modified, or deleted directly on disk by same-UID local services
    /// (such as `lmesh`).
    pub fn refresh_disk(&self) -> Result<usize, FileError> {
        if !self.root_dir.is_dir() {
            let mut idx = self.disk_index.write().expect("disk_index write lock");
            let removed = idx.entries.len();
            idx.entries.clear();
            return Ok(removed);
        }

        let mut on_disk: BTreeMap<String, (PathBuf, u64, u128)> = BTreeMap::new();
        collect_disk_files(&self.root_dir, &self.root_dir, &mut on_disk)
            .map_err(|e| FileError::io(e.to_string()))?;

        let mut idx = self.disk_index.write().expect("disk_index write lock");
        let mut changed = 0usize;

        // Prune deleted entries.
        let before = idx.entries.len();
        idx.entries.retain(|name, _| on_disk.contains_key(name));
        changed += before.saturating_sub(idx.entries.len());

        // Add or update changed files.
        for (name, (path, len, mtime_ns)) in on_disk {
            let unchanged = idx
                .entries
                .get(&name)
                .is_some_and(|e| e.stamp_len == len && e.stamp_mtime_ns == mtime_ns);
            if unchanged {
                continue;
            }
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let sha = sha256_hex(&bytes);
            let mtime_ms = u64::try_from(mtime_ns / 1_000_000)
                .ok()
                .filter(|&t| t > 0)
                .unwrap_or_else(epoch_ms);
            let (version, kind, cache, origin) = match idx.entries.get(&name) {
                Some(prev) => {
                    let next_ver = if prev.meta.sha256.as_deref() == Some(sha.as_str()) {
                        prev.meta.version.max(1)
                    } else {
                        prev.meta.version.saturating_add(1).max(1)
                    };
                    (next_ver, prev.meta.kind, prev.meta.cache, prev.meta.origin.clone())
                }
                None => (1, 1, false, infer_origin_from_path(&name)),
            };
            let meta = FileMeta {
                name: name.clone(),
                version,
                size: bytes.len() as u64,
                kind,
                cache,
                mtime_ms,
                sha256: Some(sha),
                origin,
            };
            idx.entries.insert(
                name,
                DiskMetaEntry {
                    meta,
                    stamp_len: len,
                    stamp_mtime_ns: mtime_ns,
                },
            );
            changed += 1;
        }

        if changed > 0 {
            let _ = save_disk_index(&self.root_dir, &idx);
        }
        Ok(changed)
    }

    /// Inspect metadata for one file (`files.stat`).
    pub fn stat(&self, namespace: u8, name: &str) -> Result<FileMeta, FileError> {
        let name = validate_file_name(name)?;
        match namespace {
            NS_DISK => {
                self.refresh_disk()?;
                self.disk_index
                    .read()
                    .expect("disk_index read lock")
                    .entries
                    .get(&name)
                    .map(|e| e.meta.clone())
                    .ok_or_else(|| FileError::not_found(&name))
            }
            NS_RAM => self
                .ram_files
                .read()
                .expect("ram_files read lock")
                .get(&name)
                .map(|f| f.meta.clone())
                .ok_or_else(|| FileError::not_found(&name)),
            other => Err(FileError::invalid(format!("unsupported namespace {other}"))),
        }
    }

    /// Read a file (or byte range) with optional expected version check (`files.get` / `files.read`).
    pub fn get(
        &self,
        namespace: u8,
        name: &str,
        expect: Option<u32>,
        offset: u64,
        max_len: Option<usize>,
    ) -> Result<FileReadResult, FileError> {
        let name = validate_file_name(name)?;
        let (meta, full_data) = match namespace {
            NS_DISK => {
                self.refresh_disk()?;
                let meta = self
                    .disk_index
                    .read()
                    .expect("disk_index read lock")
                    .entries
                    .get(&name)
                    .map(|e| e.meta.clone())
                    .ok_or_else(|| FileError::not_found(&name))?;
                if let Some(exp) = expect
                    && meta.version != exp
                {
                    return Err(FileError::version(format!(
                        "expected version {exp}, current is {}",
                        meta.version
                    )));
                }
                let path = self.root_dir.join(&name);
                let data = std::fs::read(&path).map_err(|_| FileError::not_found(&name))?;
                (meta, data)
            }
            NS_RAM => {
                let guard = self.ram_files.read().expect("ram_files read lock");
                let file = guard.get(&name).ok_or_else(|| FileError::not_found(&name))?;
                if let Some(exp) = expect
                    && file.meta.version != exp
                {
                    return Err(FileError::version(format!(
                        "expected version {exp}, current is {}",
                        file.meta.version
                    )));
                }
                (file.meta.clone(), file.data.clone())
            }
            other => return Err(FileError::invalid(format!("unsupported namespace {other}"))),
        };

        let clamped_offset = (offset as usize).min(full_data.len());
        let slice = &full_data[clamped_offset..];
        let take = max_len.map_or(slice.len(), |limit| limit.min(slice.len()));
        Ok(FileReadResult {
            meta,
            offset: clamped_offset as u64,
            data: slice[..take].to_vec(),
        })
    }

    /// Atomically write/replace a file (`files.put` / `files.write`), honoring `mod_flash`
    /// `expect` and strictly increasing `version` semantics.
    pub fn put(
        &self,
        namespace: u8,
        name: &str,
        data: &[u8],
        opts: PutOptions,
    ) -> Result<FileMeta, FileError> {
        let name = validate_file_name(name)?;
        let kind = opts.kind.unwrap_or(1);
        if !(1..=3).contains(&kind) {
            return Err(FileError::invalid(format!("invalid file kind {kind} (expected 1..=3)")));
        }
        let cache = opts.cache.unwrap_or(namespace == NS_RAM);
        let sha = sha256_hex(data);
        let now = opts.mtime_ms.filter(|&t| t > 0).unwrap_or_else(epoch_ms);

        match namespace {
            NS_DISK => {
                self.refresh_disk()?;
                let mut idx = self.disk_index.write().expect("disk_index write lock");
                let current_ver = idx.entries.get(&name).map(|e| e.meta.version);
                let next_ver = check_and_next_version(current_ver, opts.expect, opts.version)?;

                let final_path = self.root_dir.join(&name);
                if let Some(parent) = final_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| FileError::io(e.to_string()))?;
                }
                let tmp_name = format!(
                    ".{}.tmp.{}",
                    final_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file"),
                    epoch_ns()
                );
                let tmp_path = final_path
                    .parent()
                    .unwrap_or(&self.root_dir)
                    .join(tmp_name);
                std::fs::write(&tmp_path, data).map_err(|e| FileError::io(e.to_string()))?;
                std::fs::rename(&tmp_path, &final_path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    FileError::io(e.to_string())
                })?;

                let (stamp_len, stamp_mtime_ns) = std::fs::metadata(&final_path)
                    .map(|m| file_stamp(&m))
                    .unwrap_or((data.len() as u64, u128::from(now) * 1_000_000));
                let meta = FileMeta {
                    name: name.clone(),
                    version: next_ver,
                    size: data.len() as u64,
                    kind,
                    cache,
                    mtime_ms: now,
                    sha256: Some(sha),
                    origin: opts.origin,
                };
                idx.entries.insert(
                    name,
                    DiskMetaEntry {
                        meta: meta.clone(),
                        stamp_len,
                        stamp_mtime_ns,
                    },
                );
                let _ = save_disk_index(&self.root_dir, &idx);
                Ok(meta)
            }
            NS_RAM => {
                let mut guard = self.ram_files.write().expect("ram_files write lock");
                let current_ver = guard.get(&name).map(|f| f.meta.version);
                let next_ver = check_and_next_version(current_ver, opts.expect, opts.version)?;
                let meta = FileMeta {
                    name: name.clone(),
                    version: next_ver,
                    size: data.len() as u64,
                    kind,
                    cache,
                    mtime_ms: now,
                    sha256: Some(sha),
                    origin: opts.origin,
                };
                guard.insert(
                    name,
                    RamFile {
                        meta: meta.clone(),
                        data: data.to_vec(),
                    },
                );
                Ok(meta)
            }
            other => Err(FileError::invalid(format!("unsupported namespace {other}"))),
        }
    }

    /// Remove a file (`files.remove`), honoring optional `expect` version check.
    pub fn remove(
        &self,
        namespace: u8,
        name: &str,
        expect: Option<u32>,
    ) -> Result<(), FileError> {
        let name = validate_file_name(name)?;
        match namespace {
            NS_DISK => {
                self.refresh_disk()?;
                let mut idx = self.disk_index.write().expect("disk_index write lock");
                let Some(existing) = idx.entries.get(&name) else {
                    return Err(FileError::not_found(&name));
                };
                if let Some(exp) = expect
                    && existing.meta.version != exp
                {
                    return Err(FileError::version(format!(
                        "expected version {exp}, current is {}",
                        existing.meta.version
                    )));
                }
                let path = self.root_dir.join(&name);
                if path.exists() {
                    std::fs::remove_file(&path).map_err(|e| FileError::io(e.to_string()))?;
                }
                idx.entries.remove(&name);
                let _ = save_disk_index(&self.root_dir, &idx);
                Ok(())
            }
            NS_RAM => {
                let mut guard = self.ram_files.write().expect("ram_files write lock");
                let Some(existing) = guard.get(&name) else {
                    return Err(FileError::not_found(&name));
                };
                if let Some(exp) = expect
                    && existing.meta.version != exp
                {
                    return Err(FileError::version(format!(
                        "expected version {exp}, current is {}",
                        existing.meta.version
                    )));
                }
                guard.remove(&name);
                Ok(())
            }
            other => Err(FileError::invalid(format!("unsupported namespace {other}"))),
        }
    }

    /// Page through sorted file entries (`files.list`), with optional `prefix`, `after`, `max`,
    /// `since_ms`, and `exclude_origin` filters.
    pub fn list(
        &self,
        namespace: u8,
        prefix: Option<&str>,
        after: Option<&str>,
        max: usize,
        since_ms: Option<u64>,
        exclude_origin: Option<&str>,
    ) -> Result<FileListPage, FileError> {
        let max = max.clamp(1, MAX_LIST_PAGE);
        let prefix = prefix.map(str::trim).filter(|s| !s.is_empty());
        let after = after.map(str::trim).filter(|s| !s.is_empty());

        let all_metas: Vec<FileMeta> = match namespace {
            NS_DISK => {
                self.refresh_disk()?;
                self.disk_index
                    .read()
                    .expect("disk_index read lock")
                    .entries
                    .values()
                    .map(|e| e.meta.clone())
                    .collect()
            }
            NS_RAM => self
                .ram_files
                .read()
                .expect("ram_files read lock")
                .values()
                .map(|f| f.meta.clone())
                .collect(),
            other => return Err(FileError::invalid(format!("unsupported namespace {other}"))),
        };

        let mut filtered: Vec<FileMeta> = all_metas
            .into_iter()
            .filter(|m| prefix.is_none_or(|p| m.name.starts_with(p)))
            .filter(|m| after.is_none_or(|a| m.name.as_str() > a))
            .filter(|m| since_ms.is_none_or(|since| m.mtime_ms >= since))
            .filter(|m| {
                exclude_origin.is_none_or(|ex| {
                    m.origin
                        .as_deref()
                        .is_none_or(|o| !o.eq_ignore_ascii_case(ex))
                })
            })
            .collect();
        filtered.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));

        let more = filtered.len() > max;
        filtered.truncate(max);
        let max_mtime = filtered.iter().map(|m| m.mtime_ms).max();
        let cursor_ms = max_mtime
            .map(|m| m.saturating_add(1))
            .or(since_ms)
            .unwrap_or(0);
        Ok(FileListPage {
            entries: filtered,
            more,
            cursor_ms,
        })
    }

    fn cursor_key(server: &str, namespace: u8, prefix: Option<&str>) -> String {
        format!("{server}|{namespace}|{}", prefix.unwrap_or(""))
    }

    fn pull_cursor(&self, server: &str, namespace: u8, prefix: Option<&str>) -> Option<u64> {
        let key = Self::cursor_key(server, namespace, prefix);
        self.pull_cursors
            .read()
            .expect("files pull_cursors read lock")
            .get(&key)
            .copied()
    }

    fn set_pull_cursor(&self, server: &str, namespace: u8, prefix: Option<&str>, cursor_ms: u64) {
        let key = Self::cursor_key(server, namespace, prefix);
        self.pull_cursors
            .write()
            .expect("files pull_cursors write lock")
            .insert(key, cursor_ms);
    }

    fn push_cursor(&self, server: &str, namespace: u8, prefix: Option<&str>) -> Option<u64> {
        let key = Self::cursor_key(server, namespace, prefix);
        self.push_cursors
            .read()
            .expect("files push_cursors read lock")
            .get(&key)
            .copied()
    }

    fn set_push_cursor(&self, server: &str, namespace: u8, prefix: Option<&str>, cursor_ms: u64) {
        let key = Self::cursor_key(server, namespace, prefix);
        self.push_cursors
            .write()
            .expect("files push_cursors write lock")
            .insert(key, cursor_ms);
    }
}

/// Synchronize files (optionally scoped by `prefix` and `namespace`) between this `ssh-mesh`
/// node and one or more remote `files` servers (`pull`, `push`, or `both`), using `sha256`,
/// `version`, `mtime_ms`, and split-horizon `origin` cursors.
pub async fn run_files_sync(node: &crate::MeshNode, req: FilesSyncRequest) -> FilesSyncReport {
    let _ = node.files.refresh_disk();
    let local_origin = node
        .peers
        .identity()
        .local_device_id()
        .map(str::to_owned)
        .unwrap_or_else(|| "ssh-mesh".to_owned());

    let mut total_pulled = 0usize;
    let mut total_pushed = 0usize;
    let mut total_skipped = 0usize;
    let mut reports = Vec::with_capacity(req.servers.len());

    for server in &req.servers {
        let mut pulled = 0usize;
        let mut pushed = 0usize;
        let mut skipped = 0usize;
        let mut errors = Vec::new();

        let prefix = req.prefix.as_deref();

        if matches!(req.direction, SyncDirection::Pull | SyncDirection::Both) {
            let pull_since = req
                .since_ms
                .or_else(|| node.files.pull_cursor(server, req.namespace, prefix));
            match pull_from_server(
                node,
                server,
                req.namespace,
                prefix,
                pull_since,
                &local_origin,
            )
            .await
            {
                Ok((p, s, cursor)) => {
                    pulled = p;
                    skipped += s;
                    total_pulled += p;
                    total_skipped += s;
                    node.files
                        .set_pull_cursor(server, req.namespace, prefix, cursor);
                }
                Err(err) => errors.push(format!("pull: {err:#}")),
            }
        }

        if matches!(req.direction, SyncDirection::Push | SyncDirection::Both) {
            let push_since = req
                .since_ms
                .or_else(|| node.files.push_cursor(server, req.namespace, prefix));
            match push_to_server(
                node,
                server,
                req.namespace,
                prefix,
                push_since,
                &local_origin,
            )
            .await
            {
                Ok((p, s, cursor)) => {
                    pushed = p;
                    skipped += s;
                    total_pushed += p;
                    total_skipped += s;
                    node.files
                        .set_push_cursor(server, req.namespace, prefix, cursor);
                }
                Err(err) => errors.push(format!("push: {err:#}")),
            }
        }

        reports.push(FilesSyncServerReport {
            server: server.clone(),
            status: if errors.is_empty() { "ok" } else { "error" }.into(),
            pulled,
            pushed,
            skipped,
            pull_cursor_ms: node.files.pull_cursor(server, req.namespace, prefix),
            push_cursor_ms: node.files.push_cursor(server, req.namespace, prefix),
            error: (!errors.is_empty()).then(|| errors.join("; ")),
        });
    }

    // Refresh discovery view if discovery files may have changed.
    let _ = node.discovery.reload_from_disk();

    FilesSyncReport {
        direction: req.direction,
        namespace: req.namespace,
        prefix: req.prefix,
        pulled: total_pulled,
        pushed: total_pushed,
        skipped: total_skipped,
        servers: reports,
    }
}

async fn call_files_rpc(
    node: &crate::MeshNode,
    server: &str,
    record: &TaggedRecord,
) -> Result<TaggedRecord> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream =
            crate::gateway::open_egress_stream_for_discovery(node, server, record).await?;
        mesh::rpc::call_stream(
            &mut stream,
            record,
            None,
            &mesh::rpc::RpcEncoding::TaggedCbor,
        )
        .await?
        .context("files server closed stream without response")
    })
    .await
    .map_err(|_| anyhow::anyhow!("files RPC to {server:?} timed out"))?
}

async fn list_remote_files(
    node: &crate::MeshNode,
    server: &str,
    namespace: u8,
    prefix: Option<&str>,
    since_ms: Option<u64>,
    exclude_origin: Option<&str>,
) -> Result<(Vec<FileMeta>, u64)> {
    let mut after: Option<String> = None;
    let mut all = Vec::new();
    let mut cursor = since_ms.unwrap_or(0);
    let mut seen_names = HashSet::new();

    loop {
        let mut env = BTreeMap::new();
        env.insert(NameOrTag::Name("max".into()), json!(DEFAULT_LIST_MAX));
        if namespace != 0 {
            env.insert(NameOrTag::Name("namespace".into()), json!(namespace));
        }
        if let Some(p) = prefix {
            env.insert(NameOrTag::Name("prefix".into()), json!(p));
        }
        if let Some(a) = &after {
            env.insert(NameOrTag::Name("after".into()), json!(a));
        }
        if let Some(s) = since_ms {
            env.insert(NameOrTag::Name("since_ms".into()), json!(s));
        }
        if let Some(ex) = exclude_origin {
            env.insert(NameOrTag::Name("exclude_origin".into()), json!(ex));
        }
        let req = TaggedRecord {
            component: NameOrTag::Name("files".into()),
            method: NameOrTag::Name("list".into()),
            id: Some(json!(1)),
            env,
            ..Default::default()
        };
        let reply = call_files_rpc(node, server, &req).await?;
        if let Some(err) = reply.error {
            bail!("remote files.list failed: {err}");
        }
        let result = reply.result.context("remote files.list missing result")?;
        if let Some(c) = result.get("cursor_ms").and_then(Value::as_u64) {
            cursor = cursor.max(c);
        }
        let entries = result
            .get("entries")
            .or_else(|| result.get("1"))
            .and_then(Value::as_array)
            .context("remote files.list missing entries array")?;
        let mut last_name: Option<String> = None;
        for entry in entries {
            let Some(meta) = parse_remote_file_meta(entry) else {
                continue;
            };
            if !seen_names.insert(meta.name.clone()) {
                continue;
            }
            cursor = cursor.max(meta.mtime_ms.saturating_add(1));
            last_name = Some(meta.name.clone());
            all.push(meta);
        }
        let more = result
            .get("more")
            .or_else(|| result.get("2"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !more || last_name.is_none() {
            break;
        }
        after = last_name;
    }

    Ok((all, cursor))
}

async fn pull_from_server(
    node: &crate::MeshNode,
    server: &str,
    namespace: u8,
    prefix: Option<&str>,
    since_ms: Option<u64>,
    local_origin: &str,
) -> Result<(usize, usize, u64)> {
    let (remote_entries, cursor) = list_remote_files(
        node,
        server,
        namespace,
        prefix,
        since_ms,
        Some(local_origin),
    )
    .await?;

    let mut pulled = 0usize;
    let mut skipped = 0usize;

    for remote in remote_entries {
        if let Ok(local) = node.files.stat(namespace, &remote.name) {
            if local.sha256.is_some() && local.sha256 == remote.sha256 {
                skipped += 1;
                continue;
            }
            if remote.sha256.is_none()
                && local.version >= remote.version
                && local.size == remote.size
            {
                skipped += 1;
                continue;
            }
            if local.mtime_ms > remote.mtime_ms && local.version >= remote.version {
                skipped += 1;
                continue;
            }
        }

        let data = fetch_remote_file(node, server, namespace, &remote).await?;
        let target_ver = node
            .files
            .stat(namespace, &remote.name)
            .ok()
            .map(|local| local.version.max(remote.version).saturating_add(1))
            .unwrap_or_else(|| remote.version.max(1));
        node.files
            .put(
                namespace,
                &remote.name,
                &data,
                PutOptions {
                    kind: Some(remote.kind),
                    cache: Some(remote.cache),
                    expect: None,
                    version: Some(target_ver),
                    origin: Some(server.to_owned()),
                    mtime_ms: Some(remote.mtime_ms.max(1)),
                },
            )
            .map_err(|e| anyhow::anyhow!("store pulled file {}: {e}", remote.name))?;
        pulled += 1;
    }

    Ok((pulled, skipped, cursor))
}

async fn fetch_remote_file(
    node: &crate::MeshNode,
    server: &str,
    namespace: u8,
    remote: &FileMeta,
) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(remote.size as usize);
    let mut offset = 0u64;
    loop {
        let mut env = BTreeMap::new();
        env.insert(NameOrTag::Name("name".into()), json!(remote.name));
        env.insert(NameOrTag::Name("offset".into()), json!(offset));
        env.insert(
            NameOrTag::Name("len".into()),
            json!(DEFAULT_HOST_INLINE_MAX as u64),
        );
        if namespace != 0 {
            env.insert(NameOrTag::Name("namespace".into()), json!(namespace));
        }
        let req = TaggedRecord {
            component: NameOrTag::Name("files".into()),
            method: NameOrTag::Name("get".into()),
            id: Some(json!(1)),
            env,
            ..Default::default()
        };
        let reply = call_files_rpc(node, server, &req).await?;
        if let Some(err) = reply.error {
            bail!("remote files.get {} failed: {err}", remote.name);
        }
        let result = reply.result.context("remote files.get missing result")?;
        let chunk = result
            .get("data")
            .or_else(|| result.get("13"))
            .and_then(decode_bytes_value)
            .unwrap_or_default();
        let total = result
            .get("total_size")
            .or_else(|| result.get("2"))
            .and_then(Value::as_u64)
            .unwrap_or(remote.size);
        let chunk_len = chunk.len() as u64;
        data.extend_from_slice(&chunk);
        offset = offset.saturating_add(chunk_len);
        if chunk_len == 0 || offset >= total {
            break;
        }
    }
    Ok(data)
}

async fn push_to_server(
    node: &crate::MeshNode,
    server: &str,
    namespace: u8,
    prefix: Option<&str>,
    since_ms: Option<u64>,
    local_origin: &str,
) -> Result<(usize, usize, u64)> {
    // Collect all matching local entries updated since `since_ms`, excluding entries whose
    // origin is `server` itself (split-horizon).
    let mut local_entries = Vec::new();
    let mut after: Option<String> = None;
    let mut max_mtime = since_ms.unwrap_or(0);
    loop {
        let page = node
            .files
            .list(
                namespace,
                prefix,
                after.as_deref(),
                MAX_LIST_PAGE,
                since_ms,
                Some(server),
            )
            .map_err(|e| anyhow::anyhow!("list local files: {e}"))?;
        let last = page.entries.last().map(|m| m.name.clone());
        for m in page.entries {
            max_mtime = max_mtime.max(m.mtime_ms);
            local_entries.push(m);
        }
        if !page.more || last.is_none() {
            break;
        }
        after = last;
    }

    if local_entries.is_empty() {
        return Ok((0, 0, since_ms.unwrap_or_else(epoch_ms)));
    }

    // Build remote index so we skip identical files (matching sha256) without transferring bytes.
    let remote_map: HashMap<String, FileMeta> = list_remote_files(
        node,
        server,
        namespace,
        prefix,
        None,
        None,
    )
    .await
    .map(|(rows, _)| rows.into_iter().map(|m| (m.name.clone(), m)).collect())
    .unwrap_or_default();

    let mut pushed = 0usize;
    let mut skipped = 0usize;

    for entry in local_entries {
        if let Some(remote) = remote_map.get(&entry.name) {
            if entry.sha256.is_some() && entry.sha256 == remote.sha256 {
                skipped += 1;
                continue;
            }
            if remote.mtime_ms > entry.mtime_ms && remote.version >= entry.version {
                skipped += 1;
                continue;
            }
        }

        let read = node
            .files
            .get(namespace, &entry.name, None, 0, None)
            .map_err(|e| anyhow::anyhow!("read local file {}: {e}", entry.name))?;
        let remote_ver = remote_map
            .get(&entry.name)
            .map(|r| r.version.max(entry.version).saturating_add(1));

        let mut env = BTreeMap::new();
        env.insert(NameOrTag::Name("name".into()), json!(entry.name));
        env.insert(NameOrTag::Name("kind".into()), json!(entry.kind));
        env.insert(NameOrTag::Name("cache".into()), json!(entry.cache));
        env.insert(
            NameOrTag::Name("data".into()),
            json!(format!("hex:{}", hex_encode(&read.data))),
        );
        env.insert(NameOrTag::Name("origin".into()), json!(local_origin));
        env.insert(NameOrTag::Name("mtime_ms".into()), json!(entry.mtime_ms));
        if let Some(ver) = remote_ver {
            env.insert(NameOrTag::Name("version".into()), json!(ver));
        }
        if namespace != 0 {
            env.insert(NameOrTag::Name("namespace".into()), json!(namespace));
        }

        let req = TaggedRecord {
            component: NameOrTag::Name("files".into()),
            method: NameOrTag::Name("put".into()),
            id: Some(json!(1)),
            env,
            ..Default::default()
        };
        let reply = call_files_rpc(node, server, &req).await?;
        if let Some(err) = reply.error {
            bail!("remote files.put {} failed: {err}", entry.name);
        }
        pushed += 1;
    }

    let cursor = max_mtime.saturating_add(1).max(epoch_ms());
    Ok((pushed, skipped, cursor))
}

fn parse_remote_file_meta(val: &Value) -> Option<FileMeta> {
    let obj = val.as_object()?;
    let name = obj
        .get("name")
        .or_else(|| obj.get("1"))
        .and_then(|v| {
            v.as_str().map(|s| {
                if let Some(hex) = s.strip_prefix("hex:") {
                    hex_decode(hex)
                        .and_then(|b| String::from_utf8(b).ok())
                        .map(|t| t.trim_end_matches('\0').to_owned())
                        .unwrap_or_else(|| s.to_owned())
                } else {
                    s.to_owned()
                }
            })
        })?;
    let version = obj
        .get("version")
        .or_else(|| obj.get("2"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let size = obj
        .get("size")
        .or_else(|| obj.get("3"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let kind = obj
        .get("kind")
        .or_else(|| obj.get("4"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);
    let cache = obj
        .get("cache")
        .or_else(|| obj.get("5"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mtime_ms = obj
        .get("mtime_ms")
        .or_else(|| obj.get("6"))
        .or_else(|| obj.get("17"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let sha256 = obj
        .get("sha256")
        .or_else(|| obj.get("7"))
        .or_else(|| obj.get("18"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let origin = obj
        .get("origin")
        .or_else(|| obj.get("8"))
        .or_else(|| obj.get("19"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Some(FileMeta {
        name,
        version,
        size,
        kind,
        cache,
        mtime_ms,
        sha256,
        origin,
    })
}

fn check_and_next_version(
    current: Option<u32>,
    expect: Option<u32>,
    supplied: Option<u32>,
) -> Result<u32, FileError> {
    if let Some(exp) = expect {
        if exp == 0 {
            if let Some(cur) = current {
                return Err(FileError::version(format!(
                    "expected file to be absent, current version is {cur}"
                )));
            }
        } else if current != Some(exp) {
            return Err(FileError::version(format!(
                "expected version {exp}, current is {:?}",
                current
            )));
        }
    }
    let cur = current.unwrap_or(0);
    match supplied {
        Some(ver) => {
            if ver == 0 || ver <= cur {
                return Err(FileError::version(format!(
                    "supplied version {ver} must be greater than current version {cur}"
                )));
            }
            Ok(ver)
        }
        None => Ok(cur.saturating_add(1).max(1)),
    }
}

/// Validate a relative file name/path: rejects empty, absolute, `..`, NUL, or hidden metadata names.
pub fn validate_file_name(raw: &str) -> Result<String, FileError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(FileError::invalid("file name must not be empty"));
    }
    if trimmed.contains('\0') || trimmed.starts_with('/') || trimmed.ends_with('/') {
        return Err(FileError::invalid(format!("invalid file name {trimmed:?}")));
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| FileError::invalid("non-UTF-8 file name"))?;
                if s.is_empty() || s.starts_with('.') {
                    return Err(FileError::invalid(format!(
                        "hidden or empty path component in {trimmed:?}"
                    )));
                }
                parts.push(s);
            }
            _ => {
                return Err(FileError::invalid(format!(
                    "unsafe path component in {trimmed:?}"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(FileError::invalid("file name must not be empty"));
    }
    Ok(parts.join("/"))
}

fn infer_origin_from_path(name: &str) -> Option<String> {
    // e.g. `discovery/lmesh/<id>.json` -> writer `lmesh`
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() >= 3 && parts[0] == "discovery" {
        return Some(parts[1].to_owned());
    }
    None
}

fn collect_disk_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, (PathBuf, u64, u128)>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if fname.starts_with('.') {
            continue;
        }
        let meta = entry.metadata()?;
        if meta.is_dir() {
            collect_disk_files(root, &path, out)?;
        } else if meta.is_file() {
            let Ok(rel) = path.strip_prefix(root) else {
                continue;
            };
            let Some(rel_str) = rel.to_str() else {
                continue;
            };
            let normalized = rel_str.replace('\\', "/");
            let (len, mtime_ns) = file_stamp(&meta);
            out.insert(normalized, (path, len, mtime_ns));
        }
    }
    Ok(())
}

fn load_disk_index(root: &Path) -> Result<DiskMetaIndex> {
    let path = root.join(".meta.json");
    if !path.is_file() {
        return Ok(DiskMetaIndex::default());
    }
    let text = std::fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&text)?)
}

fn save_disk_index(root: &Path, index: &DiskMetaIndex) -> Result<()> {
    std::fs::create_dir_all(root)?;
    let tmp = root.join(format!(".meta.json.tmp.{}", epoch_ns()));
    let final_path = root.join(".meta.json");
    std::fs::write(&tmp, serde_json::to_vec_pretty(index)?)?;
    if let Err(err) = std::fs::rename(&tmp, &final_path) {
        let _ = std::fs::remove_file(&tmp);
        debug!(error = %err, "failed saving files metadata index");
        return Err(err.into());
    }
    Ok(())
}

fn file_stamp(meta: &std::fs::Metadata) -> (u64, u128) {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    (meta.len(), mtime_ns)
}

fn sha256_hex(data: &[u8]) -> String {
    hex_encode(sha256_digest(&SHA256, data).as_ref())
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn epoch_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

pub(crate) fn decode_bytes_value(val: &Value) -> Option<Vec<u8>> {
    if let Some(s) = val.as_str() {
        if let Some(hex) = s.strip_prefix("hex:") {
            return hex_decode(hex);
        }
        if let Some(b64) = s.strip_prefix("base64:") {
            return decode_base64_std(b64);
        }
        return Some(s.as_bytes().to_vec());
    }
    if let Some(arr) = val.as_array() {
        return arr
            .iter()
            .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect();
    }
    None
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let clean = text.trim();
    if !clean.len().is_multiple_of(2) || !clean.is_ascii() {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

fn decode_base64_std(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_supports_versions_expect_ram_ns_and_direct_disk_writes() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path().join("files"));

        // Put with expect=0 (must be absent) -> version 1.
        let m1 = store
            .put(
                NS_DISK,
                "cfg_ep",
                b"\x01\x00\x00\x00",
                PutOptions {
                    expect: Some(0),
                    kind: Some(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(m1.version, 1);
        assert_eq!(m1.size, 4);
        assert!(m1.sha256.is_some());

        // Duplicate expect=0 or non-increasing version is rejected with ERR_VERSION (-21).
        let err = store
            .put(
                NS_DISK,
                "cfg_ep",
                b"x",
                PutOptions {
                    expect: Some(0),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err.code, ERR_VERSION);
        let err2 = store
            .put(
                NS_DISK,
                "cfg_ep",
                b"x",
                PutOptions {
                    version: Some(1),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err2.code, ERR_VERSION);

        // Explicit higher version succeeds.
        let m2 = store
            .put(
                NS_DISK,
                "cfg_ep",
                b"\x02\x00\x00\x00",
                PutOptions {
                    expect: Some(1),
                    version: Some(5),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(m2.version, 5);

        // Direct same-UID file drop (like `lmesh`) is discovered & versioned automatically.
        let lmesh_dir = store.root_dir().join("discovery/lmesh");
        std::fs::create_dir_all(&lmesh_dir).unwrap();
        let peer_file = lmesh_dir.join("0102030405060708.json");
        std::fs::write(&peer_file, b"{\"name\":\"lora1\"}").unwrap();

        let page = store
            .list(NS_DISK, Some("discovery/"), None, 16, None, None)
            .unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].name, "discovery/lmesh/0102030405060708.json");
        assert_eq!(page.entries[0].version, 1);
        assert_eq!(page.entries[0].origin.as_deref(), Some("lmesh"));

        // Modifying the file directly on disk bumps its version automatically.
        std::fs::write(&peer_file, b"{\"name\":\"lora1\",\"rssi\":-40}").unwrap();
        let st = store
            .stat(NS_DISK, "discovery/lmesh/0102030405060708.json")
            .unwrap();
        assert_eq!(st.version, 2);

        // RAM namespace (1) stays isolated from disk namespace (0).
        let ram = store
            .put(NS_RAM, "tmp", b"hello", PutOptions::default())
            .unwrap();
        assert!(ram.cache);
        assert_eq!(store.get(NS_RAM, "tmp", None, 2, Some(2)).unwrap().data, b"ll");
        assert!(store.stat(NS_DISK, "tmp").is_err());

        // Path traversal is rejected.
        assert!(validate_file_name("../etc/passwd").is_err());
        assert!(validate_file_name(".meta.json").is_err());
    }
}
