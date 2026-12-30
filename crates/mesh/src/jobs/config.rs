use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::fs;
use tracing::warn;

// Re-export the shared scheduling configuration types from the base mesh config.
pub use crate::config::{
    BackoffConfig, BackoffPolicy, ConstraintConfig, JobOwner, NetworkType, ScheduleConfig,
    validate_service_name,
};

/// Canonical job activation specification shared by declarative
/// `<config_dir>/jobs/<name>.toml` files and `mesh-init.schedule_job`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JobSpec {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compartment: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    #[serde(default, alias = "Schedule", skip_serializing_if = "Option::is_none")]
    pub schedule: Option<ScheduleConfig>,
    #[serde(default, alias = "Constraints", skip_serializing_if = "Option::is_none")]
    pub constraints: Option<ConstraintConfig>,
    #[serde(default, alias = "Backoff")]
    pub backoff: BackoffConfig,
    #[serde(default)]
    pub save_result: bool,
    #[serde(default)]
    pub priority: u32,
}

/// Supervisor-persisted runtime job record written under `MESH_INIT_JOBS_DIR`.
///
/// Stores only supervisor-recorded `owner` credentials and the constrained
/// `JobSpec`; never stores service definitions, environment overrides, mounts,
/// or capabilities.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedJob {
    pub owner: JobOwner,
    pub spec: JobSpec,
}

/// In-memory scheduler entry binding a `JobSpec` to its queue key, optional
/// supervisor-recorded owner, and persistence behavior.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobConfig {
    pub key: String,
    pub spec: JobSpec,
    pub owner: Option<JobOwner>,
    pub persist: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkItem {
    pub id: String,
    #[serde(default)]
    pub data: HashMap<String, String>,
    #[serde(default)]
    pub enqueued_at: String, // RFC3339
    #[serde(default)]
    pub delivery_count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkResult {
    #[serde(default)]
    pub data: HashMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_blob")]
    pub blob: Vec<u8>,
}

fn deserialize_blob<'de, D>(deserializer: D) -> std::result::Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BlobRepr {
        Bytes(Vec<u8>),
        Text(String),
    }

    match BlobRepr::deserialize(deserializer)? {
        BlobRepr::Bytes(bytes) => Ok(bytes),
        BlobRepr::Text(text) => {
            if let Some(hex) = text.strip_prefix("hex:") {
                decode_hex(hex).map_err(serde::de::Error::custom)
            } else if let Some(b64) = text.strip_prefix("base64:") {
                fval_convert::b64_decode(b64)
                    .map_err(|_| serde::de::Error::custom("invalid base64 blob"))
            } else {
                Ok(text.into_bytes())
            }
        }
    }
}

fn decode_hex(input: &str) -> Result<Vec<u8>> {
    ensure!(input.len() % 2 == 0, "hex blob has odd length");
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).context("invalid hex digit")?;
        let lo = hex_nibble(pair[1]).context("invalid hex digit")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_optional_string(value: &mut Option<String>) {
    if let Some(text) = value.as_ref() {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            *value = None;
        } else if trimmed.len() != text.len() {
            *value = Some(trimmed.to_owned());
        }
    }
}

#[derive(Deserialize)]
struct LegacyDeclarativeJobFile {
    #[serde(default, rename = "Schedule", alias = "schedule")]
    schedule: Option<ScheduleConfig>,
    #[serde(default, rename = "Constraints", alias = "constraints")]
    constraints: Option<ConstraintConfig>,
    #[serde(default, rename = "Backoff", alias = "backoff")]
    backoff: BackoffConfig,
    #[serde(default, rename = "MeshSaveResult", alias = "save_result")]
    save_result: bool,
}

#[derive(Deserialize)]
struct LegacyPersistedService {
    #[serde(rename = "ExecStart")]
    exec_start: String,
}

#[derive(Deserialize)]
struct LegacyPersistedJobFile {
    #[serde(rename = "JobOwner")]
    owner: JobOwner,
    #[serde(rename = "Service")]
    service: LegacyPersistedService,
    #[serde(default, rename = "Schedule")]
    schedule: Option<ScheduleConfig>,
    #[serde(default, rename = "Constraints")]
    constraints: Option<ConstraintConfig>,
    #[serde(default, rename = "Backoff")]
    backoff: BackoffConfig,
    #[serde(default, rename = "MeshSaveResult")]
    save_result: bool,
}

impl JobSpec {
    /// Normalize empty optional strings to `None`.
    pub fn normalize(&mut self) {
        normalize_optional_string(&mut self.service);
        normalize_optional_string(&mut self.compartment);
    }

    /// Parse a declarative `<config_dir>/jobs/<stem>.toml` job definition.
    ///
    /// Rejects supervisor ownership tables (`[owner]`, `[JobOwner]`) and
    /// runtime-only execution fields (`argv`, `compartment`). Accepts legacy
    /// `[Service]` + `[Schedule]` declarative files while ignoring `[Service]`.
    pub fn parse_declarative_toml(content: &str, stem: &str) -> Result<Self> {
        let raw: toml::Value =
            toml::from_str(content).context("failed to parse declarative job TOML")?;
        let table = raw
            .as_table()
            .context("declarative job TOML must be a table")?;
        ensure!(
            !table.contains_key("owner") && !table.contains_key("JobOwner"),
            "declarative job file must not contain [owner] or [JobOwner]"
        );

        let mut spec = if table.contains_key("Service") {
            warn!(job = %stem, "legacy declarative job contains [Service]; ignoring [Service] section");
            let legacy: LegacyDeclarativeJobFile = toml::from_str(content)
                .context("failed to parse legacy declarative job TOML")?;
            JobSpec {
                name: stem.to_owned(),
                service: Some(stem.to_owned()),
                schedule: legacy.schedule,
                constraints: legacy.constraints,
                backoff: legacy.backoff,
                save_result: legacy.save_result,
                ..Default::default()
            }
        } else {
            toml::from_str::<JobSpec>(content).context("failed to parse JobSpec TOML")?
        };

        spec.normalize();
        if spec.name.is_empty() {
            spec.name = stem.to_owned();
        }
        ensure!(
            spec.argv.is_empty() && spec.compartment.is_none(),
            "declarative job configs may only target configured services (no argv or compartment)"
        );
        if spec.service.is_none() {
            spec.service = Some(stem.to_owned());
        }
        validate_service_name(&spec.name).map_err(anyhow::Error::msg)?;
        Ok(spec)
    }
}

impl PersistedJob {
    /// Atomically persist a runtime job record with mode `0600`.
    pub async fn save(&self, dir: &Path, key: &str) -> Result<()> {
        validate_service_name(key).map_err(anyhow::Error::msg)?;
        validate_service_name(&self.spec.name).map_err(anyhow::Error::msg)?;
        let expected_key = format!("{}-{}", self.owner.uid, self.spec.name);
        ensure!(
            key == expected_key,
            "persisted job key '{key}' does not match owner/name '{expected_key}'"
        );

        let content = toml::to_string_pretty(self).context("failed to serialize PersistedJob")?;
        let path = dir.join(format!("{key}.toml"));
        let tmp = dir.join(format!("{key}.tmp"));
        write_private_file(&tmp, content.as_bytes())
            .await
            .context("failed to write PersistedJob")?;
        fs::rename(&tmp, &path)
            .await
            .context("failed to install PersistedJob")
    }

    /// Load and validate a supervisor-persisted runtime job file.
    ///
    /// Enforces a regular, non-symlink file owned by the current supervisor
    /// UID with mode `0600`, and verifies `<stem> == <owner.uid>-<spec.name>`.
    pub async fn load(path: &Path) -> Result<(String, Self)> {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .context("invalid persisted job filename")?
            .to_owned();
        validate_service_name(&stem).map_err(anyhow::Error::msg)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(path)?;
            ensure!(
                meta.is_file()
                    && meta.uid() == unsafe { libc::geteuid() }
                    && meta.mode() & 0o077 == 0,
                "persisted job file must be a private supervisor-owned regular file"
            );
        }

        let content = fs::read_to_string(path).await?;
        let mut job = match toml::from_str::<PersistedJob>(&content) {
            Ok(parsed) => parsed,
            Err(strict_err) => {
                let raw: toml::Value = match toml::from_str(&content) {
                    Ok(value) => value,
                    Err(_) => return Err(strict_err.into()),
                };
                let has_legacy_owner = raw
                    .as_table()
                    .is_some_and(|table| table.contains_key("JobOwner"));
                if !has_legacy_owner {
                    return Err(strict_err.into());
                }
                let legacy: LegacyPersistedJobFile = toml::from_str(&content)
                    .context("failed to parse legacy persisted runtime job")?;
                let prefix = format!("{}-", legacy.owner.uid);
                let name = stem
                    .strip_prefix(&prefix)
                    .filter(|n| !n.is_empty())
                    .context("legacy persisted job filename does not match [JobOwner].uid")?
                    .to_owned();
                let words = crate::config::split_exec_words(&legacy.service.exec_start)
                    .map_err(|e| anyhow::anyhow!("invalid legacy ExecStart: {e}"))?;
                ensure!(!words.is_empty(), "legacy persisted job missing ExecStart");
                let (service, argv, compartment) = if legacy.owner.service_uid.is_some() {
                    (Some(words[0].clone()), Vec::new(), None)
                } else {
                    (None, words, legacy.owner.compartment.clone())
                };
                PersistedJob {
                    owner: legacy.owner,
                    spec: JobSpec {
                        name,
                        service,
                        compartment,
                        argv,
                        schedule: legacy.schedule,
                        constraints: legacy.constraints,
                        backoff: legacy.backoff,
                        save_result: legacy.save_result,
                        priority: 0,
                    },
                }
            }
        };

        job.spec.normalize();
        validate_service_name(&job.spec.name).map_err(anyhow::Error::msg)?;
        let expected = format!("{}-{}", job.owner.uid, job.spec.name);
        ensure!(
            stem == expected,
            "persisted job filename '{stem}' does not match owner/name '{expected}'"
        );
        Ok((stem, job))
    }
}

async fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let path = path.to_owned();
    let bytes = bytes.to_vec();
    tokio::task::spawn_blocking(move || -> Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })
    .await?
}

async fn ensure_private_dir(path: &Path) -> Result<()> {
    let mut dir = fs::DirBuilder::new();
    dir.recursive(true);
    #[cfg(unix)]
    dir.mode(0o700);
    dir.create(path).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path)?;
        ensure!(meta.is_dir(), "expected directory at {}", path.display());
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

impl WorkItem {
    pub async fn load_all(job_dir: &Path) -> Result<Vec<Self>> {
        let work_dir = job_dir.join("work");
        if !work_dir.exists() {
            return Ok(vec![]);
        }

        let mut items = Vec::new();
        let mut entries = fs::read_dir(work_dir).await?;
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let content = fs::read_to_string(&path).await?;
            if let Ok(item) = toml::from_str::<WorkItem>(&content)
                && validate_service_name(&item.id).is_ok()
            {
                items.push(item);
            }
        }
        Ok(items)
    }

    pub async fn save(&self, job_dir: &Path) -> Result<()> {
        validate_service_name(&self.id).map_err(anyhow::Error::msg)?;
        let work_dir = job_dir.join("work");
        ensure_private_dir(&work_dir).await?;
        let content = toml::to_string_pretty(self)?;
        let path = work_dir.join(format!("{}.toml", self.id));
        write_private_file(&path, content.as_bytes())
            .await
            .context("Failed to save WorkItem")
    }

    pub async fn complete(&self, job_dir: &Path, result: Option<WorkResult>) -> Result<()> {
        let work_dir = job_dir.join("work");
        let completed_dir = job_dir.join("completed");
        ensure_private_dir(&completed_dir).await?;

        let src = work_dir.join(format!("{}.toml", self.id));
        let dst = completed_dir.join(format!("{}.toml", self.id));

        if src.exists() {
            fs::rename(&src, &dst).await?;
        }

        if let Some(res) = result {
            let res_content = toml::to_string_pretty(&res)?;
            let res_dst = completed_dir.join(format!("{}_result.toml", self.id));
            write_private_file(&res_dst, res_content.as_bytes()).await?;
        }

        Ok(())
    }
}
