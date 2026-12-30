use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use tokio::sync::Mutex;
use tracing::{error, warn};

use super::config::{JobConfig, NetworkType, PersistedJob, WorkItem, WorkResult};
use super::event::{SystemEvent, SystemState};
use super::executor::JobExecutor;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobState {
    Pending,
    Running,
    Completed,
    Failed,
}

#[derive(Debug)]
pub struct JobEntry {
    pub config: JobConfig,
    pub state: JobState,
    pub last_run: Option<u64>,
    pub next_eligible: Option<u64>,
    pub scheduled_at: u64,
    pub failure_count: u32,
    pub work_items: Vec<WorkItem>,
    run_id: u64,
    delivered: usize,
    report: Option<(bool, Option<WorkResult>)>,
    pub(crate) clock: Instant,
}

/// The reaper must never finish a replacement job with the same name.
#[derive(Clone, Debug)]
pub struct Run {
    pub name: String,
    pub id: u64,
    pub work: Vec<WorkItem>,
}

impl JobEntry {
    pub fn new(config: JobConfig) -> Self {
        let now = JobScheduler::now_secs();
        let delay = config
            .spec
            .schedule
            .as_ref()
            .and_then(|s| s.minimum_latency_secs);
        Self {
            config,
            state: JobState::Pending,
            last_run: None,
            next_eligible: delay.map(|d| now.saturating_add(d)),
            scheduled_at: now,
            clock: Instant::now(),
            run_id: 0,
            delivered: 0,
            report: None,
            failure_count: 0,
            work_items: Vec::new(),
        }
    }
}

pub struct JobScheduler {
    jobs_dir: PathBuf,
    pub(crate) jobs: Mutex<HashMap<String, JobEntry>>,
    declarative_keys: Mutex<HashSet<String>>,
    state: Mutex<SystemState>,
    executor: Option<Arc<dyn JobExecutor>>,
    sequence: AtomicU64,
}

impl JobScheduler {
    pub fn new(jobs_dir: impl Into<PathBuf>, executor: Arc<dyn JobExecutor>) -> Self {
        Self {
            executor: Some(executor),
            ..Self::managed(jobs_dir)
        }
    }

    /// A supervisor claims ready jobs itself and completes them on child exit.
    pub fn managed(jobs_dir: impl Into<PathBuf>) -> Self {
        Self {
            jobs_dir: jobs_dir.into(),
            jobs: Mutex::new(HashMap::new()),
            declarative_keys: Mutex::new(HashSet::new()),
            state: Mutex::new(SystemState::default()),
            executor: None,
            sequence: AtomicU64::new(1),
        }
    }

    pub(crate) fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    pub async fn schedule(&self, config: JobConfig) -> Result<()> {
        let key = config.key.clone();
        crate::config::validate_service_name(&key)
            .map_err(|e| anyhow::anyhow!("invalid job name: {e}"))?;
        if !config.spec.name.is_empty() {
            crate::config::validate_service_name(&config.spec.name)
                .map_err(|e| anyhow::anyhow!("invalid job name: {e}"))?;
        }
        let mut jobs = self.jobs.lock().await;
        let mut declarative = self.declarative_keys.lock().await;
        if let Some(owner) = &config.owner {
            anyhow::ensure!(!jobs.contains_key(&key), "job already scheduled");
            anyhow::ensure!(
                jobs.len() < 1024
                    && jobs
                        .values()
                        .filter(|e| e.config.owner.as_ref().is_some_and(|o| o.uid == owner.uid))
                        .count()
                        < 64,
                "job limit reached"
            );
        }
        if config.persist {
            let owner = config
                .owner
                .clone()
                .ok_or_else(|| anyhow::anyhow!("persisted job requires supervisor owner"))?;
            let mut dir = tokio::fs::DirBuilder::new();
            dir.recursive(true);
            #[cfg(unix)]
            dir.mode(0o700);
            dir.create(&self.jobs_dir).await?;
            self.check_directory()?;
            let mut spec = config.spec.clone();
            if spec.name.is_empty() {
                spec.name = key.clone();
            }
            PersistedJob { owner, spec }
                .save(&self.jobs_dir, &key)
                .await?;
        }

        declarative.remove(&key);
        jobs.insert(key, JobEntry::new(config));
        Ok(())
    }

    /// Reconcile declarative job definitions loaded from `<config_dir>/jobs/*.toml`.
    ///
    /// Preserves imperative runtime jobs (those not tracked as declarative), keeps
    /// timers/state untouched for unchanged jobs, and removes declarative jobs whose
    /// source files were deleted. Returns `(added, updated, removed)`.
    pub async fn reconcile_declarative(&self, configs: Vec<JobConfig>) -> (usize, usize, usize) {
        let mut jobs = self.jobs.lock().await;
        let mut declarative = self.declarative_keys.lock().await;

        let mut next_keys = HashSet::with_capacity(configs.len());
        let mut added = 0;
        let mut updated = 0;
        let mut removed = 0;

        for mut config in configs {
            config.persist = false;
            let key = config.key.clone();
            if let Err(e) = crate::config::validate_service_name(&key) {
                warn!(job = %key, error = %e, "ignoring invalid declarative job name");
                continue;
            }
            if jobs.contains_key(&key) && !declarative.contains(&key) {
                warn!(
                    job = %key,
                    "declarative job collides with runtime job; keeping runtime job"
                );
                continue;
            }
            next_keys.insert(key.clone());
            if let Some(existing) = jobs.get_mut(&key) {
                if existing.config != config {
                    if existing.state == JobState::Running {
                        existing.config = config;
                    } else {
                        let work_items = std::mem::take(&mut existing.work_items);
                        let mut entry = JobEntry::new(config);
                        entry.work_items = work_items;
                        *existing = entry;
                    }
                    updated += 1;
                }
            } else {
                jobs.insert(key, JobEntry::new(config));
                added += 1;
            }
        }

        let stale: Vec<String> = declarative
            .iter()
            .filter(|k| !next_keys.contains(*k))
            .cloned()
            .collect();
        for key in stale {
            declarative.remove(&key);
            if jobs.remove(&key).is_some() {
                removed += 1;
            }
        }
        for key in next_keys {
            declarative.insert(key);
        }

        (added, updated, removed)
    }

    pub async fn enqueue(&self, job_key: &str, mut work: WorkItem) -> Result<()> {
        crate::config::validate_service_name(job_key)
            .map_err(|e| anyhow::anyhow!("invalid job name: {e}"))?;
        let mut jobs = self.jobs.lock().await;
        if let Some(entry) = jobs.get_mut(job_key) {
            anyhow::ensure!(
                entry.state != JobState::Failed,
                "cannot enqueue work for failed job"
            );
            crate::config::validate_service_name(&work.id).map_err(anyhow::Error::msg)?;
            anyhow::ensure!(
                entry.work_items.len() < 64 && !entry.work_items.iter().any(|w| w.id == work.id),
                "duplicate work ID or full queue"
            );
            work.enqueued_at = chrono::Utc::now().to_rfc3339();
            work.delivery_count = 0;

            if entry.config.persist {
                if entry.state == JobState::Completed {
                    let owner = entry
                        .config
                        .owner
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("persisted job requires supervisor owner"))?;
                    let mut dir = tokio::fs::DirBuilder::new();
                    dir.recursive(true);
                    #[cfg(unix)]
                    dir.mode(0o700);
                    dir.create(&self.jobs_dir).await?;
                    self.check_directory()?;
                    let mut spec = entry.config.spec.clone();
                    if spec.name.is_empty() {
                        spec.name = job_key.to_owned();
                    }
                    PersistedJob { owner, spec }
                        .save(&self.jobs_dir, job_key)
                        .await?;
                }
                let job_dir = self.jobs_dir.join(job_key);
                work.save(&job_dir).await?;
            }

            entry.work_items.push(work);
            if entry.state == JobState::Completed {
                entry.state = JobState::Pending;
                entry.next_eligible = None;
            }
            Ok(())
        } else {
            anyhow::bail!("Job {} not found", job_key)
        }
    }

    async fn cleanup_persisted_job(&self, key: &str, remove_work: bool) -> Result<()> {
        let file_path = self.jobs_dir.join(format!("{key}.toml"));
        match tokio::fs::remove_file(&file_path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let job_dir = self.jobs_dir.join(key);
        if remove_work {
            let work_dir = job_dir.join("work");
            match tokio::fs::remove_dir_all(&work_dir).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let _ = tokio::fs::remove_dir(&job_dir).await;
        Ok(())
    }

    pub async fn cancel(&self, job_key: &str) -> Result<bool> {
        crate::config::validate_service_name(job_key)
            .map_err(|e| anyhow::anyhow!("invalid job name: {e}"))?;
        let mut jobs = self.jobs.lock().await;
        let mut declarative = self.declarative_keys.lock().await;
        if jobs.get(job_key).is_some_and(|j| j.config.persist) {
            self.cleanup_persisted_job(job_key, true).await?;
        }
        declarative.remove(job_key);
        Ok(jobs.remove(job_key).is_some())
    }

    pub async fn cancel_all(&self) -> Result<()> {
        // Refuse to recursively delete a path that is root or suspiciously
        // short, as a guard against misconfiguration.
        let dir = &self.jobs_dir;
        let canonical = tokio::fs::canonicalize(dir)
            .await
            .map_err(|e| anyhow::anyhow!("cannot canonicalize jobs_dir: {e}"))?;
        if canonical.parent().is_none() {
            anyhow::bail!("refusing to remove_dir_all on filesystem root");
        }
        let mut jobs = self.jobs.lock().await;
        let mut declarative = self.declarative_keys.lock().await;
        jobs.clear();
        declarative.clear();
        let _ = tokio::fs::remove_dir_all(&canonical).await;
        Ok(())
    }

    fn check_directory(&self) -> Result<()> {
        #[cfg(unix)]
        if self.executor.is_none() {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(&self.jobs_dir)?;
            anyhow::ensure!(
                meta.is_dir()
                    && meta.uid() == unsafe { libc::geteuid() }
                    && meta.mode() & 0o077 == 0,
                "job state must be a private supervisor-owned directory"
            );
        }
        Ok(())
    }

    pub async fn check_jobs(&self) -> Result<()> {
        if !self.jobs_dir.exists() {
            return Ok(());
        }

        self.check_directory()?;
        let mut jobs_guard = self.jobs.lock().await;
        let mut entries = tokio::fs::read_dir(&self.jobs_dir).await?;

        while let Some(file) = entries.next_entry().await? {
            let path = file.path();
            if path.extension().and_then(|s| s.to_str()) != Some("toml") {
                continue;
            }
            let (key, persisted) = match PersistedJob::load(&path).await {
                Ok(loaded) => loaded,
                Err(error) => {
                    warn!(path = %path.display(), %error, "ignoring invalid persisted job");
                    continue;
                }
            };
            if jobs_guard.contains_key(&key) {
                continue;
            }
            let config = JobConfig {
                key: key.clone(),
                spec: persisted.spec,
                owner: Some(persisted.owner),
                persist: true,
            };
            let mut entry = JobEntry::new(config);
            let job_dir = self.jobs_dir.join(&key);
            if let Ok(work_items) = WorkItem::load_all(&job_dir).await {
                entry.work_items = work_items;
            }
            jobs_guard.insert(key, entry);
        }

        Ok(())
    }

    pub async fn on_event(&self, event: SystemEvent) -> Result<Vec<String>> {
        let executor = self
            .executor
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("managed scheduler requires claim"))?;
        let mut started = Vec::new();
        for (config, run) in self.claim(event).await {
            started.push(config.key.clone());
            let executor = executor.clone();
            tokio::spawn(async move {
                if let Err(e) = executor.execute(&config, &run.work).await {
                    error!(job=%config.key, %e, "job_execution_failed");
                }
            });
        }
        Ok(started)
    }

    pub async fn list(&self, uid: u32) -> Vec<serde_json::Value> {
        self.jobs
            .lock()
            .await
            .values()
            .filter(|e| e.config.owner.as_ref().is_some_and(|owner| owner.uid == uid))
            .map(|e| {
                serde_json::json!({
                    "name": e.config.spec.name,
                    "state": format!("{:?}", e.state).to_lowercase(),
                    "work_count": e.work_items.len(),
                    "failures": e.failure_count,
                    "next_eligible": e.next_eligible,
                })
            })
            .collect()
    }

    pub async fn deadline(&self) -> Option<Instant> {
        self.jobs
            .lock()
            .await
            .values()
            .filter(|e| e.state == JobState::Pending)
            .filter_map(|e| {
                let when = e.next_eligible.or_else(|| {
                    e.config
                        .spec
                        .schedule
                        .as_ref()?
                        .override_deadline_secs
                        .map(|s| e.scheduled_at.saturating_add(s))
                })?;
                e.clock
                    .checked_add(Duration::from_secs(when.saturating_sub(e.scheduled_at)))
            })
            .min()
    }

    pub async fn claim(&self, event: SystemEvent) -> Vec<(JobConfig, Run)> {
        let mut started = Vec::new();
        let mut state = self.state.lock().await;
        state.update(&event);
        let mut jobs = self.jobs.lock().await;

        // Sort by priority (lowest number first)
        let mut job_refs: Vec<(&String, &mut JobEntry)> = jobs.iter_mut().collect();
        job_refs.sort_by_key(|(_, entry)| entry.config.spec.priority);

        for (name, entry) in job_refs {
            if entry.state != JobState::Pending {
                continue;
            }

            let now = entry
                .scheduled_at
                .saturating_add(entry.clock.elapsed().as_secs());
            if let Some(eligible) = entry.next_eligible {
                if now < eligible {
                    continue;
                }
                entry.next_eligible = None;
            }

            let deadline_passed = entry
                .config
                .spec
                .schedule
                .as_ref()
                .and_then(|s| s.override_deadline_secs)
                .map(|d| now >= entry.scheduled_at.saturating_add(d))
                .unwrap_or(false);

            let transient_trigger_fired = match &event {
                SystemEvent::CustomCondition { key, value: true } => entry
                    .config
                    .spec
                    .constraints
                    .as_ref()
                    .map_or(false, |c| c.triggers.contains(key)),
                _ => false,
            };

            if deadline_passed
                || Self::evaluate_constraints(
                    &entry.config,
                    &state,
                    transient_trigger_fired || entry.failure_count > 0,
                )
            {
                // Execute
                entry.state = JobState::Running;
                entry.last_run = Some(now);
                entry.run_id = self.sequence.fetch_add(1, Ordering::Relaxed);
                entry.delivered = entry.work_items.len();
                let run = Run {
                    name: name.clone(),
                    id: entry.run_id,
                    work: entry.work_items.clone(),
                };
                started.push((entry.config.clone(), run));
            }
        }

        started
    }

    pub async fn report(&self, name: &str, retry: bool, result: Option<WorkResult>) -> Result<()> {
        let mut jobs = self.jobs.lock().await;
        let entry = jobs
            .get_mut(name)
            .ok_or_else(|| anyhow::anyhow!("unknown job"))?;
        anyhow::ensure!(
            entry.state == JobState::Running && entry.report.is_none(),
            "no unreported run"
        );
        entry.report = Some((retry, result));
        Ok(())
    }

    pub async fn exited(&self, run: Run, failed: bool) -> Result<()> {
        self.finish(&run.name, Some(run.id), failed, None).await
    }

    pub async fn job_finished(
        &self,
        name: &str,
        reschedule: bool,
        result: Option<WorkResult>,
    ) -> Result<()> {
        self.finish(name, None, reschedule, result).await
    }

    async fn finish(
        &self,
        name: &str,
        id: Option<u64>,
        reschedule: bool,
        result: Option<WorkResult>,
    ) -> Result<()> {
        let mut jobs = self.jobs.lock().await;
        if let Some(entry) = jobs.get_mut(name) {
            if id.is_some_and(|id| entry.run_id != id || entry.state != JobState::Running) {
                return Ok(());
            }
            let (retry, result) = entry.report.take().unwrap_or((false, result));
            let reschedule = reschedule || retry;
            entry.state = if reschedule {
                JobState::Pending
            } else {
                JobState::Completed
            };
            let now = Self::now_secs();
            entry.scheduled_at = now;
            entry.clock = Instant::now();

            if reschedule {
                entry.failure_count = entry.failure_count.saturating_add(1);
                let exceeded_max = entry
                    .config
                    .spec
                    .backoff
                    .max_retries
                    .is_some_and(|max| entry.failure_count > max);
                if exceeded_max {
                    warn!(
                        "Job '{}' hit max_retries ({}), stopping",
                        name,
                        entry.config.spec.backoff.max_retries.unwrap()
                    );
                    entry.state = JobState::Failed;
                    if entry.config.persist {
                        self.cleanup_persisted_job(name, true).await?;
                    }
                    return Ok(());
                }

                let initial = entry.config.spec.backoff.initial_secs.max(1);
                let backoff_secs = match entry.config.spec.backoff.policy {
                    super::config::BackoffPolicy::Linear => {
                        initial.saturating_mul(entry.failure_count as u64)
                    }
                    super::config::BackoffPolicy::Exponential => {
                        let shifts = (entry.failure_count - 1).min(30);
                        let multiplier = 1u64 << shifts;
                        initial.saturating_mul(multiplier)
                    }
                };
                let max_secs = if entry.config.spec.backoff.max_secs == 0 {
                    24 * 60 * 60
                } else {
                    entry.config.spec.backoff.max_secs
                };
                let backoff_secs = backoff_secs.min(max_secs).max(1);
                entry.next_eligible = Some(now.saturating_add(backoff_secs));
            } else {
                entry.failure_count = 0;

                if let Some(schedule) = &entry.config.spec.schedule {
                    if let Some(periodic) = schedule.periodic_secs {
                        entry.state = JobState::Pending;
                        let flex = schedule.flex_secs.unwrap_or(0).min(periodic);
                        // Next eligible is period minus flex window
                        entry.next_eligible = Some(now.saturating_add((periodic - flex).max(1)));
                    }
                }
            }

            // If we are completed (not rescheduled), mark work items as complete
            if !reschedule {
                if entry.config.persist {
                    let job_dir = self.jobs_dir.join(name);
                    for item in &entry.work_items[..entry.delivered] {
                        if entry.config.spec.save_result {
                            item.complete(&job_dir, result.clone()).await?;
                        } else {
                            match tokio::fs::remove_file(
                                job_dir.join("work").join(format!("{}.toml", item.id)),
                            )
                            .await
                            {
                                Ok(()) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                                Err(e) => return Err(e.into()),
                            }
                        }
                    }
                }
                entry.work_items.drain(..entry.delivered);
                entry.delivered = 0;
                if entry.state == JobState::Completed && !entry.work_items.is_empty() {
                    entry.state = JobState::Pending;
                    entry.next_eligible = None;
                }
                if entry.state == JobState::Completed
                    && entry
                        .config
                        .spec
                        .constraints
                        .as_ref()
                        .is_some_and(|c| !c.triggers.is_empty())
                {
                    entry.state = JobState::Pending;
                }
                if entry.state == JobState::Completed && entry.config.persist {
                    self.cleanup_persisted_job(name, true).await?;
                }
            }

            Ok(())
        } else if id.is_some() {
            Ok(())
        } else {
            anyhow::bail!("Job not found")
        }
    }

    fn evaluate_constraints(
        config: &JobConfig,
        state: &SystemState,
        transient_trigger_fired: bool,
    ) -> bool {
        let Some(c) = &config.spec.constraints else {
            return true;
        };

        if !c.triggers.is_empty() && !transient_trigger_fired {
            return false;
        }

        if let Some(net) = &c.network_type {
            match net {
                NetworkType::None => {} // no req
                NetworkType::Any => {
                    if !state.network_connected {
                        return false;
                    }
                }
                NetworkType::Unmetered | NetworkType::NotRoaming | NetworkType::Cellular => {
                    if !state.network_connected {
                        return false;
                    }
                    if state.network_type != *net {
                        return false;
                    }
                }
            }
        }

        if c.requires_charging && !state.is_charging {
            return false;
        }

        if c.requires_device_idle && !state.is_idle {
            return false;
        }

        if c.requires_battery_not_low && state.battery_low {
            return false;
        }

        if c.requires_storage_not_low && state.storage_low {
            return false;
        }

        for (k, v) in &c.custom {
            if state.custom.get(k) != Some(v) {
                return false;
            }
        }

        true
    }
}
