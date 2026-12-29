//! Translate authenticated control requests into shared scheduler jobs.
use super::{Daemon, Request, Response, service_uid};
use crate::{activation, compartment, config};
use anyhow::{Context, Result, ensure};
use mesh::jobs::{
    config::{JobConfig, WorkItem},
    event::SystemEvent,
    scheduler::Run,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::{HashMap, HashSet}, path::{Path, PathBuf}, sync::Arc};

pub(super) fn directory() -> PathBuf {
    if let Some(dir) = std::env::var_os("MESH_INIT_JOBS_DIR") {
        return dir.into();
    }
    if unsafe { libc::geteuid() } == 0 {
        "/var/lib/mesh-init/jobs".into()
    } else {
        mesh::paths::AppPaths::for_app("admin")
            .etc
            .join("mesh-init/jobs")
    }
}

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T> {
    Ok(match value {
        Value::String(text) => serde_json::from_str(&text)?,
        object => serde_json::from_value(object)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_authority_does_not_inherit_ssh_impersonation() {
        assert!(service_allowed(2000, 2000, 2000, Some(2000)));
        assert!(!service_allowed(2000, 2000, 2000, Some(0)));
        assert!(service_allowed(2900, 2900, 0, None));
        assert!(service_allowed(2900, 2900, 3101, Some(3101)));
        assert!(!service_allowed(150, 150, 0, None));
        assert!(!service_allowed(10000, 10000, 10001, None));
        assert!(!service_allowed(2000, 2000, 10001, None));
        for uid in [10000, 19999] {
            assert!(service_allowed(1000, 1000, uid, Some(uid)));
            assert!(!service_allowed(1000, 1000, uid, Some(0)));
        }
        for uid in [0, 150, 1006, 2000, 2900, 9999, 20000] {
            assert!(!service_allowed(1000, 1000, uid, None));
        }
    }

    #[tokio::test]
    async fn pending_jobs_are_private_and_reject_identity_overrides() {
        let daemon = Daemon::new(super::super::DaemonConfig {
            config_dirs: vec![],
            socket_path: String::new(),
        });
        let peer = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        daemon
            .configs
            .lock()
            .insert("probe".into(), config::AppConfig::default());
        let valid = json!({"name":"test","service":"probe","schedule":{"periodic_secs":10}});
        let schedule = |config| daemon.handle_job(Request::ScheduleJob { config }, peer, gid);
        assert!(schedule(valid.clone()).await.success);
        assert!(!schedule(valid.clone()).await.success);
        for (key, value) in [
            ("uid", json!(0)),
            ("env", json!({})),
            ("argv", json!(["/bin/true"])),
            ("delay_secs", json!(u64::MAX)),
        ] {
            let mut invalid = valid.clone();
            invalid["name"] = json!("other");
            invalid[key] = value;
            assert!(!schedule(invalid).await.success);
        }
        assert_eq!(
            daemon
                .handle_job(Request::ListJobs, peer + 1, gid)
                .await
                .data
                .unwrap()["jobs"],
            json!([])
        );
        assert_eq!(
            daemon
                .handle_job(
                    Request::CancelJob {
                        name: "test".into()
                    },
                    peer + 1,
                    gid
                )
                .await
                .data
                .unwrap()["cancelled"],
            false
        );
        let (job, run) = daemon
            .jobs
            .claim(SystemEvent::TimerTick)
            .await
            .pop()
            .unwrap();
        daemon.configs.lock().get_mut("probe").unwrap().uid = Some(peer + 1);
        assert!(!daemon.run_job(job, run).await.success);
    }

    #[tokio::test]
    async fn declarative_jobs_load_reconcile_and_preserve_runtime_jobs() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("mesh-init");
        let jobs_dir = cfg_dir.join("jobs");
        std::fs::create_dir_all(&jobs_dir).unwrap();

        let job_file = jobs_dir.join("acme.toml");
        std::fs::write(
            &job_file,
            "[Service]\nExecStart = \"/bin/true\"\n\n[Schedule]\nperiodic_secs = 43200\n",
        )
        .unwrap();
        // Persisted runtime jobs have [JobOwner] and must be ignored by declarative loading.
        std::fs::write(
            jobs_dir.join("runtime.toml"),
            "[Service]\nExecStart = \"/bin/true\"\n\n[Schedule]\nperiodic_secs = 60\n\n[JobOwner]\nuid = 1000\ngid = 1000\n",
        )
        .unwrap();

        let entries = vec![config::ConfigDirEntry::plain(cfg_dir.to_string_lossy().into_owned())];
        let mut services = HashMap::new();
        let mut acme_svc = config::AppConfig::default();
        acme_svc.name = "acme".into();
        acme_svc.command = "/bin/true".into();
        acme_svc.restart = config::RestartPolicy::No;
        services.insert("acme".into(), acme_svc);

        let daemon = Daemon::new(super::super::DaemonConfig {
            config_dirs: vec![],
            socket_path: String::new(),
        });
        let euid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let mut runtime_job = JobConfig::default();
        runtime_job.name = format!("{euid}-manual");
        runtime_job.command = "/bin/true".into();
        runtime_job.job_owner = Some(config::JobOwner {
            uid: euid,
            gid,
            service_uid: Some(euid),
            compartment: None,
        });
        runtime_job.schedule = Some(config::ScheduleConfig {
            periodic_secs: Some(3600),
            ..Default::default()
        });
        daemon.jobs.schedule(runtime_job).await.unwrap();

        let collected = collect_declarative_jobs(&entries, &services);
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].name, format!("{euid}-acme"));
        assert_eq!(collected[0].command, "acme");
        assert!(!collected[0].persisted);
        assert_eq!(daemon.jobs.reconcile_declarative(collected).await, (1, 0, 0));

        // Unchanged reload is a no-op.
        let collected = collect_declarative_jobs(&entries, &services);
        assert_eq!(daemon.jobs.reconcile_declarative(collected).await, (0, 0, 0));

        // Updating periodic_secs updates the existing declarative job.
        std::fs::write(
            &job_file,
            "[Service]\nExecStart = \"/bin/true\"\n\n[Schedule]\nperiodic_secs = 3600\n",
        )
        .unwrap();
        let collected = collect_declarative_jobs(&entries, &services);
        assert_eq!(daemon.jobs.reconcile_declarative(collected).await, (0, 1, 0));

        // Deleting acme.toml removes the declarative job while keeping runtime job.
        std::fs::remove_file(&job_file).unwrap();
        let collected = collect_declarative_jobs(&entries, &services);
        assert!(collected.is_empty());
        assert_eq!(daemon.jobs.reconcile_declarative(collected).await, (0, 0, 1));
        let listed = daemon.jobs.list(euid).await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["name"], json!("manual"));
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    name: String,
    #[serde(default)]
    schedule: config::ScheduleConfig,
    constraints: Option<config::ConstraintConfig>,
    #[serde(default)]
    backoff: config::BackoffConfig,
    #[serde(default)]
    persisted: bool,
    #[serde(default)]
    save_result: bool,
    service: Option<String>,
    compartment: Option<String>,
    #[serde(default)]
    argv: Vec<String>,
}

fn validate_schedule(
    schedule: &config::ScheduleConfig,
    constraints: Option<&config::ConstraintConfig>,
) -> Result<()> {
    let period = schedule.periodic_secs;
    let trigger = constraints.is_some_and(|c| !c.triggers.is_empty());
    ensure!(
        period.is_some_and(|p| p > 0) || (period.is_none() && trigger),
        "expected a positive periodic_secs or recurring trigger"
    );
    ensure!(
        schedule
            .flex_secs
            .is_none_or(|f| period.is_some_and(|p| f < p)),
        "flex must be shorter than period"
    );
    ensure!(
        period.is_some() || schedule.override_deadline_secs != Some(0),
        "zero trigger deadline"
    );
    for secs in [
        period,
        schedule.minimum_latency_secs,
        schedule.override_deadline_secs,
    ]
    .into_iter()
    .flatten()
    {
        ensure!(
            std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(secs))
                .is_some(),
            "invalid interval"
        );
    }
    Ok(())
}

/// Collect declarative service jobs from `<entry.dir>/jobs/*.toml`.
///
/// Precedence mirrors service loading: later trusted (`uid.is_none()`) config
/// directories override earlier fallback directories by filename stem.
/// Persisted runtime job files (those containing `[JobOwner]`) are skipped.
pub(super) fn collect_declarative_jobs(
    entries: &[config::ConfigDirEntry],
    services: &HashMap<String, config::AppConfig>,
) -> Vec<JobConfig> {
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let mut seen: HashSet<String> = HashSet::new();
    let mut jobs = Vec::new();

    for entry in entries.iter().rev().filter(|e| e.uid.is_none()) {
        let jobs_dir = Path::new(&entry.dir).join("jobs");
        let read_dir = match std::fs::read_dir(&jobs_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                tracing::warn!(dir = %jobs_dir.display(), error = %e, "read_declarative_jobs_dir_failed");
                continue;
            }
        };
        let mut paths: Vec<PathBuf> = read_dir
            .filter_map(|res| res.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("toml"))
            .collect();
        paths.sort();

        for path in paths {
            let Some(stem) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_owned)
            else {
                continue;
            };
            if !seen.insert(stem.clone()) {
                continue;
            }
            if let Err(e) = mesh::config::validate_service_name(&stem) {
                tracing::warn!(path = %path.display(), error = %e, "invalid_declarative_job_name");
                continue;
            }
            let content = match std::fs::read_to_string(&path) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "read_declarative_job_failed");
                    continue;
                }
            };
            let parsed = match mesh::config::parse_service(&content, Some(&stem)) {
                Ok(cfg) => cfg,
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "parse_declarative_job_failed");
                    continue;
                }
            };
            // Skip persisted runtime jobs written by `schedule_job` (e.g. non-root mode
            // where `jobs_dir` coincides with `$HOME/etc/mesh-init/jobs`).
            if parsed.job_owner.is_some() {
                continue;
            }
            let Some(schedule) = parsed.schedule.clone() else {
                tracing::warn!(path = %path.display(), "declarative_job_missing_schedule");
                continue;
            };
            if let Err(e) = validate_schedule(&schedule, parsed.constraints.as_ref()) {
                tracing::warn!(path = %path.display(), error = %e, "invalid_declarative_job_schedule");
                continue;
            }
            let Some(svc) = services.get(&stem) else {
                tracing::warn!(job = %stem, path = %path.display(), "declarative_job_service_missing");
                continue;
            };
            if svc.tty_activate_on_input
                || svc.restart != config::RestartPolicy::No
                || svc.activation_mode == config::ServiceActivationMode::Managed
            {
                tracing::warn!(
                    job = %stem,
                    path = %path.display(),
                    "declarative_job_requires_non_restarting_service"
                );
                continue;
            }
            jobs.push(JobConfig {
                name: format!("{euid}-{stem}"),
                command: stem,
                args: Vec::new(),
                job_owner: Some(config::JobOwner {
                    uid: euid,
                    gid: egid,
                    service_uid: Some(service_uid(svc)),
                    compartment: None,
                }),
                schedule: Some(schedule),
                constraints: parsed.constraints,
                backoff: parsed.backoff,
                persisted: false,
                save_result: parsed.save_result,
                kill_signal: libc::SIGTERM,
                ..Default::default()
            });
        }
    }

    jobs
}

pub(super) fn service_allowed(peer: u32, gid: u32, uid: u32, group: Option<u32>) -> bool {
    mesh::auth::is_admin_or_root(peer)
        || (peer == uid && group.is_none_or(|g| g == gid))
        || (Some(peer) == mesh::auth::system_uid()
            && compartment::IDS.contains(&uid)
            && group.is_none_or(|g| g == uid))
}

impl Daemon {
    fn job_config(&self, mut spec: Spec, peer: u32, gid: u32) -> Result<JobConfig> {
        let root = unsafe { libc::geteuid() } == 0;
        ensure!(
            root || peer == unsafe { libc::geteuid() },
            "permission denied"
        );
        let mut owner = config::JobOwner {
            uid: peer,
            gid,
            service_uid: None,
            compartment: None,
        };
        let command = if let Some(name) = spec.service {
            ensure!(
                spec.argv.is_empty() && spec.compartment.is_none(),
                "service jobs take no overrides"
            );
            ensure!(
                !compartment::blocked_peer(peer),
                "applications require their own compartment"
            );
            let configs = self.configs.lock();
            let cfg = configs.get(&name).context("unknown service")?;
            ensure!(
                !cfg.tty_activate_on_input && cfg.restart == config::RestartPolicy::No,
                "job requires a non-restarting service without TTY activation"
            );
            ensure!(
                cfg.activation_mode != config::ServiceActivationMode::Managed,
                "managed templates require start_terminal"
            );
            let uid = service_uid(cfg);
            ensure!(
                service_allowed(peer, gid, uid, cfg.gid),
                "permission denied"
            );
            owner.service_uid = Some(uid);
            name
        } else {
            ensure!(
                peer != 0 && peer != u32::MAX && !matches!(gid, 0 | u32::MAX),
                "use a configured service for root jobs"
            );
            let mut profile = spec.compartment.take();
            if compartment::blocked_peer(peer) {
                let own = compartment::own_profile(peer)?;
                ensure!(
                    profile.as_ref().is_none_or(|p| p == &own),
                    "permission denied"
                );
                profile = Some(own);
            } else if profile.is_some() {
                ensure!(
                    root && mesh::auth::system_uid() == Some(peer),
                    "permission denied"
                );
            }
            ensure!(
                profile.is_none() || cfg!(feature = "user-runtime-dir"),
                "compartments require user-runtime-dir"
            );
            compartment::validate_command(profile.as_deref().unwrap_or("self"), &spec.argv)?;
            owner.compartment = profile;
            spec.argv.remove(0)
        };
        Ok(JobConfig {
            name: format!("{peer}-{}", spec.name),
            command,
            args: spec.argv,
            job_owner: Some(owner),
            schedule: Some(spec.schedule),
            constraints: spec.constraints,
            backoff: spec.backoff,
            persisted: spec.persisted,
            save_result: spec.save_result,
            kill_signal: libc::SIGTERM,
            ..Default::default()
        })
    }

    pub(super) async fn handle_job(&self, request: Request, peer: u32, gid: u32) -> Response {
        let key = |name: &str| format!("{peer}-{name}");
        let result: Result<Value> = async {
            match request {
                Request::ScheduleJob { config: value } => {
                    let spec: Spec = decode(value)?;
                    let name = spec.name.clone();
                    mesh::config::validate_service_name(&name).map_err(anyhow::Error::msg)?;
                    validate_schedule(&spec.schedule, spec.constraints.as_ref())?;
                    ensure!(
                        spec.argv.len() <= 256
                            && spec.argv.iter().map(String::len).sum::<usize>() <= 16384,
                        "job arguments too large"
                    );
                    self.jobs
                        .schedule(self.job_config(spec, peer, gid)?)
                        .await?;
                    self.wake_scheduler();
                    Ok(json!({"scheduled":true,"name":name}))
                }
                Request::ListJobs => Ok(json!({"jobs": self.jobs.list(peer).await})),
                Request::CancelJob { name } => {
                    let cancelled = self.jobs.cancel(&key(&name)).await?;
                    self.wake_scheduler();
                    Ok(json!({"cancelled":cancelled}))
                }
                Request::EnqueueWork { job_name, work } => {
                    let item: WorkItem = decode(work)?;
                    ensure!(
                        !item.id.contains(',') && serde_json::to_vec(&item)?.len() <= 1024,
                        "invalid or oversized work item"
                    );
                    self.jobs.enqueue(&key(&job_name), item).await?;
                    Ok(json!({"queued":true}))
                }
                Request::JobFinished {
                    name,
                    reschedule,
                    result,
                } => {
                    self.jobs
                        .report(&key(&name), reschedule, result.map(decode).transpose()?)
                        .await?;
                    Ok(json!({"reported":true}))
                }
                _ => anyhow::bail!("not a job request"),
            }
        }
        .await;
        match result {
            Ok(data) => Response::ok_with_data(data),
            Err(e) => Response::err(e.to_string()),
        }
    }

    pub(super) fn finish_job(&self, run: Option<Run>, failed: bool) {
        let Some(run) = run else { return };
        let weak = self.weak_self.clone();
        tokio::spawn(async move {
            if let Some(daemon) = weak.upgrade() {
                if let Err(e) = daemon.jobs.exited(run, failed).await {
                    tracing::warn!(%e,"job_completion_failed");
                }
                daemon.wake_scheduler();
            }
        });
    }

    pub(crate) async fn dispatch_jobs(self: &Arc<Self>, event: SystemEvent) {
        for (job, run) in self.jobs.claim(event).await {
            let daemon = self.clone();
            tokio::spawn(async move {
                let response = daemon.run_job(job, run.clone()).await;
                if !response.success {
                    tracing::warn!(name=%run.name, error=?response.error, "job_start_failed");
                    daemon.finish_job(Some(run), true);
                }
            });
        }
    }

    async fn run_job(self: &Arc<Self>, job: JobConfig, run: Run) -> Response {
        let Some(owner) = job.job_owner else {
            return Response::err("missing job owner");
        };
        let peer = owner.uid;
        if let Some(uid) = owner.service_uid {
            let name = job.command;
            let request = Request::Start {
                name: name.clone(),
                args: vec![],
                env: Default::default(),
                context: None,
            };
            if let Some(denied) = self.check_control_request_hook(&request, peer).await {
                return denied;
            }
            self.start_request_impl(
                &name,
                vec![],
                Default::default(),
                None,
                peer,
                owner.gid,
                Some((uid, run)),
            )
            .await
        } else {
            let profile = owner.compartment;
            let argv = std::iter::once(job.command).chain(job.args).collect();
            let name = profile
                .as_ref()
                .map(|p| format!("compartment-{p}"))
                .unwrap_or_else(|| format!("job-{peer}"));
            let mut cfg = compartment::detached_config(name, argv);
            if profile.is_none() {
                cfg.uid = Some(peer);
                cfg.gid = Some(owner.gid);
                if unsafe { libc::geteuid() } != 0 {
                    cfg.capability_bounding_set = None;
                }
                let home = nix::unistd::User::from_uid(peer.into())
                    .ok()
                    .flatten()
                    .map(|u| u.dir)
                    .unwrap_or_else(|| "/".into());
                cfg.env
                    .insert("HOME".into(), home.to_string_lossy().into_owned());
                cfg.working_directory = cfg.env.get("HOME").cloned();
            }
            activation::start_instance(self, cfg, profile.as_deref(), None, peer, Some(run)).await
        }
    }
}
