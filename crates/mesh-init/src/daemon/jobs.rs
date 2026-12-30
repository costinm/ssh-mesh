//! Translate authenticated control requests into shared scheduler jobs.
use super::{Daemon, Request, Response, service_uid};
use crate::{activation, compartment, config};
use anyhow::{Context, Result, ensure};
use mesh::jobs::{
    config::{JobConfig, JobSpec},
    event::SystemEvent,
    scheduler::Run,
};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(test)]
std::thread_local! {
    static TEST_JOBS_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn directory() -> PathBuf {
    #[cfg(test)]
    if let Some(dir) = TEST_JOBS_DIR.with(|slot| slot.borrow().clone()) {
        return dir;
    }
    if let Some(dir) = std::env::var_os("MESH_INIT_JOBS_DIR")
        && !dir.is_empty()
    {
        return dir.into();
    }
    if unsafe { libc::geteuid() } == 0 {
        return "/var/lib/mesh-init/jobs".into();
    }
    if let Some(state) = std::env::var_os("XDG_STATE_HOME")
        && !state.is_empty()
    {
        return PathBuf::from(state).join("mesh-init/jobs");
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".local/state/mesh-init/jobs");
    }
    mesh::paths::AppPaths::for_app("admin")
        .files
        .join("mesh-init/jobs")
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh::jobs::config::{PersistedJob, ScheduleConfig};
    use serde_json::json;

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
        let tmp = tempfile::tempdir().unwrap();
        let jobs_dir = tmp.path().join("jobs");
        TEST_JOBS_DIR.with(|slot| *slot.borrow_mut() = Some(jobs_dir.clone()));
        let daemon = Daemon::new(super::super::DaemonConfig {
            config_dirs: vec![],
            socket_path: String::new(),
        });
        TEST_JOBS_DIR.with(|slot| *slot.borrow_mut() = None);
        let peer = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        daemon
            .configs
            .lock()
            .insert("probe".into(), config::AppConfig::default());
        let valid: JobSpec = serde_json::from_value(
            json!({"name":"test","service":"probe","schedule":{"periodic_secs":10}}),
        )
        .unwrap();
        let schedule = |spec| daemon.handle_job(Request::ScheduleJob(spec), peer, gid);
        assert!(schedule(valid.clone()).await.success);
        assert!(!schedule(valid.clone()).await.success);
        assert!(jobs_dir.join(format!("{peer}-test.toml")).exists());

        // Unknown / privilege-override fields are rejected by JobSpec deserialization.
        for (key, value) in [
            ("uid", json!(0)),
            ("gid", json!(0)),
            ("env", json!({})),
            ("persisted", json!(false)),
            ("delay_secs", json!(u64::MAX)),
        ] {
            let mut raw = json!({"name":"other","service":"probe","schedule":{"periodic_secs":10}});
            raw[key] = value;
            assert!(
                serde_json::from_value::<JobSpec>(raw).is_err(),
                "expected {key} override to be rejected"
            );
        }
        // Service jobs also reject argv overrides.
        let mut with_argv = valid.clone();
        with_argv.name = "other".into();
        with_argv.argv = vec!["/bin/true".into()];
        assert!(!schedule(with_argv).await.success);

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
            "service = \"acme\"\n\n[schedule]\nperiodic_secs = 43200\n",
        )
        .unwrap();
        // Legacy [Service] + [Schedule] declarative file still loads while ignoring [Service].
        let legacy_file = jobs_dir.join("legacy.toml");
        std::fs::write(
            &legacy_file,
            "[Service]\nExecStart = \"/bin/ignored\"\n\n[Schedule]\nperiodic_secs = 300\n",
        )
        .unwrap();
        // Files with [owner] or [JobOwner] must be ignored by declarative loading.
        std::fs::write(
            jobs_dir.join("runtime.toml"),
            "[owner]\nuid = 1000\ngid = 1000\n\n[spec]\nname = \"runtime\"\nservice = \"acme\"\n[spec.schedule]\nperiodic_secs = 60\n",
        )
        .unwrap();
        std::fs::write(
            jobs_dir.join("legacy-runtime.toml"),
            "[Service]\nExecStart = \"/bin/true\"\n\n[Schedule]\nperiodic_secs = 60\n\n[JobOwner]\nuid = 1000\ngid = 1000\n",
        )
        .unwrap();

        let entries = vec![config::ConfigDirEntry::plain(
            cfg_dir.to_string_lossy().into_owned(),
        )];
        let mut services = HashMap::new();
        for svc_name in ["acme", "legacy"] {
            let mut svc = config::AppConfig::default();
            svc.name = svc_name.into();
            svc.command = "/bin/true".into();
            svc.restart = config::RestartPolicy::No;
            services.insert(svc_name.into(), svc);
        }

        let daemon = Daemon::new(super::super::DaemonConfig {
            config_dirs: vec![],
            socket_path: String::new(),
        });
        let euid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let runtime_job = JobConfig {
            key: format!("{euid}-manual"),
            spec: JobSpec {
                name: "manual".into(),
                service: Some("acme".into()),
                schedule: Some(ScheduleConfig {
                    periodic_secs: Some(3600),
                    ..Default::default()
                }),
                ..Default::default()
            },
            owner: Some(config::JobOwner {
                uid: euid,
                gid,
                service_uid: Some(euid),
                compartment: None,
            }),
            persist: false,
        };
        daemon.jobs.schedule(runtime_job).await.unwrap();

        let collected = collect_declarative_jobs(&entries, &services);
        assert_eq!(collected.len(), 2);
        let acme = collected
            .iter()
            .find(|j| j.spec.name == "acme")
            .expect("acme declarative job");
        assert_eq!(acme.key, format!("{euid}-acme"));
        assert_eq!(acme.spec.service.as_deref(), Some("acme"));
        assert!(!acme.persist);
        let legacy = collected
            .iter()
            .find(|j| j.spec.name == "legacy")
            .expect("legacy declarative job");
        assert_eq!(legacy.spec.service.as_deref(), Some("legacy"));
        assert_eq!(daemon.jobs.reconcile_declarative(collected).await, (2, 0, 0));

        // Unchanged reload is a no-op.
        let collected = collect_declarative_jobs(&entries, &services);
        assert_eq!(daemon.jobs.reconcile_declarative(collected).await, (0, 0, 0));

        // Updating periodic_secs updates the existing declarative job.
        std::fs::write(
            &job_file,
            "service = \"acme\"\n\n[schedule]\nperiodic_secs = 3600\n",
        )
        .unwrap();
        let collected = collect_declarative_jobs(&entries, &services);
        assert_eq!(daemon.jobs.reconcile_declarative(collected).await, (0, 1, 0));

        // Deleting declarative files removes them while keeping runtime job.
        std::fs::remove_file(&job_file).unwrap();
        std::fs::remove_file(&legacy_file).unwrap();
        let collected = collect_declarative_jobs(&entries, &services);
        assert!(collected.is_empty());
        assert_eq!(daemon.jobs.reconcile_declarative(collected).await, (0, 0, 2));
        let listed = daemon.jobs.list(euid).await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["name"], json!("manual"));
    }

    #[tokio::test]
    async fn run_job_enforces_owner_uid_and_rejects_root_argv() {
        let tmp = tempfile::tempdir().unwrap();
        let jobs_dir = tmp.path().join("jobs");
        TEST_JOBS_DIR.with(|slot| *slot.borrow_mut() = Some(jobs_dir.clone()));
        let daemon = Daemon::new(super::super::DaemonConfig {
            config_dirs: vec![],
            socket_path: String::new(),
        });
        TEST_JOBS_DIR.with(|slot| *slot.borrow_mut() = None);
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };

        // Root argv jobs are always rejected even if constructed directly.
        let root_argv = JobConfig {
            key: "0-bad".into(),
            spec: JobSpec {
                name: "bad".into(),
                argv: vec!["/bin/true".into()],
                schedule: Some(ScheduleConfig {
                    minimum_latency_secs: Some(1),
                    ..Default::default()
                }),
                ..Default::default()
            },
            owner: Some(config::JobOwner {
                uid: 0,
                gid: 0,
                service_uid: None,
                compartment: None,
            }),
            persist: false,
        };
        let run = Run {
            name: "0-bad".into(),
            id: 1,
            work: vec![],
        };
        assert!(!daemon.run_job(root_argv, run).await.success);

        // Non-root daemon refuses jobs owned by another UID.
        if euid != 0 {
            let foreign = JobConfig {
                key: format!("{}-other", euid + 1),
                spec: JobSpec {
                    name: "other".into(),
                    argv: vec!["/bin/true".into()],
                    schedule: Some(ScheduleConfig {
                        minimum_latency_secs: Some(1),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                owner: Some(config::JobOwner {
                    uid: euid + 1,
                    gid: egid,
                    service_uid: None,
                    compartment: None,
                }),
                persist: false,
            };
            let run = Run {
                name: foreign.key.clone(),
                id: 2,
                work: vec![],
            };
            assert!(!daemon.run_job(foreign, run).await.success);
        }

        // One-shot delayed job auto-persists with 0600 and cleans up on completion.
        let delayed: JobSpec = serde_json::from_value(json!({
            "name": "delayed",
            "argv": ["/bin/true"],
            "schedule": {"minimum_latency_secs": 1}
        }))
        .unwrap();
        assert!(
            daemon
                .handle_job(Request::ScheduleJob(delayed), euid, egid)
                .await
                .success
        );
        let key = format!("{euid}-delayed");
        let path = jobs_dir.join(format!("{key}.toml"));
        assert!(path.exists());
        let (_, loaded) = PersistedJob::load(&path).await.unwrap();
        assert_eq!(loaded.owner.uid, euid);
        assert_eq!(loaded.owner.gid, egid);
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2500);
        let (_, run) = loop {
            if let Some(item) = daemon.jobs.claim(SystemEvent::TimerTick).await.pop() {
                break item;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "delayed one-shot job did not become eligible"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        daemon.jobs.exited(run, false).await.unwrap();
        assert!(!path.exists());
    }
}

fn validate_schedule(
    schedule: Option<&config::ScheduleConfig>,
    constraints: Option<&config::ConstraintConfig>,
) -> Result<()> {
    let period = schedule.and_then(|s| s.periodic_secs);
    let flex = schedule.and_then(|s| s.flex_secs);
    let min_latency = schedule.and_then(|s| s.minimum_latency_secs);
    let override_deadline = schedule.and_then(|s| s.override_deadline_secs);
    let trigger = constraints.is_some_and(|c| !c.triggers.is_empty());

    ensure!(period != Some(0), "periodic_secs must be positive");
    ensure!(
        period.is_some_and(|p| p > 0)
            || trigger
            || min_latency.is_some_and(|d| d > 0)
            || override_deadline.is_some_and(|d| d > 0),
        "expected a positive periodic_secs, minimum_latency_secs, override_deadline_secs, or recurring trigger"
    );
    ensure!(
        flex.is_none_or(|f| period.is_some_and(|p| f < p)),
        "flex must be shorter than period"
    );
    ensure!(
        period.is_some() || override_deadline != Some(0),
        "zero trigger deadline"
    );
    for secs in [period, min_latency, override_deadline]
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
/// Files containing `[owner]` or `[JobOwner]` and runtime-only fields (`argv`,
/// `compartment`) are rejected/skipped.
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
            let spec = match JobSpec::parse_declarative_toml(&content, &stem) {
                Ok(spec) => spec,
                Err(e) => {
                    tracing::warn!(path = %path.display(), error = %e, "parse_declarative_job_failed");
                    continue;
                }
            };
            if let Err(e) = validate_schedule(spec.schedule.as_ref(), spec.constraints.as_ref()) {
                tracing::warn!(path = %path.display(), error = %e, "invalid_declarative_job_schedule");
                continue;
            }
            let service_name = spec.service.as_deref().unwrap_or(&stem);
            let Some(svc) = services.get(service_name) else {
                tracing::warn!(job = %spec.name, service = %service_name, path = %path.display(), "declarative_job_service_missing");
                continue;
            };
            if svc.tty_activate_on_input
                || svc.restart != config::RestartPolicy::No
                || svc.activation_mode == config::ServiceActivationMode::Managed
            {
                tracing::warn!(
                    job = %spec.name,
                    service = %service_name,
                    path = %path.display(),
                    "declarative_job_requires_non_restarting_service"
                );
                continue;
            }
            jobs.push(JobConfig {
                key: format!("{euid}-{}", spec.name),
                spec,
                owner: Some(config::JobOwner {
                    uid: euid,
                    gid: egid,
                    service_uid: Some(service_uid(svc)),
                    compartment: None,
                }),
                persist: false,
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

fn validate_argv_bounds(argv: &[String]) -> Result<()> {
    ensure!(
        argv.len() <= 256 && argv.iter().map(String::len).sum::<usize>() <= 16384,
        "job arguments too large"
    );
    Ok(())
}

impl Daemon {
    fn job_config(&self, mut spec: JobSpec, peer: u32, gid: u32) -> Result<JobConfig> {
        let root = unsafe { libc::geteuid() } == 0;
        ensure!(
            root || peer == unsafe { libc::geteuid() },
            "permission denied"
        );
        spec.normalize();
        mesh::config::validate_service_name(&spec.name).map_err(anyhow::Error::msg)?;
        validate_schedule(spec.schedule.as_ref(), spec.constraints.as_ref())?;
        validate_argv_bounds(&spec.argv)?;

        let mut owner = config::JobOwner {
            uid: peer,
            gid,
            service_uid: None,
            compartment: None,
        };
        if let Some(name) = spec.service.as_deref() {
            ensure!(
                spec.argv.is_empty() && spec.compartment.is_none(),
                "service jobs take no overrides"
            );
            ensure!(
                !compartment::blocked_peer(peer),
                "applications require their own compartment"
            );
            let configs = self.configs.lock();
            let cfg = configs.get(name).context("unknown service")?;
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
        } else {
            ensure!(!spec.argv.is_empty(), "job requires service or argv");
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
            spec.compartment = profile.clone();
            owner.compartment = profile;
        }
        Ok(JobConfig {
            key: format!("{peer}-{}", spec.name),
            spec,
            owner: Some(owner),
            persist: true,
        })
    }

    pub(super) async fn handle_job(&self, request: Request, peer: u32, gid: u32) -> Response {
        let key = |name: &str| format!("{peer}-{name}");
        let result: Result<serde_json::Value> = async {
            match request {
                Request::ScheduleJob(spec) => {
                    let name = spec.name.clone();
                    self.jobs
                        .schedule(self.job_config(spec, peer, gid)?)
                        .await?;
                    self.wake_scheduler();
                    Ok(serde_json::json!({"scheduled": true, "name": name}))
                }
                Request::ListJobs => {
                    Ok(serde_json::json!({"jobs": self.jobs.list(peer).await}))
                }
                Request::CancelJob { name } => {
                    let cancelled = self.jobs.cancel(&key(&name)).await?;
                    self.wake_scheduler();
                    Ok(serde_json::json!({"cancelled": cancelled}))
                }
                Request::EnqueueWork { name, mut work } => {
                    work.enqueued_at.clear();
                    work.delivery_count = 0;
                    ensure!(
                        !work.id.contains(',') && serde_json::to_vec(&work)?.len() <= 1024,
                        "invalid or oversized work item"
                    );
                    self.jobs.enqueue(&key(&name), work).await?;
                    Ok(serde_json::json!({"queued": true}))
                }
                Request::JobFinished {
                    name,
                    reschedule,
                    result,
                } => {
                    self.jobs.report(&key(&name), reschedule, result).await?;
                    Ok(serde_json::json!({"reported": true}))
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
        let Some(owner) = job.owner else {
            return Response::err("missing job owner");
        };
        let euid = unsafe { libc::geteuid() };
        let root = euid == 0;
        let peer = owner.uid;
        if !root && peer != euid {
            return Response::err("permission denied");
        }
        if let Some(name) = job.spec.service.as_deref() {
            let Some(uid) = owner.service_uid else {
                return Response::err("missing service owner");
            };
            if !job.spec.argv.is_empty()
                || owner.compartment.is_some()
                || compartment::blocked_peer(peer)
            {
                return Response::err("invalid service job");
            }
            let request = Request::Start {
                name: name.to_owned(),
                args: vec![],
                env: Default::default(),
                context: None,
            };
            if let Some(denied) = self.check_control_request_hook(&request, peer).await {
                return denied;
            }
            self.start_request_impl(
                name,
                vec![],
                Default::default(),
                None,
                peer,
                owner.gid,
                Some((uid, run)),
            )
            .await
        } else {
            if owner.service_uid.is_some()
                || job.spec.argv.is_empty()
                || validate_argv_bounds(&job.spec.argv).is_err()
                || peer == 0
                || peer == u32::MAX
                || matches!(owner.gid, 0 | u32::MAX)
            {
                return Response::err("invalid argv job identity");
            }
            let mut profile = owner.compartment;
            if compartment::blocked_peer(peer) {
                match compartment::own_profile(peer) {
                    Ok(own) if profile.as_ref().is_none_or(|p| p == &own) => {
                        profile = Some(own);
                    }
                    _ => return Response::err("permission denied"),
                }
            } else if profile.is_some() && !(root && mesh::auth::system_uid() == Some(peer)) {
                return Response::err("permission denied");
            }
            if profile.is_some() && !cfg!(feature = "user-runtime-dir") {
                return Response::err("compartments require user-runtime-dir");
            }
            if let Err(err) =
                compartment::validate_command(profile.as_deref().unwrap_or("self"), &job.spec.argv)
            {
                return Response::err(err.to_string());
            }
            let name = profile
                .as_ref()
                .map(|p| format!("compartment-{p}"))
                .unwrap_or_else(|| format!("job-{peer}"));
            let mut cfg = compartment::detached_config(name, job.spec.argv);
            if profile.is_none() {
                cfg.uid = Some(peer);
                cfg.gid = Some(owner.gid);
                if !root {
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
