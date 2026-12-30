use async_trait::async_trait;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use tokio::sync::Mutex;

use crate::jobs::config::{
    BackoffConfig, ConstraintConfig, JobConfig, JobOwner, JobSpec, NetworkType, PersistedJob,
    ScheduleConfig, WorkResult,
};
use crate::jobs::event::SystemEvent;
use crate::jobs::executor::JobExecutor;
use crate::jobs::scheduler::{JobScheduler, JobState};

struct MockExecutor {
    executed_jobs: Mutex<Vec<String>>,
    fail_next: AtomicU32,
}

impl MockExecutor {
    fn new() -> Self {
        Self {
            executed_jobs: Mutex::new(Vec::new()),
            fail_next: AtomicU32::new(0),
        }
    }
}

#[async_trait]
impl JobExecutor for MockExecutor {
    async fn execute(
        &self,
        job: &JobConfig,
        _work_items: &[crate::jobs::config::WorkItem],
    ) -> anyhow::Result<()> {
        let fails = self.fail_next.load(Ordering::SeqCst);
        if fails > 0 {
            self.fail_next.fetch_sub(1, Ordering::SeqCst);
            anyhow::bail!("Mock failure");
        }
        self.executed_jobs.lock().await.push(job.key.clone());
        Ok(())
    }
}

fn create_base_job(name: &str) -> JobConfig {
    JobConfig {
        key: name.to_string(),
        spec: JobSpec {
            name: name.to_string(),
            service: Some("mock".to_string()),
            schedule: Some(ScheduleConfig::default()),
            constraints: Some(ConstraintConfig::default()),
            backoff: BackoffConfig::default(),
            priority: 500,
            ..Default::default()
        },
        owner: None,
        persist: false,
    }
}

#[tokio::test]
async fn test_schedule_and_cancel() {
    let executor = Arc::new(MockExecutor::new());
    let scheduler = JobScheduler::new("/tmp/mock_jobs", executor);

    let job = create_base_job("test1");
    scheduler.schedule(job).await.unwrap();

    let jobs = scheduler.jobs.lock().await;
    assert!(jobs.contains_key("test1"));
    assert_eq!(jobs.get("test1").unwrap().state, JobState::Pending);
    drop(jobs);

    scheduler.cancel("test1").await.unwrap();
    let jobs = scheduler.jobs.lock().await;
    assert!(!jobs.contains_key("test1"));
}

#[tokio::test]
async fn test_constraint_charging() {
    let executor = Arc::new(MockExecutor::new());
    let scheduler = JobScheduler::new("/tmp/mock_jobs", executor.clone());

    let mut job = create_base_job("charge_job");
    job.spec.constraints.as_mut().unwrap().requires_charging = true;
    scheduler.schedule(job).await.unwrap();

    // Not charging - shouldn't start
    scheduler
        .on_event(SystemEvent::IdleChanged { is_idle: true })
        .await
        .unwrap();
    assert!(executor.executed_jobs.lock().await.is_empty());

    // Charging - should start
    scheduler
        .on_event(SystemEvent::ChargingChanged { is_charging: true })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(executor.executed_jobs.lock().await.len(), 1);
}

#[tokio::test]
async fn test_constraint_network() {
    let executor = Arc::new(MockExecutor::new());
    let scheduler = JobScheduler::new("/tmp/mock_jobs", executor.clone());

    let mut job = create_base_job("net_job");
    job.spec.constraints.as_mut().unwrap().network_type = Some(NetworkType::Unmetered);
    scheduler.schedule(job).await.unwrap();

    // Any network (e.g. Cellular) - shouldn't start
    scheduler
        .on_event(SystemEvent::NetworkChanged {
            network_type: NetworkType::Cellular,
            connected: true,
        })
        .await
        .unwrap();
    assert!(executor.executed_jobs.lock().await.is_empty());

    // Unmetered network - should start
    scheduler
        .on_event(SystemEvent::NetworkChanged {
            network_type: NetworkType::Unmetered,
            connected: true,
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(executor.executed_jobs.lock().await.len(), 1);
}

#[tokio::test]
async fn test_minimum_latency() {
    let executor = Arc::new(MockExecutor::new());
    let scheduler = JobScheduler::new("/tmp/mock_jobs", executor.clone());

    let mut job = create_base_job("latency_job");
    job.spec.schedule.as_mut().unwrap().minimum_latency_secs = Some(3600); // 1 hour
    scheduler.schedule(job).await.unwrap();

    // All constraints met (none), but latency not elapsed
    scheduler.on_event(SystemEvent::TimerTick).await.unwrap();
    assert!(executor.executed_jobs.lock().await.is_empty());

    // Hack: manually advance time in the scheduler's job entry
    let mut jobs = scheduler.jobs.lock().await;
    let entry = jobs.get_mut("latency_job").unwrap();
    entry.next_eligible = Some(JobScheduler::now_secs() - 10);
    drop(jobs);

    scheduler.on_event(SystemEvent::TimerTick).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(executor.executed_jobs.lock().await.len(), 1);
}

#[tokio::test]
async fn test_override_deadline() {
    let executor = Arc::new(MockExecutor::new());
    let scheduler = JobScheduler::new("/tmp/mock_jobs", executor.clone());

    let mut job = create_base_job("deadline_job");
    job.spec.constraints.as_mut().unwrap().requires_charging = true; // Never met
    job.spec.schedule.as_mut().unwrap().override_deadline_secs = Some(10);
    scheduler.schedule(job).await.unwrap();

    // Deadline not passed, charging not met
    scheduler.on_event(SystemEvent::TimerTick).await.unwrap();
    assert!(executor.executed_jobs.lock().await.is_empty());

    // Hack: manipulate scheduled_at to simulate deadline passing
    let mut jobs = scheduler.jobs.lock().await;
    let entry = jobs.get_mut("deadline_job").unwrap();
    entry.clock -= std::time::Duration::from_secs(20);
    drop(jobs);

    scheduler.on_event(SystemEvent::TimerTick).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(executor.executed_jobs.lock().await.len(), 1); // Started despite not charging
}

#[tokio::test]
async fn test_pubsub_event_triggers() {
    let executor = Arc::new(MockExecutor::new());
    let scheduler = JobScheduler::new("/tmp/mock_jobs", executor.clone());

    let mut job = create_base_job("pubsub_job");
    job.spec
        .constraints
        .as_mut()
        .unwrap()
        .triggers
        .push("my_custom_event".to_string());
    scheduler.schedule(job).await.unwrap();

    // Wrong event
    scheduler
        .on_event(SystemEvent::CustomCondition {
            key: "wrong_event".to_string(),
            value: true,
        })
        .await
        .unwrap();
    assert!(executor.executed_jobs.lock().await.is_empty());

    // Right event, but value false (doesn't trigger)
    scheduler
        .on_event(SystemEvent::CustomCondition {
            key: "my_custom_event".to_string(),
            value: false,
        })
        .await
        .unwrap();
    assert!(executor.executed_jobs.lock().await.is_empty());

    // Right event, value true - should trigger
    scheduler
        .on_event(SystemEvent::CustomCondition {
            key: "my_custom_event".to_string(),
            value: true,
        })
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert_eq!(executor.executed_jobs.lock().await.len(), 1);
}

#[tokio::test]
async fn test_priority_ordering() {
    let executor = Arc::new(MockExecutor::new());
    let scheduler = JobScheduler::new("/tmp/mock_jobs", executor.clone());

    let mut job1 = create_base_job("low_priority");
    job1.spec.priority = 1000;
    scheduler.schedule(job1).await.unwrap();

    let mut job2 = create_base_job("high_priority");
    job2.spec.priority = 10;
    scheduler.schedule(job2).await.unwrap();

    scheduler.on_event(SystemEvent::TimerTick).await.unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let jobs = executor.executed_jobs.lock().await;
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0], "high_priority");
    assert_eq!(jobs[1], "low_priority");
}

#[tokio::test]
async fn test_periodic_flex() {
    let executor = Arc::new(MockExecutor::new());
    let scheduler = JobScheduler::new("/tmp/mock_jobs", executor.clone());

    let mut job = create_base_job("periodic_job");
    job.spec.schedule.as_mut().unwrap().periodic_secs = Some(3600);
    job.spec.schedule.as_mut().unwrap().flex_secs = Some(600); // 10 minutes flex
    scheduler.schedule(job).await.unwrap();

    // Complete the first run
    scheduler
        .job_finished("periodic_job", false, None)
        .await
        .unwrap();

    let jobs = scheduler.jobs.lock().await;
    let entry = jobs.get("periodic_job").unwrap();
    // 3600 - 600 = 3000 seconds latency
    let expected = JobScheduler::now_secs() + 3000;
    assert!(
        entry.next_eligible.unwrap() >= expected - 1
            && entry.next_eligible.unwrap() <= expected + 1
    );
}

#[tokio::test]
async fn supervised_runs_retry_only_the_current_generation_and_keep_late_work() {
    let dir = tempfile::tempdir().unwrap();
    let scheduler = JobScheduler::managed(dir.path());
    let mut job = create_base_job("events");
    job.spec
        .constraints
        .as_mut()
        .unwrap()
        .triggers
        .push("sync".into());
    let event = || SystemEvent::CustomCondition {
        key: "sync".into(),
        value: true,
    };
    let work = |id: &str| serde_json::from_value(serde_json::json!({"id":id})).unwrap();
    scheduler.schedule(job.clone()).await.unwrap();
    let (_, old) = scheduler.claim(event()).await.pop().unwrap();
    scheduler.cancel("events").await.unwrap();
    scheduler.schedule(job).await.unwrap();
    scheduler.enqueue("events", work("first")).await.unwrap();
    let (_, run) = scheduler.claim(event()).await.pop().unwrap();
    scheduler.exited(old, false).await.unwrap();
    scheduler.report("events", true, None).await.unwrap();
    assert!(scheduler.claim(event()).await.is_empty());
    scheduler.exited(run, false).await.unwrap();
    assert!(scheduler.deadline().await.is_some());
    scheduler.jobs.lock().await.get_mut("events").unwrap().clock -=
        std::time::Duration::from_secs(2);
    let (_, retry) = scheduler.claim(SystemEvent::TimerTick).await.pop().unwrap();
    assert_eq!(retry.work[0].id, "first");
    scheduler.enqueue("events", work("second")).await.unwrap();
    scheduler.exited(retry, false).await.unwrap();
    assert!(scheduler.deadline().await.is_none());
    let (_, next) = scheduler.claim(event()).await.pop().unwrap();
    assert_eq!(next.work.len(), 1);
    assert_eq!(next.work[0].id, "second");
}

#[tokio::test]
async fn test_programmatic_job_registration() {
    // 1. Create a custom executor that runs a local function instead of spawning a process
    struct LocalFunctionExecutor {
        executed: Arc<Mutex<bool>>,
    }

    #[async_trait]
    impl JobExecutor for LocalFunctionExecutor {
        async fn execute(
            &self,
            job: &JobConfig,
            _work_items: &[crate::jobs::config::WorkItem],
        ) -> anyhow::Result<()> {
            if job.key == "programmatic_job" {
                let mut exec = self.executed.lock().await;
                *exec = true;
                println!("Local function executed for job: {}", job.key);
            }
            Ok(())
        }
    }

    let executed = Arc::new(Mutex::new(false));
    let executor = Arc::new(LocalFunctionExecutor {
        executed: executed.clone(),
    });

    let scheduler = JobScheduler::new("/tmp/mock_programmatic_jobs", executor);

    let mut job = create_base_job("programmatic_job");
    let mut constraints = ConstraintConfig::default();
    constraints
        .triggers
        .push("my_programmatic_event".to_string());
    job.spec.constraints = Some(constraints);

    scheduler.schedule(job).await.unwrap();

    let event = SystemEvent::CustomCondition {
        key: "my_programmatic_event".to_string(),
        value: true,
    };
    let started = scheduler.on_event(event).await.unwrap();
    assert!(started.contains(&"programmatic_job".to_string()));

    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    assert!(*executed.lock().await);
}

#[tokio::test]
async fn persisted_job_writes_minimal_private_toml_and_rejects_tampering() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let jobs_dir = dir.path().join("jobs");
    let scheduler = JobScheduler::managed(&jobs_dir);
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let key = format!("{uid}-sync");
    let job = JobConfig {
        key: key.clone(),
        spec: JobSpec {
            name: "sync".into(),
            argv: vec!["/bin/true".into()],
            schedule: Some(ScheduleConfig {
                periodic_secs: Some(60),
                ..Default::default()
            }),
            ..Default::default()
        },
        owner: Some(JobOwner {
            uid,
            gid,
            service_uid: None,
            compartment: None,
        }),
        persist: true,
    };
    scheduler.schedule(job).await.unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&jobs_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let path = jobs_dir.join(format!("{key}.toml"));
    assert_eq!(
        std::fs::symlink_metadata(&path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(raw.contains("[owner]"));
    assert!(raw.contains("[spec]"));
    assert!(!raw.contains("[Service]"));
    assert!(!raw.contains("CapabilityBoundingSet"));

    // Filename UID mismatch must be rejected.
    let mismatch = jobs_dir.join(format!("{}-sync.toml", uid + 1));
    std::fs::copy(&path, &mismatch).unwrap();
    std::fs::set_permissions(&mismatch, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(PersistedJob::load(&mismatch).await.is_err());

    // Symlink must be rejected.
    let link = jobs_dir.join(format!("{uid}-link.toml"));
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(PersistedJob::load(&link).await.is_err());

    // Reload loads only the valid persisted job.
    let reloaded = JobScheduler::managed(&jobs_dir);
    reloaded.check_jobs().await.unwrap();
    assert_eq!(reloaded.list(uid).await.len(), 1);
    assert_eq!(reloaded.list(uid).await[0]["name"], serde_json::json!("sync"));
}

#[tokio::test]
async fn persisted_oneshot_cleans_up_on_completion_and_max_retries() {
    let dir = tempfile::tempdir().unwrap();
    let jobs_dir = dir.path().join("jobs");
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };

    let scheduler = JobScheduler::managed(&jobs_dir);
    let key = format!("{uid}-once");
    let job = JobConfig {
        key: key.clone(),
        spec: JobSpec {
            name: "once".into(),
            argv: vec!["/bin/true".into()],
            schedule: Some(ScheduleConfig {
                minimum_latency_secs: Some(1),
                ..Default::default()
            }),
            save_result: true,
            ..Default::default()
        },
        owner: Some(JobOwner {
            uid,
            gid,
            service_uid: None,
            compartment: None,
        }),
        persist: true,
    };
    scheduler.schedule(job).await.unwrap();
    let work = serde_json::from_value(serde_json::json!({"id":"w1"})).unwrap();
    scheduler.enqueue(&key, work).await.unwrap();
    scheduler.jobs.lock().await.get_mut(&key).unwrap().next_eligible = None;
    let (_, run) = scheduler.claim(SystemEvent::TimerTick).await.pop().unwrap();
    let res: WorkResult = serde_json::from_value(serde_json::json!({
        "data": {"ok": "1"},
        "blob": "hex:deadbeef",
    }))
    .unwrap();
    assert_eq!(res.blob, vec![0xde, 0xad, 0xbe, 0xef]);
    scheduler.report(&key, false, Some(res)).await.unwrap();
    scheduler.exited(run, false).await.unwrap();

    assert!(!jobs_dir.join(format!("{key}.toml")).exists());
    assert!(!jobs_dir.join(&key).join("work").exists());
    assert!(
        jobs_dir
            .join(&key)
            .join("completed")
            .join("w1_result.toml")
            .exists()
    );
    let reloaded = JobScheduler::managed(&jobs_dir);
    reloaded.check_jobs().await.unwrap();
    assert!(reloaded.list(uid).await.is_empty());

    // Failure past max_retries also cleans up persisted state.
    let fail_key = format!("{uid}-fail");
    let fail_job = JobConfig {
        key: fail_key.clone(),
        spec: JobSpec {
            name: "fail".into(),
            argv: vec!["/bin/false".into()],
            schedule: Some(ScheduleConfig {
                periodic_secs: Some(60),
                ..Default::default()
            }),
            backoff: BackoffConfig {
                initial_secs: 1,
                max_retries: Some(0),
                ..Default::default()
            },
            ..Default::default()
        },
        owner: Some(JobOwner {
            uid,
            gid,
            service_uid: None,
            compartment: None,
        }),
        persist: true,
    };
    scheduler.schedule(fail_job).await.unwrap();
    let (_, run) = scheduler
        .claim(SystemEvent::TimerTick)
        .await
        .pop()
        .unwrap();
    scheduler.exited(run, true).await.unwrap();
    assert!(!jobs_dir.join(format!("{fail_key}.toml")).exists());
}

#[test]
fn declarative_job_toml_parser_enforces_rules_and_legacy_fallback() {
    let spec = JobSpec::parse_declarative_toml(
        "[schedule]\nperiodic_secs = 43200\n[backoff]\nmax_retries = 5\n",
        "acme",
    )
    .unwrap();
    assert_eq!(spec.name, "acme");
    assert_eq!(spec.service.as_deref(), Some("acme"));
    assert_eq!(spec.schedule.unwrap().periodic_secs, Some(43200));
    assert_eq!(spec.backoff.initial_secs, 1);
    assert_eq!(spec.backoff.max_retries, Some(5));

    // Legacy [Service] + [Schedule] still works, ignoring [Service].
    let legacy = JobSpec::parse_declarative_toml(
        "[Service]\nExecStart = \"/bin/ignored\"\n[Schedule]\nperiodic_secs = 300\n",
        "legacy",
    )
    .unwrap();
    assert_eq!(legacy.service.as_deref(), Some("legacy"));
    assert_eq!(legacy.schedule.unwrap().periodic_secs, Some(300));

    // Reject [owner], [JobOwner], argv, and compartment.
    assert!(JobSpec::parse_declarative_toml("[owner]\nuid = 1000\ngid = 1000\n", "a").is_err());
    assert!(JobSpec::parse_declarative_toml("[JobOwner]\nuid = 1000\ngid = 1000\n", "a").is_err());
    assert!(JobSpec::parse_declarative_toml("argv = [\"/bin/true\"]\n", "a").is_err());
    assert!(JobSpec::parse_declarative_toml("compartment = \"mail\"\n", "a").is_err());
}

#[tokio::test]
async fn persisted_oneshot_preserves_work_enqueued_while_running() {
    let dir = tempfile::tempdir().unwrap();
    let jobs_dir = dir.path().join("jobs");
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let key = format!("{uid}-once-late");

    let scheduler = JobScheduler::managed(&jobs_dir);
    let job = JobConfig {
        key: key.clone(),
        spec: JobSpec {
            name: "once-late".into(),
            argv: vec!["/bin/true".into()],
            schedule: Some(ScheduleConfig {
                minimum_latency_secs: Some(1),
                ..Default::default()
            }),
            ..Default::default()
        },
        owner: Some(JobOwner {
            uid,
            gid,
            service_uid: None,
            compartment: None,
        }),
        persist: true,
    };
    scheduler.schedule(job).await.unwrap();
    let w1 = serde_json::from_value(serde_json::json!({"id":"w1"})).unwrap();
    let w2 = serde_json::from_value(serde_json::json!({"id":"w2"})).unwrap();
    let w3 = serde_json::from_value(serde_json::json!({"id":"w3"})).unwrap();
    scheduler.enqueue(&key, w1).await.unwrap();
    scheduler.jobs.lock().await.get_mut(&key).unwrap().next_eligible = None;
    let (_, run1) = scheduler.claim(SystemEvent::TimerTick).await.pop().unwrap();
    assert_eq!(run1.work.len(), 1);
    assert_eq!(run1.work[0].id, "w1");

    // Enqueue w2 while run1 is in flight.
    scheduler.enqueue(&key, w2).await.unwrap();
    scheduler.exited(run1, false).await.unwrap();

    // Job stays pending with w2 preserved on disk.
    let job_file = jobs_dir.join(format!("{key}.toml"));
    let work_dir = jobs_dir.join(&key).join("work");
    assert!(job_file.exists());
    assert!(!work_dir.join("w1.toml").exists());
    assert!(work_dir.join("w2.toml").exists());
    {
        let jobs = scheduler.jobs.lock().await;
        let entry = jobs.get(&key).unwrap();
        assert_eq!(entry.state, JobState::Pending);
        assert_eq!(entry.work_items.len(), 1);
        assert_eq!(entry.work_items[0].id, "w2");
    }

    // Reload sees the persisted job and w2.
    let reloaded = JobScheduler::managed(&jobs_dir);
    reloaded.check_jobs().await.unwrap();
    assert_eq!(reloaded.list(uid).await[0]["work_count"], 1);
    reloaded.jobs.lock().await.get_mut(&key).unwrap().next_eligible = None;
    let (_, run2) = reloaded.claim(SystemEvent::TimerTick).await.pop().unwrap();
    assert_eq!(run2.work[0].id, "w2");
    reloaded.exited(run2, false).await.unwrap();
    assert!(!job_file.exists());
    assert!(!work_dir.exists());

    // Re-enqueuing w3 onto the Completed persisted job re-persists the job definition.
    reloaded.enqueue(&key, w3).await.unwrap();
    assert!(job_file.exists());
    assert!(work_dir.join("w3.toml").exists());
    let reloaded2 = JobScheduler::managed(&jobs_dir);
    reloaded2.check_jobs().await.unwrap();
    assert_eq!(reloaded2.list(uid).await.len(), 1);
    assert_eq!(reloaded2.list(uid).await[0]["work_count"], 1);
}

#[tokio::test]
async fn cancel_declarative_job_does_not_let_reconcile_overwrite_replacement_runtime_job() {
    let dir = tempfile::tempdir().unwrap();
    let scheduler = JobScheduler::managed(dir.path().join("jobs"));
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let key = format!("{uid}-shared");

    let decl = |period| JobConfig {
        key: key.clone(),
        spec: JobSpec {
            name: "shared".into(),
            service: Some("svc".into()),
            schedule: Some(ScheduleConfig {
                periodic_secs: Some(period),
                ..Default::default()
            }),
            ..Default::default()
        },
        owner: Some(JobOwner {
            uid,
            gid,
            service_uid: Some(uid),
            compartment: None,
        }),
        persist: false,
    };
    let runtime = JobConfig {
        key: key.clone(),
        spec: JobSpec {
            name: "shared".into(),
            argv: vec!["/bin/true".into()],
            schedule: Some(ScheduleConfig {
                periodic_secs: Some(999),
                ..Default::default()
            }),
            ..Default::default()
        },
        owner: Some(JobOwner {
            uid,
            gid,
            service_uid: None,
            compartment: None,
        }),
        persist: false,
    };

    assert_eq!(scheduler.reconcile_declarative(vec![decl(60)]).await, (1, 0, 0));
    assert!(scheduler.cancel(&key).await.unwrap());
    scheduler.schedule(runtime.clone()).await.unwrap();

    // Updating or removing the declarative definition must leave the runtime job intact.
    assert_eq!(scheduler.reconcile_declarative(vec![decl(120)]).await, (0, 0, 0));
    assert_eq!(scheduler.jobs.lock().await.get(&key).unwrap().config, runtime);
    assert_eq!(scheduler.reconcile_declarative(vec![]).await, (0, 0, 0));
    assert_eq!(scheduler.jobs.lock().await.get(&key).unwrap().config, runtime);
}
