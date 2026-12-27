use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::Arc;
#[cfg(feature = "advanced-hooks")]
use std::time::SystemTime;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use mesh::client::{MeshClient, MeshStream, MeshTarget};
#[cfg(feature = "advanced-hooks")]
use mesh::hooks::HookLimits;
use mesh::hooks::{
    HookEvent, HookPolicy, HookResult, HookVerdict, RuleVerdict, TriggerConfig, TriggerRuleConfig,
    TriggerRuleSpec,
};
use mesh::tagged::TaggedRecord;
use serde_json::json;
#[cfg(feature = "advanced-hooks")]
use ssh_mesh::ConnectedClientInfo;
use ssh_mesh::hooks::try_build_node_hooks;
use ssh_mesh::mesh_rest::MeshServiceRegistry;
#[cfg(feature = "advanced-hooks")]
use ssh_mesh::mesh_rest::{MeshService, MeshServiceBackend, MeshServiceEncoding};
use ssh_mesh::router::{
    Caller, ConventionLocator, Destination, Ingress, RouteEntry, RouteError, RouteMatch,
    RoutePolicy, RouteSource, RouteTable, RouteTarget, Router, StreamHandler, StreamRequest,
};
use ssh_mesh::{MeshNode, MeshNodeConfig};
use tokio::sync::Mutex;

struct DummyClient;

#[async_trait::async_trait]
impl MeshClient for DummyClient {
    async fn open_stream(&self, _target: &MeshTarget) -> anyhow::Result<Box<dyn MeshStream>> {
        anyhow::bail!("dummy client")
    }
}

struct OkStreamHandler;

#[async_trait::async_trait]
impl StreamHandler for OkStreamHandler {
    async fn handle(
        &self,
        _request: StreamRequest,
        _stream: Box<dyn MeshStream>,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

#[test]
fn config_rs_loads_triggers_from_yaml_json_and_toml() {
    for (filename, content) in [
        (
            "mesh.yaml",
            r#"
triggers:
  - name: yaml-auth
    trigger: ssh.auth
    priority: 5
    default: allow
    rules:
      - 'user != "blocked"'
      - name: deny-anon
        if: 'method == "none"'
        action: deny
        code: 403
        reason: "none disabled"
    limits:
      max_nodes: 256
"#,
        ),
        (
            "mesh.json",
            r#"{
  "triggers": [
    {
      "name": "json-http",
      "trigger": "http.request",
      "priority": 10,
      "policy": "deny",
      "rules": [
        "path.startsWith(\"/public\")",
        {
          "name": "rate-limit",
          "when": "path == \"/limited\"",
          "verdict": "deny",
          "code": 429,
          "reason": "too many requests"
        }
      ],
      "limits": {
        "max_depth": 12
      }
    }
  ]
}"#,
        ),
        (
            "mesh.toml",
            r#"
[[triggers]]
name = "toml-exec"
trigger = "ssh.exec"
priority = 2
policy = "continue"
rules = [
  { name = "deny-rm", when = 'command.contains("rm -rf")', verdict = "deny", code = 403, reason = "dangerous command" }
]
[triggers.limits]
max_rules = 16
"#,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(filename), content).unwrap();
        let cfg = MeshNode::load_config(dir.path());
        assert_eq!(cfg.triggers.len(), 1, "expected 1 trigger for {filename}");
        assert_eq!(
            cfg.triggers[0].rules.len(),
            if filename == "mesh.toml" { 1 } else { 2 }
        );
    }
}

#[tokio::test]
async fn router_check_async_and_http_request_hooks() {
    let table = Arc::new(RouteTable::new());
    table.set_static(vec![RouteEntry {
        matches: RouteMatch::Host("svc.internal".into()),
        target: RouteTarget::Handler(Arc::new(OkStreamHandler)),
        policy: RoutePolicy::default(),
        source: RouteSource::Static {
            file: "test".into(),
        },
    }]);
    let clients = Arc::new(Mutex::new(HashMap::new()));
    let services = MeshServiceRegistry::default();

    let hooks = try_build_node_hooks(
        table.clone(),
        clients,
        services.clone(),
        &[
            TriggerConfig {
                name: "router-deny-guest".into(),
                trigger: "router.check".into(),
                policy: HookPolicy::Continue,
                rules: vec![TriggerRuleConfig::Detailed(TriggerRuleSpec {
                    when: Some("user == \"guest\"".into()),
                    verdict: Some(RuleVerdict::Deny),
                    code: Some(403),
                    reason: Some("guests cannot route".into()),
                    ..TriggerRuleSpec::default()
                })],
                ..TriggerConfig::default()
            },
            TriggerConfig {
                name: "http-custom-code".into(),
                trigger: "http.request".into(),
                policy: HookPolicy::Continue,
                rules: vec![TriggerRuleConfig::Detailed(TriggerRuleSpec {
                    when: Some("path.startsWith(\"/blocked\")".into()),
                    verdict: Some(RuleVerdict::Deny),
                    code: Some(429),
                    reason: Some("rate limited by cel".into()),
                    ..TriggerRuleSpec::default()
                })],
                ..TriggerConfig::default()
            },
        ],
    )
    .unwrap();

    let router = Arc::new(Router {
        table,
        client: Arc::new(DummyClient),
        locator: Arc::new(ConventionLocator {
            services,
            local_names: vec![],
        }),
        activator: None,
        hooks,
    });

    // router.check allows alice and denies guest asynchronously.
    let alice_req = StreamRequest {
        destination: Destination::Host {
            name: "svc.internal".into(),
            port: Some(80),
        },
        caller: Caller {
            identity: Some("alice".into()),
            ingress: Ingress::Http,
            local: false,
        },
        header: TaggedRecord::default(),
    };
    assert!(router.check_async(&alice_req).await.is_ok());

    let guest_req = StreamRequest {
        destination: Destination::Host {
            name: "svc.internal".into(),
            port: Some(80),
        },
        caller: Caller {
            identity: Some("guest".into()),
            ingress: Ingress::Http,
            local: false,
        },
        header: TaggedRecord::default(),
    };
    assert_eq!(
        router.check_async(&guest_req).await.err(),
        Some(RouteError::Denied)
    );

    // http_ingress::handle enforces http.request custom status code 429 before routing.
    let blocked_http = Request::builder()
        .method("POST")
        .uri("http://svc.internal/blocked/item")
        .body(Body::empty())
        .unwrap();
    let resp = ssh_mesh::http_ingress::handle(
        router.clone(),
        Caller {
            identity: Some("alice".into()),
            ingress: Ingress::Http,
            local: false,
        },
        blocked_http,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    let ok_http = Request::builder()
        .method("POST")
        .uri("http://svc.internal/ok/item")
        .body(Body::empty())
        .unwrap();
    let ok_resp = ssh_mesh::http_ingress::handle(
        router,
        Caller {
            identity: Some("alice".into()),
            ingress: Ingress::Http,
            local: false,
        },
        ok_http,
    )
    .await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[cfg(feature = "advanced-hooks")]
#[tokio::test]
async fn ssh_hooks_and_active_node_calls_and_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let base_dir = dir.path().to_path_buf();
    let triggers = vec![
        TriggerConfig {
            name: "ssh-auth-active".into(),
            trigger: "ssh.auth".into(),
            policy: HookPolicy::Deny,
            limits: Some(HookLimits {
                call_timeout_ms: 250,
                ..HookLimits::default()
            }),
            rules: vec![TriggerRuleConfig::Simple(
                "user == \"alice\" && node.routes({}).count >= 1 && node.services({}).count >= 1"
                    .into(),
            )],
            ..TriggerConfig::default()
        },
        TriggerConfig {
            name: "ssh-exec-guard".into(),
            trigger: "ssh.exec".into(),
            rules: vec![TriggerRuleConfig::Detailed(TriggerRuleSpec {
                when: Some("is_shell || command.contains(\"forbidden\")".into()),
                verdict: Some(RuleVerdict::Deny),
                code: Some(403),
                reason: Some("exec blocked".into()),
                ..TriggerRuleSpec::default()
            })],
            ..TriggerConfig::default()
        },
        TriggerConfig {
            name: "ssh-channel-guard".into(),
            trigger: "ssh.channel_open".into(),
            policy: HookPolicy::Accept,
            rules: vec![TriggerRuleConfig::Simple("port != 23".into())],
            ..TriggerConfig::default()
        },
    ];

    let node = MeshNode::new(
        Some(base_dir.clone()),
        Some(MeshNodeConfig {
            base_dir: Some(base_dir),
            triggers,
            ..Default::default()
        }),
    );
    node.router.table.set_static(vec![RouteEntry {
        matches: RouteMatch::Host("echo.local".into()),
        target: RouteTarget::Handler(Arc::new(OkStreamHandler)),
        policy: RoutePolicy::default(),
        source: RouteSource::Static {
            file: "test".into(),
        },
    }]);
    node.mesh_services.register(
        "echo",
        MeshService {
            backend: MeshServiceBackend::Direct(Arc::new(DummyServiceHandler)),
            encoding: MeshServiceEncoding::TaggedCbor,
            component: "echo".into(),
        },
    );
    node.connected_clients.lock().await.insert(
        1,
        ConnectedClientInfo {
            id: 1,
            user: "alice".into(),
            comment: String::new(),
            options: None,
            remote_forward_listeners: Vec::new(),
            connected_at: SystemTime::now(),
        },
    );

    // ssh.auth invokes active node.routes({}) and node.services({}) sequentially.
    let auth_ok = node
        .hooks
        .fire(
            "ssh.auth",
            &BTreeMap::from([
                ("user".into(), json!("alice")),
                ("method".into(), json!("publickey")),
            ]),
        )
        .await;
    assert_eq!(auth_ok.verdict, HookVerdict::Accept);

    let auth_bad = node
        .hooks
        .fire(
            "ssh.auth",
            &BTreeMap::from([
                ("user".into(), json!("bob")),
                ("method".into(), json!("publickey")),
            ]),
        )
        .await;
    assert!(auth_bad.is_denied());

    // ssh.exec denies interactive shells / forbidden commands while permitting benign execs.
    let exec_bad = node
        .hooks
        .fire(
            "ssh.exec",
            &BTreeMap::from([
                ("user".into(), json!("alice")),
                ("command".into(), json!("run forbidden arg")),
                ("is_shell".into(), json!(false)),
            ]),
        )
        .await;
    assert!(exec_bad.is_denied());

    // ssh.channel_open denylist blocks port 23.
    let chan_bad = node
        .hooks
        .fire(
            "ssh.channel_open",
            &BTreeMap::from([
                ("user".into(), json!("alice")),
                ("host".into(), json!("echo.local")),
                ("port".into(), json!(23)),
            ]),
        )
        .await;
    assert!(chan_bad.is_denied());

    let metrics = node.hooks.metrics();
    assert_eq!(metrics.evaluations, 4);
    assert_eq!(metrics.denials, 3);
    assert!(metrics.active_calls >= 2);
    assert_eq!(metrics.active_call_errors, 0);

    // Atomic reload rejects invalid CEL while leaving existing live triggers intact.
    let err = node
        .try_reload_triggers(&[TriggerConfig {
            name: "invalid-auth".into(),
            trigger: "ssh.auth".into(),
            rules: vec![TriggerRuleConfig::Simple(
                "nonexistent_field == true".into(),
            )],
            ..TriggerConfig::default()
        }])
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("unknown identifier") || err.contains("invalid-auth"),
        "unexpected error: {err}"
    );
    assert!(node.hooks.has_triggers("ssh.exec"));

    // Verify try_build_node_hooks also rejects invalid active calls cleanly.
    let direct_err = try_build_node_hooks(
        node.router.table.clone(),
        node.connected_clients.clone(),
        node.mesh_services.clone(),
        &[TriggerConfig {
            name: "bad".into(),
            trigger: "ssh.auth".into(),
            rules: vec![TriggerRuleConfig::Simple("missing.method({})".into())],
            ..TriggerConfig::default()
        }],
    )
    .unwrap_err()
    .to_string();
    assert!(
        direct_err.contains("unknown") || direct_err.contains("missing"),
        "unexpected error: {direct_err}"
    );
}

#[tokio::test]
async fn mesh_node_try_new_propagates_invalid_cel_trigger_error() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = MeshNodeConfig {
        triggers: vec![
            TriggerConfig {
                name: "valid-exec".into(),
                trigger: "ssh.exec".into(),
                rules: vec![TriggerRuleConfig::Simple("true".into())],
                ..TriggerConfig::default()
            },
            TriggerConfig {
                name: "invalid-auth".into(),
                trigger: "ssh.auth".into(),
                rules: vec![TriggerRuleConfig::Simple("nonexistent_field == 1".into())],
                ..TriggerConfig::default()
            },
        ],
        ..MeshNodeConfig::default()
    };

    let err = match MeshNode::try_new(Some(dir.path().to_path_buf()), Some(cfg)) {
        Ok(_) => panic!("MeshNode::try_new must fail on invalid CEL trigger config"),
        Err(err) => err.to_string(),
    };
    assert!(
        err.contains("invalid-auth") || err.contains("unknown identifier"),
        "unexpected startup error: {err}"
    );
}

#[tokio::test]
async fn ssh_channel_open_hook_enforces_direct_streamlocal() -> anyhow::Result<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let setup = ssh_mesh::test_utils::setup_test_environment(None, false).await?;
    setup.mesh_node.try_reload_triggers(&[TriggerConfig {
        name: "block-secret-uds".into(),
        trigger: "ssh.channel_open".into(),
        policy: HookPolicy::Accept,
        rules: vec![TriggerRuleConfig::Simple(
            "!host.endsWith(\"secret.sock\")".into(),
        )],
        ..TriggerConfig::default()
    }])?;

    let sock_dir = tempfile::tempdir()?;
    let secret_path = sock_dir.path().join("secret.sock");
    let ok_path = sock_dir.path().join("ok.sock");

    let secret_listener = tokio::net::UnixListener::bind(&secret_path)?;
    let secret_accepted = Arc::new(AtomicBool::new(false));
    let secret_flag = secret_accepted.clone();
    let secret_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = secret_listener.accept().await {
            secret_flag.store(true, Ordering::SeqCst);
            let _ = stream.write_all(b"secret").await;
        }
    });

    let ok_listener = tokio::net::UnixListener::bind(&ok_path)?;
    let ok_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = ok_listener.accept().await {
            let _ = stream.write_all(b"ok-banner").await;
            let _ = stream.shutdown().await;
        }
    });

    let key = ssh_mesh::auth::load_or_generate_key(&setup.base_dir);
    let manager = ssh_mesh::sshc::SshClientManager::new(key, Vec::new(), None, None);
    let mut conn_id = None;
    let mut last_err = None;
    for _ in 0..20 {
        match manager
            .connect("127.0.0.1", setup.ssh_port, "testuser", "")
            .await
        {
            Ok(id) => {
                conn_id = Some(id);
                break;
            }
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    let conn_id = conn_id.ok_or_else(|| {
        last_err.unwrap_or_else(|| anyhow::anyhow!("timed out connecting to test ssh server"))
    })?;

    let denied = manager
        .open_streamlocal(conn_id, secret_path.to_str().unwrap())
        .await;
    assert!(
        denied.is_err(),
        "direct-streamlocal to secret.sock should be denied by ssh.channel_open"
    );
    assert!(
        !secret_accepted.load(Ordering::SeqCst),
        "blocked direct-streamlocal must not connect to target UDS"
    );
    secret_task.abort();

    let mut allowed = manager
        .open_streamlocal(conn_id, ok_path.to_str().unwrap())
        .await?;
    let mut buf = Vec::new();
    allowed.read_to_end(&mut buf).await?;
    assert_eq!(buf, b"ok-banner");
    ok_task.await?;

    Ok(())
}

#[cfg(feature = "advanced-hooks")]
struct DummyServiceHandler;

#[cfg(feature = "advanced-hooks")]
#[async_trait::async_trait]
impl mesh::wire::TaggedRecordHandler for DummyServiceHandler {
    async fn handle_record(&self, _record: TaggedRecord) -> anyhow::Result<Option<TaggedRecord>> {
        Ok(None)
    }
}

#[tokio::test]
async fn ssh_admission_hooks_pure_policy() {
    let dir = tempfile::tempdir().unwrap();
    let base_dir = dir.path().to_path_buf();
    let triggers = vec![
        TriggerConfig {
            name: "ssh-auth-allow".into(),
            trigger: "ssh.auth".into(),
            policy: HookPolicy::Deny,
            rules: vec![TriggerRuleConfig::Simple(
                "user == \"alice\" && method == \"publickey\"".into(),
            )],
            ..TriggerConfig::default()
        },
        TriggerConfig {
            name: "ssh-exec-guard".into(),
            trigger: "ssh.exec".into(),
            rules: vec![TriggerRuleConfig::Detailed(TriggerRuleSpec {
                when: Some("is_shell || command.contains(\"forbidden\")".into()),
                verdict: Some(RuleVerdict::Deny),
                code: Some(403),
                reason: Some("exec blocked".into()),
                ..TriggerRuleSpec::default()
            })],
            ..TriggerConfig::default()
        },
        TriggerConfig {
            name: "ssh-channel-guard".into(),
            trigger: "ssh.channel_open".into(),
            policy: HookPolicy::Accept,
            rules: vec![TriggerRuleConfig::Simple("port != 23".into())],
            ..TriggerConfig::default()
        },
    ];

    let node = MeshNode::new(
        Some(base_dir.clone()),
        Some(MeshNodeConfig {
            base_dir: Some(base_dir),
            triggers,
            ..Default::default()
        }),
    );

    let auth_ok = node
        .hooks
        .fire(
            "ssh.auth",
            &BTreeMap::from([
                ("user".into(), json!("alice")),
                ("method".into(), json!("publickey")),
            ]),
        )
        .await;
    assert_eq!(auth_ok.verdict, HookVerdict::Accept);

    let auth_bad = node
        .hooks
        .fire(
            "ssh.auth",
            &BTreeMap::from([
                ("user".into(), json!("bob")),
                ("method".into(), json!("publickey")),
            ]),
        )
        .await;
    assert!(auth_bad.is_denied());

    let exec_bad = node
        .hooks
        .fire(
            "ssh.exec",
            &BTreeMap::from([
                ("user".into(), json!("alice")),
                ("command".into(), json!("run forbidden arg")),
                ("is_shell".into(), json!(false)),
            ]),
        )
        .await;
    assert!(exec_bad.is_denied());
    assert_eq!(exec_bad.deny_reason(), Some("exec blocked"));

    let chan_bad = node
        .hooks
        .fire(
            "ssh.channel_open",
            &BTreeMap::from([
                ("user".into(), json!("alice")),
                ("host".into(), json!("echo.local")),
                ("port".into(), json!(23)),
            ]),
        )
        .await;
    assert!(chan_bad.is_denied());

    // Atomic reload preserves live hooks when a candidate trigger is invalid.
    assert!(
        node.try_reload_triggers(&[TriggerConfig {
            name: "broken-reload".into(),
            trigger: "ssh.auth".into(),
            rules: vec![TriggerRuleConfig::Simple("nonexistent == true".into())],
            ..TriggerConfig::default()
        }])
        .is_err()
    );
    assert!(node.hooks.has_triggers("ssh.exec"));
}

#[cfg(not(feature = "advanced-hooks"))]
#[test]
fn default_policy_mode_rejects_advanced_schema_and_active_calls() {
    for (ext, content) in [
        (
            "yaml",
            "triggers:\n  - name: bad-mode\n    trigger: ssh.auth\n    mode: parallel\n    rules: ['true']\n",
        ),
        (
            "toml",
            "[[triggers]]\nname = 'bad-assign'\ntrigger = 'ssh.auth'\nrules = [{ assign = 'x', when = 'true' }]\n",
        ),
        (
            "json",
            r#"{"triggers":[{"name":"bad-delay","trigger":"ssh.auth","rules":[{"when":"true","after_ms":10}]}]}"#,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("mesh.{ext}"));
        fs::write(&path, content).unwrap();
        let parsed = config::Config::builder()
            .add_source(config::File::from(path))
            .build()
            .and_then(|c| c.try_deserialize::<MeshNodeConfig>());
        assert!(
            parsed.is_err(),
            "expected config deserialization error for {ext}:\n{content}"
        );
    }

    let table = Arc::new(RouteTable::new());
    let clients = Arc::new(Mutex::new(HashMap::new()));
    let services = MeshServiceRegistry::default();
    let keys = tempfile::tempdir().unwrap();
    let node = MeshNode::new(Some(keys.path().to_path_buf()), None);

    for expr in [
        "node.routes({}).count >= 1",
        "mesh_init.start({\"name\": \"svc\"})",
        "call(10, 1, {})",
        "false && call(10, 1, {})",
        "log(\"audit\")",
    ] {
        let cfg = [TriggerConfig {
            name: "disallowed-active-call".into(),
            trigger: "ssh.auth".into(),
            rules: vec![TriggerRuleConfig::Simple(expr.into())],
            ..TriggerConfig::default()
        }];
        assert!(
            try_build_node_hooks(table.clone(), clients.clone(), services.clone(), &cfg).is_err(),
            "try_build_node_hooks must reject `{expr}`"
        );
        assert!(
            node.try_reload_triggers(&cfg).is_err(),
            "try_reload_triggers must reject `{expr}`"
        );
    }
}

#[tokio::test]
async fn rust_async_hook_coexists_with_cel_and_survives_reload() {
    let dir = tempfile::tempdir().unwrap();
    let base_dir = dir.path().to_path_buf();
    let node = MeshNode::new(
        Some(base_dir.clone()),
        Some(MeshNodeConfig {
            base_dir: Some(base_dir),
            triggers: vec![TriggerConfig {
                name: "cel-auth-alice".into(),
                trigger: "ssh.auth".into(),
                priority: 20,
                policy: HookPolicy::Deny,
                rules: vec![TriggerRuleConfig::Simple("user == \"alice\"".into())],
                ..TriggerConfig::default()
            }],
            ..Default::default()
        }),
    );

    node.hooks
        .attach_fn(
            "ssh.auth",
            "rust-override",
            10,
            |event: HookEvent| async move {
                tokio::task::yield_now().await;
                match event.str("user") {
                    Some("ops") => {
                        Ok(HookResult::accept().with_mutation("env.AUTH_ENGINE", json!("rust")))
                    }
                    Some("evil") => Ok(HookResult::deny(403, "blocked by rust async hook")),
                    _ => Ok(HookResult::continue_empty()),
                }
            },
        )
        .unwrap();
    assert!(node.hooks.has_triggers("ssh.auth"));

    let ops = node
        .hooks
        .fire("ssh.auth", &BTreeMap::from([("user".into(), json!("ops"))]))
        .await;
    assert_eq!(ops.verdict, HookVerdict::Accept);
    assert_eq!(ops.mutations.get("env.AUTH_ENGINE"), Some(&json!("rust")));

    let alice = node
        .hooks
        .fire(
            "ssh.auth",
            &BTreeMap::from([("user".into(), json!("alice"))]),
        )
        .await;
    assert_eq!(alice.verdict, HookVerdict::Accept);

    let evil = node
        .hooks
        .fire(
            "ssh.auth",
            &BTreeMap::from([("user".into(), json!("evil"))]),
        )
        .await;
    assert!(evil.is_denied());
    assert_eq!(evil.deny_reason(), Some("blocked by rust async hook"));

    // Reloading CEL configs replaces the priority-20 CEL chain without dropping the Rust hook.
    node.try_reload_triggers(&[TriggerConfig {
        name: "cel-auth-bob".into(),
        trigger: "ssh.auth".into(),
        priority: 20,
        policy: HookPolicy::Deny,
        rules: vec![TriggerRuleConfig::Simple("user == \"bob\"".into())],
        ..TriggerConfig::default()
    }])
    .unwrap();

    let ops_after = node
        .hooks
        .fire("ssh.auth", &BTreeMap::from([("user".into(), json!("ops"))]))
        .await;
    assert_eq!(ops_after.verdict, HookVerdict::Accept);

    let alice_after = node
        .hooks
        .fire(
            "ssh.auth",
            &BTreeMap::from([("user".into(), json!("alice"))]),
        )
        .await;
    assert!(alice_after.is_denied());

    let bob_after = node
        .hooks
        .fire("ssh.auth", &BTreeMap::from([("user".into(), json!("bob"))]))
        .await;
    assert_eq!(bob_after.verdict, HookVerdict::Accept);

    assert!(node.hooks.detach_hook("ssh.auth", "rust-override"));
    let ops_detached = node
        .hooks
        .fire("ssh.auth", &BTreeMap::from([("user".into(), json!("ops"))]))
        .await;
    assert!(ops_detached.is_denied());
}
