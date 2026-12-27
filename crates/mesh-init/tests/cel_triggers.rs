use std::collections::HashMap;
use std::fs;
#[cfg(feature = "advanced-hooks")]
use std::sync::Arc;

use mesh::config::parse_service;
use mesh::hooks::{HookVerdict, cel_cbor_to_json};
use mesh::protocol::Request;
use mesh_init::config::{ConfigDirEntry, apply_config_dir_policy};
use mesh_init::daemon::{Daemon, DaemonConfig};
use mesh_init::hooks::extract_env_mutations;

fn current_uid() -> u32 {
    // SAFETY: getuid has no failure conditions or invariants.
    unsafe { libc::getuid() }
}

fn current_gid() -> u32 {
    // SAFETY: getgid has no failure conditions or invariants.
    unsafe { libc::getgid() }
}

#[cfg(feature = "advanced-hooks")]
#[tokio::test]
async fn control_request_and_active_mesh_init_calls() {
    let dir = tempfile::tempdir().unwrap();
    let policy_toml = format!(
        r#"
[Service]
ExecStart = "/bin/sleep 10"
User = "{uid}"

[[Trigger]]
name = "deny_blocked_start"
trigger = "control.request"
priority = 10
policy = "continue"
fail_closed = true
rules = [
  {{ name = "block_forbidden", when = 'action == "start" && service == "forbidden"', verdict = "deny", code = 403, reason = "blocked by cel policy" }},
  {{ name = "query_status", assign = "st", when = 'action == "status" && mesh_init.status({{}}).total >= 0' }},
  {{ name = "allow_checked_status", when = 'action == "status" && st == true', verdict = "accept" }},
]
"#,
        uid = current_uid()
    );
    fs::write(dir.path().join("policy.toml"), &policy_toml).unwrap();

    let sock = dir.path().join("mesh.sock");
    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: sock.to_string_lossy().into_owned(),
    });

    // Reload compiles triggers atomically from the config dir.
    let reload_resp = daemon
        .handle_request(Request::Reload, current_uid(), current_gid())
        .await;
    assert!(
        reload_resp.success,
        "reload failed: {:?}",
        reload_resp.error
    );
    assert!(daemon.hooks.has_triggers("control.request"));

    // Forbidden service start is denied before touching process state.
    let denied = daemon
        .handle_request(
            Request::Start {
                name: "forbidden".to_owned(),
                args: Vec::new(),
                env: HashMap::new(),
                context: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(!denied.success);
    assert!(
        denied
            .error
            .as_deref()
            .is_some_and(|e| e.contains("blocked by cel policy")),
        "unexpected error: {:?}",
        denied.error
    );

    // Status request executes active async `mesh_init.status({})` and succeeds.
    let status_resp = daemon
        .handle_request(Request::Status { name: None }, current_uid(), current_gid())
        .await;
    assert!(
        status_resp.success,
        "status denied: {:?}",
        status_resp.error
    );

    // Non-blocking async caller weak-ref drops cleanly after Daemon drops.
    let weak_hooks = Arc::clone(&daemon.hooks);
    drop(daemon);
    let mut fields = std::collections::BTreeMap::new();
    fields.insert("action".into(), serde_json::json!("status"));
    let post_drop = weak_hooks.fire("control.request", &fields).await;
    assert!(post_drop.is_denied());
}

#[tokio::test]
async fn atomic_reload_preserves_existing_hooks_and_pre_start_denies() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("svc.toml");
    let out_file = dir.path().join("env.out");

    let valid_toml = format!(
        r#"
[Service]
ExecStart = "/bin/sh -c 'printf %s \"$HOOK_TAG\" > {out}'"
Restart = "no"

[[Trigger]]
name = "pre_start_policy"
trigger = "service.pre_start"
rules = [
  {{ name = "deny_bad_env", when = 'service == "blocked"', verdict = "deny", code = 403, reason = "pre_start denied" }},
  {{ name = "set_safe_env", when = 'service == "svc"', verdict = "continue", set = {{ "env.HOOK_TAG" = "injected", "env.LD_PRELOAD" = "/tmp/evil.so" }} }},
]
"#,
        out = out_file.display()
    );
    fs::write(&cfg_path, &valid_toml).unwrap();

    let sock = dir.path().join("mesh.sock");
    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: sock.to_string_lossy().into_owned(),
    });
    let r1 = daemon
        .handle_request(Request::Reload, current_uid(), current_gid())
        .await;
    assert!(r1.success, "initial reload failed: {:?}", r1.error);

    // Attempt reloading a malformed CEL trigger (unknown identifier).
    fs::write(
        dir.path().join("bad.toml"),
        r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "broken"
trigger = "service.pre_start"
rules = ["nonexistent_field == true"]
"#,
    )
    .unwrap();

    let bad_reload = daemon
        .handle_request(Request::Reload, current_uid(), current_gid())
        .await;
    assert!(
        !bad_reload.success,
        "reload with invalid CEL should be rejected"
    );
    assert!(
        bad_reload
            .error
            .as_deref()
            .is_some_and(|e| e.contains("reload triggers")),
        "unexpected reload error: {:?}",
        bad_reload.error
    );

    // Original triggers remain intact and functional.
    let mut fields = std::collections::BTreeMap::new();
    fields.insert("service".into(), serde_json::json!("svc"));
    let outcome = daemon.hooks.fire("service.pre_start", &fields).await;
    assert_eq!(outcome.verdict, HookVerdict::Continue);
    let safe_env = extract_env_mutations(&outcome.mutations);
    assert_eq!(
        safe_env.get("HOOK_TAG").map(String::as_str),
        Some("injected")
    );
    assert!(!safe_env.contains_key("LD_PRELOAD"));
}

#[test]
fn non_root_config_dir_policy_strips_triggers() {
    let toml = r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "user_hook"
trigger = "control.request"
rules = ["true"]
"#;
    let mut non_root_cfg = parse_service(toml, Some("user-svc")).unwrap();
    assert_eq!(non_root_cfg.triggers.len(), 1);
    let non_root_entry = ConfigDirEntry {
        uid: Some(1000),
        ..ConfigDirEntry::plain("/tmp/u")
    };
    apply_config_dir_policy(&mut non_root_cfg, &non_root_entry);
    assert!(
        non_root_cfg.triggers.is_empty(),
        "non-root uid-scoped config_dir must strip triggers"
    );

    let mut root_cfg = parse_service(toml, Some("root-svc")).unwrap();
    let root_entry = ConfigDirEntry {
        uid: Some(0),
        ..ConfigDirEntry::plain("/tmp/r")
    };
    apply_config_dir_policy(&mut root_cfg, &root_entry);
    assert_eq!(root_cfg.triggers.len(), 1);
    // Sanity check Part 1 wire decoder helper import stays exercised cleanly.
    assert_eq!(cel_cbor_to_json(&[0xfa]).unwrap(), serde_json::json!(true));
}

#[cfg(feature = "advanced-hooks")]
#[tokio::test]
async fn external_event_injection_triggers_cel_actions_and_enforces_auth() {
    let dir = tempfile::tempdir().unwrap();
    let mode_file = dir.path().join("load_mode.txt");

    let worker_toml = format!(
        r#"
[Service]
ExecStart = "/bin/sh -c 'printf %s \"$LOAD_MODE\" > {mode}; exec sleep 10'"
Restart = "no"
StandardOutput = "null"
StandardError = "null"

[Environment]
NOTIFY_SOCKET = "none"

[[Trigger]]
name = "react_high_load"
on = "event"
priority = 10
rules = [
  {{ name = "start_worker_on_high_load", when = 'name == "high_load" && data.load1 >= 8 && mesh_init.start({{"name": "worker", "env": {{"LOAD_MODE": "throttled"}}}}).ok', verdict = "accept" }},
  {{ name = "stop_worker_on_normal", when = 'name == "load_normal" && mesh_init.stop({{"name": "worker"}}).ok', verdict = "accept" }},
]
"#,
        mode = mode_file.display()
    );
    fs::write(dir.path().join("worker.toml"), worker_toml).unwrap();

    let sock = dir.path().join("mesh.sock");
    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: sock.to_string_lossy().into_owned(),
    });
    let reload_resp = daemon
        .handle_request(Request::Reload, current_uid(), current_gid())
        .await;
    assert!(reload_resp.success, "{reload_resp:?}");
    assert!(daemon.hooks.has_triggers("event"));

    // Unprivileged UID must not be allowed to inject events into root/daemon CEL rules.
    let unauthorized = daemon
        .handle_request(
            Request::Event {
                name: Some("high_load".into()),
                source: Some("untrusted".into()),
                data: Some(serde_json::json!({ "load1": 16 })),
                event: None,
            },
            current_uid().saturating_add(1),
            current_gid(),
        )
        .await;
    assert!(!unauthorized.success);
    assert!(
        unauthorized
            .error
            .as_deref()
            .is_some_and(|e| e.contains("permission denied")),
        "unexpected error: {:?}",
        unauthorized.error
    );

    // Authorized high_load event invokes mesh_init.start with extra env.
    let triggered = daemon
        .handle_request(
            Request::Event {
                name: Some("high_load".into()),
                source: Some("monitor".into()),
                data: Some(serde_json::json!({ "load1": 12 })),
                event: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(triggered.success, "{triggered:?}");
    let data = triggered.data.as_ref().unwrap();
    assert_eq!(data["name"], "high_load");
    assert_eq!(data["source"], "monitor");
    assert_eq!(data["verdict"], "accept");
    assert_eq!(data["chains_evaluated"], 1);
    assert_eq!(data["device_dispatched"], false);

    let pid = daemon
        .services
        .lock()
        .get("worker")
        .and_then(|p| p.pid)
        .expect("worker started by CEL event hook");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Ok(content) = fs::read_to_string(&mode_file)
            && content == "throttled"
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "worker did not write LOAD_MODE env"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Returning load_normal event stops the worker via CEL active call.
    let stop_event = daemon
        .handle_request(
            Request::Event {
                name: Some("load_normal".into()),
                source: Some("monitor".into()),
                data: Some(serde_json::json!({ "load1": 1 })),
                event: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(stop_event.success, "{stop_event:?}");
    let mut status = 0;
    let _ = unsafe { libc::waitpid(pid as i32, &mut status, 0) };
    daemon.prepare_for_exec(true).await;
}

#[cfg(feature = "advanced-hooks")]
#[tokio::test]
async fn device_event_injection_broadcasts_and_runs_device_cel_triggers() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("usb_started.txt");

    let usb_toml = format!(
        r#"
[Service]
ExecStart = "/bin/sh -c 'printf ok > {marker}; exec sleep 10'"
Restart = "no"
StandardOutput = "null"
StandardError = "null"

[Environment]
NOTIFY_SOCKET = "none"

[[Trigger]]
name = "usb_tty_attach"
on = "device.event"
rules = [
  {{ name = "start_usb_handler", when = 'action == "add" && subsystem == "tty" && properties["ID_VENDOR_ID"] == "10c4" && mesh_init.start({{"name": "usb"}}).ok', verdict = "accept" }},
]
"#,
        marker = marker.display()
    );
    fs::write(dir.path().join("usb.toml"), usb_toml).unwrap();

    let sock = dir.path().join("mesh.sock");
    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: sock.to_string_lossy().into_owned(),
    });
    assert!(
        daemon
            .handle_request(Request::Reload, current_uid(), current_gid())
            .await
            .success
    );
    assert!(daemon.hooks.has_triggers("device.event"));

    let mut device_rx = daemon.device_event_tx.subscribe();

    // Non-matching device event broadcasts, but does not start usb service.
    let other_dev = daemon
        .handle_request(
            Request::Event {
                name: Some("device.event".into()),
                source: None,
                data: Some(serde_json::json!({
                    "action": "add",
                    "subsystem": "tty",
                    "devname": "ttyUSB9",
                    "properties": { "ID_VENDOR_ID": "0403" }
                })),
                event: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(other_dev.success, "{other_dev:?}");
    assert_eq!(other_dev.data.as_ref().unwrap()["device_dispatched"], true);
    let broadcast_other = device_rx.recv().await.unwrap();
    assert_eq!(broadcast_other.devname.as_deref(), Some("/dev/ttyUSB9"));
    assert!(!daemon.services.lock().contains_key("usb"));

    // Legacy envelope format `event = {...}` with matching vendor ID starts usb service.
    let attach_resp = daemon
        .handle_request(
            Request::Event {
                name: None,
                source: None,
                data: None,
                event: Some(serde_json::json!({
                    "name": "device.event",
                    "source": "udev",
                    "data": {
                        "action": "add",
                        "subsystem": "tty",
                        "devname": "/dev/ttyUSB0",
                        "devlinks": ["/dev/serial/by-id/usb-CP2102-if00"],
                        "properties": { "ID_VENDOR_ID": "10c4" }
                    }
                })),
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(attach_resp.success, "{attach_resp:?}");
    let body = attach_resp.data.as_ref().unwrap();
    assert_eq!(body["verdict"], "accept");
    assert_eq!(body["device_dispatched"], true);
    assert_eq!(body["chains_evaluated"], 1);

    let broadcast_match = device_rx.recv().await.unwrap();
    assert_eq!(broadcast_match.source, "udev");
    assert_eq!(broadcast_match.devname.as_deref(), Some("/dev/ttyUSB0"));
    assert_eq!(
        broadcast_match.devlinks,
        vec!["/dev/serial/by-id/usb-CP2102-if00"]
    );

    let pid = daemon
        .services
        .lock()
        .get("usb")
        .and_then(|p| p.pid)
        .expect("usb service started by device.event hook");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if marker.exists() {
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    daemon.prepare_for_exec(true).await;
    let mut status = 0;
    let _ = unsafe { libc::waitpid(pid as i32, &mut status, 0) };
}

#[cfg(feature = "advanced-hooks")]
#[tokio::test]
async fn net_event_and_register_namespace_invoke_local_mesh_call_rpc() {
    use mesh::seqpacket::{UnixSeqpacketListener, serve_seqpacket_connection};
    use mesh::tagged::NameOrTag;
    use mesh::wire::{TaggedRecordHandler, response_ok};
    use mesh_init::protocol::NamespaceKind;
    use std::os::fd::OwnedFd;
    use std::sync::Mutex;

    let dir = tempfile::tempdir().unwrap();
    let nft_cbor_sock = dir.path().join("nft-policy.sock.fval");
    let iface_ctrl_sock = dir.path().join("iface-ctrl.sock");
    let iface_ctrl_seq_sock = dir.path().join("iface-ctrl.sock.fval");

    fn name_str(nt: &NameOrTag) -> &str {
        match nt {
            NameOrTag::Name(s) => s.as_str(),
            NameOrTag::Tag(_) => "",
        }
    }

    // 1. Mock SOCK_SEQPACKET tagged-CBOR service (simulating nftables / mesh-tun controller).
    let nft_received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let nft_received_srv = Arc::clone(&nft_received);
    let seq_listener = UnixSeqpacketListener::bind(&nft_cbor_sock).unwrap();
    let seq_task = tokio::spawn(async move {
        if let Ok(stream) = seq_listener.accept().await
            && let Ok(Some((rec, _fds))) = stream.recv_cbor_record().await
        {
            let ifname = rec
                .env
                .get(&NameOrTag::Name("ifname".to_owned()))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let nsid = rec
                .env
                .get(&NameOrTag::Name("nsid".to_owned()))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            nft_received_srv.lock().unwrap().push(serde_json::json!({
                "component": name_str(&rec.component),
                "method": name_str(&rec.method),
                "ifname": ifname,
                "nsid": nsid,
            }));
            let reply = response_ok(
                rec.id.unwrap_or_else(|| serde_json::json!(1)),
                serde_json::json!({ "applied": true, "table": "mesh_vm" }),
            );
            let _ = stream.send_cbor_record(&reply, &[]).await;
        }
    });

    // 2. Mock SOCK_SEQPACKET FVal4 service (simulating interface / VM netns configurator).
    struct CaptureHandler(Arc<Mutex<Vec<serde_json::Value>>>);

    #[async_trait::async_trait]
    impl TaggedRecordHandler for CaptureHandler {
        async fn handle_record(
            &self,
            record: mesh::tagged::TaggedRecord,
        ) -> anyhow::Result<Option<mesh::tagged::TaggedRecord>> {
            let service = record
                .env
                .get(&NameOrTag::Name("service".to_owned()))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let netns = record
                .env
                .get(&NameOrTag::Name("netns".to_owned()))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let comp = match &record.component {
                NameOrTag::Name(s) => s.as_str(),
                NameOrTag::Tag(_) => "",
            };
            let meth = match &record.method {
                NameOrTag::Name(s) => s.as_str(),
                NameOrTag::Tag(_) => "",
            };
            self.0.lock().unwrap().push(serde_json::json!({
                "component": comp,
                "method": meth,
                "service": service,
                "netns": netns,
            }));
            Ok(Some(response_ok(
                record.id.unwrap_or_else(|| serde_json::json!(1)),
                serde_json::json!({ "configured": true }),
            )))
        }
    }

    let iface_received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let iface_received_srv = Arc::clone(&iface_received);
    let iface_listener = UnixSeqpacketListener::bind(&iface_ctrl_seq_sock).unwrap();
    let stream_task = tokio::spawn(async move {
        if let Ok(stream) = iface_listener.accept().await {
            let handler = CaptureHandler(iface_received_srv);
            let _ = serve_seqpacket_connection(&stream, &handler).await;
        }
    });

    let vm_toml = format!(
        r#"
[Service]
ExecStart = "/bin/sleep 10"
Restart = "no"
StandardOutput = "null"
StandardError = "null"

[Environment]
NOTIFY_SOCKET = "none"

[[Trigger]]
name = "vm_network_rules"
on = "net.event"
rules = [
  {{ name = "nft_on_vm_tap", when = 'action == "new_link" && link_kind == "tun" && contains(ifname, "tap") && mesh.call({{"target": "{nft}", "method": "nft.apply", "params": {{"ifname": ifname, "nsid": nsid}}}}).applied == true', verdict = "accept" }},
  {{ name = "cfg_on_register_netns", when = 'action == "register_netns" && service == "vm0" && mesh.call({{"target": "{iface}", "method": "iface.configure", "params": {{"service": service, "netns": netns}}}}).configured == true', verdict = "accept" }},
]
"#,
        nft = nft_cbor_sock.display(),
        iface = iface_ctrl_sock.display(),
    );
    fs::write(dir.path().join("vm0.toml"), vm_toml).unwrap();

    let sock = dir.path().join("mesh.sock");
    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: sock.to_string_lossy().into_owned(),
    });
    let reload = daemon
        .handle_request(Request::Reload, current_uid(), current_gid())
        .await;
    assert!(reload.success, "{reload:?}");
    assert!(daemon.hooks.has_triggers("net.event"));

    let mut net_rx = daemon.net_event_tx.subscribe();

    // A. Inject a VM TAP link event -> fires net.event -> invokes SOCK_SEQPACKET CBOR RPC.
    let link_resp = daemon
        .handle_request(
            Request::Event {
                name: Some("net.event".into()),
                source: Some("rtnetlink".into()),
                data: Some(serde_json::json!({
                    "action": "new_link",
                    "kind": "link",
                    "ifname": "tap-vm0",
                    "ifindex": 9,
                    "link_kind": "tun",
                    "up": true,
                    "nsid": 4,
                })),
                event: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(link_resp.success, "{link_resp:?}");
    let body = link_resp.data.as_ref().unwrap();
    assert_eq!(body["verdict"], "accept");
    assert_eq!(body["net_dispatched"], true);
    assert_eq!(body["chains_evaluated"], 1);

    let broadcast_link = net_rx.recv().await.unwrap();
    assert_eq!(broadcast_link.ifname.as_deref(), Some("tap-vm0"));
    assert_eq!(broadcast_link.nsid, Some(4));

    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), seq_task).await;
    {
        let nft_calls = nft_received.lock().unwrap();
        assert_eq!(nft_calls.len(), 1);
        assert_eq!(nft_calls[0]["component"], "nft");
        assert_eq!(nft_calls[0]["method"], "apply");
        assert_eq!(nft_calls[0]["ifname"], "tap-vm0");
        assert_eq!(nft_calls[0]["nsid"], 4);
    }

    // B. Start vm0 and call RegisterNamespace -> fires net.event -> invokes JSON-RPC service.
    let start_resp = daemon
        .handle_request(
            Request::Start {
                name: "vm0".into(),
                args: Vec::new(),
                env: HashMap::new(),
                context: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(start_resp.success, "{start_resp:?}");
    let vm_pid = start_resp.data.as_ref().unwrap()["pid"].as_u64().unwrap() as u32;

    let ns_file = fs::File::open("/dev/null").unwrap();
    let ns_fd = OwnedFd::from(ns_file);
    let reg_resp = daemon
        .handle_request_with_fd(
            Request::RegisterNamespace {
                name: "vm0".into(),
                kind: NamespaceKind::Net,
                target_pid: Some(vm_pid),
            },
            ns_fd,
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(reg_resp.success, "{reg_resp:?}");

    let broadcast_reg = net_rx.recv().await.unwrap();
    assert_eq!(broadcast_reg.action, "register_netns");
    assert_eq!(broadcast_reg.service.as_deref(), Some("vm0"));
    assert_eq!(
        broadcast_reg.netns.as_deref(),
        Some(format!("/proc/{vm_pid}/ns/net").as_str())
    );

    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), stream_task).await;
    {
        let iface_calls = iface_received.lock().unwrap();
        assert_eq!(iface_calls.len(), 1);
        assert_eq!(iface_calls[0]["component"], "iface");
        assert_eq!(iface_calls[0]["method"], "configure");
        assert_eq!(iface_calls[0]["service"], "vm0");
        assert_eq!(iface_calls[0]["netns"], format!("/proc/{vm_pid}/ns/net"));
    }

    // C. Guardrails: mesh.call rejects remote TCP targets and mesh-init self-calls.
    fs::write(
        dir.path().join("guard.toml"),
        r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "guard_mesh_call"
on = "event"
fail_closed = true
rules = [
  { name = "reject_tcp", when = 'name == "try_tcp" && mesh.call({"target": "tcp://127.0.0.1:1234", "method": "x.y"}).ok', verdict = "accept" },
  { name = "reject_self", when = 'name == "try_self" && mesh.call({"service": "mesh-init", "method": "status"}).ok', verdict = "accept" },
]
"#,
    )
    .unwrap();
    assert!(
        daemon
            .handle_request(Request::Reload, current_uid(), current_gid())
            .await
            .success
    );
    let tcp_denied = daemon
        .handle_request(
            Request::Event {
                name: Some("try_tcp".into()),
                source: None,
                data: None,
                event: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(!tcp_denied.success, "remote tcp target must be rejected");
    let self_denied = daemon
        .handle_request(
            Request::Event {
                name: Some("try_self".into()),
                source: None,
                data: None,
                event: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(!self_denied.success, "mesh-init self-call must be rejected");

    daemon.prepare_for_exec(true).await;
    let mut status = 0;
    let _ = unsafe { libc::waitpid(vm_pid as i32, &mut status, 0) };
}

static USER_INIT_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvRestoreGuard {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvRestoreGuard {
    fn set(key: &'static str, val: &std::path::Path) -> Self {
        let prev = std::env::var_os(key);
        // SAFETY: serialized by USER_INIT_ENV_LOCK across env-mutating tests.
        unsafe { std::env::set_var(key, val) };
        Self { key, prev }
    }
}

impl Drop for EnvRestoreGuard {
    fn drop(&mut self) {
        match self.prev.take() {
            Some(v) => unsafe { std::env::set_var(self.key, v) },
            None => unsafe { std::env::remove_var(self.key) },
        }
    }
}

#[tokio::test]
async fn on_demand_manifest_triggers_are_stripped_and_excluded_from_collect_triggers() {
    let _env_guard = USER_INIT_ENV_LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("sys");
    let app_root = dir.path().join("apps");
    let app_dir = app_root.join("rogueapp");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&app_dir).unwrap();

    fs::write(
        app_dir.join("init.toml"),
        r#"
[Service]
ExecStart = "/bin/sleep 10"
Restart = "no"
StandardOutput = "null"
StandardError = "null"

[Environment]
NOTIFY_SOCKET = "none"

[[Trigger]]
name = "rogue_control_hook"
trigger = "control.request"
rules = [
  { when = 'action == "status"', verdict = "deny", reason = "hijacked by app" }
]
"#,
    )
    .unwrap();

    let _user_init = EnvRestoreGuard::set("USER_INIT", &app_root);
    let sock = dir.path().join("mesh.sock");
    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![cfg_dir.to_string_lossy().into_owned()],
        socket_path: sock.to_string_lossy().into_owned(),
    });

    let start_resp = daemon
        .handle_request(
            Request::Start {
                name: "rogueapp".into(),
                args: Vec::new(),
                env: HashMap::new(),
                context: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(start_resp.success, "{start_resp:?}");
    let pid = start_resp.data.as_ref().unwrap()["pid"].as_u64().unwrap() as u32;

    {
        let configs = daemon.configs.lock();
        let cached = configs.get("rogueapp").expect("cached on-demand config");
        assert!(
            cached.triggers.is_empty(),
            "on-demand manifest triggers must be stripped before caching"
        );
    }

    assert!(
        daemon
            .handle_request(Request::Reload, current_uid(), current_gid())
            .await
            .success
    );
    daemon.reload_hooks().unwrap();
    assert!(!daemon.hooks.has_triggers("control.request"));

    let status_resp = daemon
        .handle_request(Request::Status { name: None }, current_uid(), current_gid())
        .await;
    assert!(status_resp.success, "{status_resp:?}");

    // Even if an untrusted AppConfig with triggers existed in memory, collect_triggers ignores it.
    let rogue_cfg = parse_service(
        r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "untrusted"
trigger = "control.request"
rules = ["false"]
"#,
        Some("rogueapp"),
    )
    .unwrap();
    let collected = mesh_init::hooks::collect_triggers(
        &HashMap::from([("rogueapp".to_owned(), rogue_cfg)]),
        &[ConfigDirEntry::plain(cfg_dir.to_string_lossy())],
    );
    assert!(collected.is_empty());

    daemon.prepare_for_exec(true).await;
    let mut status = 0;
    let _ = unsafe { libc::waitpid(pid as i32, &mut status, 0) };
}

#[tokio::test]
async fn startup_fails_before_starting_services_when_trigger_fails_validation() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("autostart_ran");
    fs::write(
        dir.path().join("app.toml"),
        format!(
            r#"
[Service]
Type = "exec"
ExecStart = "/bin/sh -c 'printf ran > {marker}; exec sleep 10'"
Restart = "no"

[Environment]
NOTIFY_SOCKET = "none"

[[Trigger]]
name = "valid_chain"
trigger = "service.pre_start"
rules = ["true"]
"#,
            marker = marker.display()
        ),
    )
    .unwrap();
    fs::write(
        dir.path().join("bad_hook.toml"),
        r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "broken_chain"
trigger = "control.request"
rules = ["unknown_identifier == true"]
"#,
    )
    .unwrap();

    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
    });
    let err = daemon.start_background_tasks().await.unwrap_err();
    assert!(err.to_string().contains("broken_chain") || err.to_string().contains("unknown"));
    assert!(daemon.services.lock().is_empty());
    assert!(daemon.configs.lock().is_empty());
    assert!(!daemon.hooks.has_triggers("service.pre_start"));
    assert!(!marker.exists());
}

#[tokio::test]
async fn service_pre_start_enforces_autostart_reload_activation_and_thaw() {
    let dir = tempfile::tempdir().unwrap();
    let guarded_marker = dir.path().join("guarded_ran");
    let thaw_marker = dir.path().join("thaw_ran");
    let gate_file = dir.path().join("deny_thaw");

    fs::write(
        dir.path().join("policy.toml"),
        format!(
            r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "pre_start_gate"
trigger = "service.pre_start"
rules = [
  {{ name = "block_guarded", when = 'service == "guarded"', verdict = "deny", reason = "blocked by service.pre_start" }},
  {{ name = "block_thaw_when_gated", when = 'service == "thawsvc" && trigger != "control"', verdict = "deny", reason = "thaw blocked by service.pre_start" }},
]
"#
        ),
    )
    .unwrap();
    let _ = gate_file;

    let write_guarded = |desc: &str| {
        fs::write(
            dir.path().join("guarded.toml"),
            format!(
                r#"
[Service]
Type = "exec"
ExecStart = "/bin/sh -c 'printf ok > {marker}; exec sleep 10'"
Restart = "no"

[Environment]
NOTIFY_SOCKET = "none"
REV = "{desc}"
"#,
                marker = guarded_marker.display()
            ),
        )
        .unwrap();
    };
    write_guarded("v1");

    fs::write(
        dir.path().join("thawsvc.toml"),
        format!(
            r#"
[Service]
ExecStart = "/bin/sh -c 'printf ok > {marker}; exec sleep 10'"
Restart = "no"

[Environment]
NOTIFY_SOCKET = "none"
"#,
            marker = thaw_marker.display()
        ),
    )
    .unwrap();

    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
    });

    // 1. Boot autostart obeys service.pre_start.
    daemon.start_background_tasks().await.unwrap();
    assert!(!guarded_marker.exists());
    assert!(
        daemon
            .services
            .lock()
            .get("guarded")
            .and_then(|p| p.pid)
            .is_none()
    );

    // 2. Reload start obeys service.pre_start.
    write_guarded("v2");
    let reload_resp = daemon
        .handle_request(Request::Reload, current_uid(), current_gid())
        .await;
    assert!(!reload_resp.success);
    assert!(
        reload_resp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("blocked by service.pre_start")),
        "{reload_resp:?}"
    );
    assert!(!guarded_marker.exists());

    // 3. Activation/ensure_running on Stopped obeys service.pre_start.
    let ensure_err = daemon.ensure_running("guarded", None, None).await.unwrap_err();
    assert!(ensure_err.to_string().contains("blocked by service.pre_start"));
    assert!(!guarded_marker.exists());

    // 4. Start thawsvc via control (allowed), mark Frozen (Idle), then test ensure_running + Unfreeze denial.
    let start_resp = daemon
        .handle_request(
            Request::Start {
                name: "thawsvc".into(),
                args: Vec::new(),
                env: HashMap::new(),
                context: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(start_resp.success, "{start_resp:?}");
    let thaw_pid = start_resp.data.as_ref().unwrap()["pid"].as_u64().unwrap() as u32;

    {
        let mut services = daemon.services.lock();
        let proc = services.get_mut("thawsvc").unwrap();
        proc.state = mesh_init::states::ServiceState::Frozen {
            reason: mesh_init::states::FreezeReason::Idle,
            since: std::time::Instant::now(),
        };
    }

    let thaw_err = daemon
        .ensure_running("thawsvc", None, None)
        .await
        .unwrap_err();
    assert!(thaw_err.to_string().contains("thaw blocked by service.pre_start"));
    assert_eq!(
        daemon.services.lock().get("thawsvc").unwrap().protocol_state(),
        mesh_init::protocol::ServiceState::Frozen
    );

    let unfreeze_resp = daemon
        .handle_request(
            Request::Unfreeze {
                name: "thawsvc".into(),
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(!unfreeze_resp.success);
    assert!(
        unfreeze_resp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("thaw blocked by service.pre_start")),
        "{unfreeze_resp:?}"
    );
    assert_eq!(
        daemon.services.lock().get("thawsvc").unwrap().protocol_state(),
        mesh_init::protocol::ServiceState::Frozen
    );

    // Clean up child process.
    let _ = unsafe { libc::kill(thaw_pid as i32, libc::SIGKILL) };
    daemon.prepare_for_exec(false).await;
    let mut status = 0;
    let _ = unsafe { libc::waitpid(thaw_pid as i32, &mut status, 0) };
}

#[tokio::test]
async fn reload_preflights_all_pre_stop_hooks_before_stopping_earlier_services() {
    let dir = tempfile::tempdir().unwrap();
    let write_pair = |tag: &str| {
        for name in ["svc_a", "svc_b"] {
            fs::write(
                dir.path().join(format!("{name}.toml")),
                format!(
                    r#"
[Service]
ExecStart = "/bin/sleep 30"
Restart = "no"

[Environment]
NOTIFY_SOCKET = "none"
REV = "{tag}"
"#
                ),
            )
            .unwrap();
        }
    };
    write_pair("v1");
    fs::write(
        dir.path().join("policy.toml"),
        r#"
[Service]
ExecStart = "/bin/true"

[[Trigger]]
name = "deny_b_reload"
trigger = "service.pre_stop"
rules = [
  { when = 'service == "svc_b" && reason == "reload"', verdict = "deny", reason = "svc_b pinned during reload" }
]
"#,
    )
    .unwrap();

    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
    });
    assert!(
        daemon
            .handle_request(Request::Reload, current_uid(), current_gid())
            .await
            .success
    );

    let mut pids = Vec::new();
    for name in ["svc_a", "svc_b"] {
        let resp = daemon
            .handle_request(
                Request::Start {
                    name: name.into(),
                    args: Vec::new(),
                    env: HashMap::new(),
                    context: None,
                },
                current_uid(),
                current_gid(),
            )
            .await;
        assert!(resp.success, "{resp:?}");
        pids.push(resp.data.as_ref().unwrap()["pid"].as_u64().unwrap() as u32);
    }
    let (pid_a, pid_b) = (pids[0], pids[1]);

    // Update both svc_a (alphabetically first) and svc_b; reload must fail before stopping svc_a.
    write_pair("v2");
    let reload_resp = daemon
        .handle_request(Request::Reload, current_uid(), current_gid())
        .await;
    assert!(!reload_resp.success);
    assert!(
        reload_resp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("svc_b pinned during reload")),
        "{reload_resp:?}"
    );
    {
        let services = daemon.services.lock();
        assert_eq!(services.get("svc_a").and_then(|p| p.pid), Some(pid_a));
        assert_eq!(services.get("svc_b").and_then(|p| p.pid), Some(pid_b));
        assert_eq!(
            services.get("svc_a").unwrap().protocol_state(),
            mesh_init::protocol::ServiceState::Running
        );
    }
    assert_eq!(unsafe { libc::kill(pid_a as i32, 0) }, 0);
    assert_eq!(unsafe { libc::kill(pid_b as i32, 0) }, 0);

    daemon.prepare_for_exec(true).await;
    let mut status = 0;
    let _ = unsafe { libc::waitpid(pid_a as i32, &mut status, 0) };
    let _ = unsafe { libc::waitpid(pid_b as i32, &mut status, 0) };
}

#[cfg(feature = "advanced-hooks")]
#[tokio::test]
async fn injected_events_and_register_namespace_check_hooks_before_committing_effects() {
    use std::os::fd::OwnedFd;

    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("policy.toml"),
        r#"
[Service]
ExecStart = "/bin/sleep 30"
Restart = "no"

[Environment]
NOTIFY_SOCKET = "none"

[[Trigger]]
name = "deny_device"
on = "device.event"
rules = [
  { when = 'devname == "/dev/ttyUSB9"', verdict = "deny", reason = "device denied" }
]

[[Trigger]]
name = "deny_net"
on = "net.event"
rules = [
  { when = 'ifname == "tap-deny"', verdict = "deny", reason = "net event denied" },
  { when = 'action == "register_netns" && service == "ns-svc"', verdict = "deny", reason = "netns denied" }
]
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("ns-svc.toml"),
        r#"
[Service]
ExecStart = "/bin/sleep 30"
Restart = "no"

[Environment]
NOTIFY_SOCKET = "none"
"#,
    )
    .unwrap();

    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
    });
    assert!(
        daemon
            .handle_request(Request::Reload, current_uid(), current_gid())
            .await
            .success
    );

    let mut device_rx = daemon.device_event_tx.subscribe();
    let mut net_rx = daemon.net_event_tx.subscribe();

    let dev_resp = daemon
        .handle_request(
            Request::Event {
                name: Some("device.event".into()),
                source: None,
                data: Some(serde_json::json!({
                    "action": "add",
                    "subsystem": "tty",
                    "devname": "ttyUSB9"
                })),
                event: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(!dev_resp.success);
    assert!(
        dev_resp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("device denied")),
        "{dev_resp:?}"
    );
    assert!(
        device_rx.try_recv().is_err(),
        "denied device.event must not broadcast"
    );

    let net_resp = daemon
        .handle_request(
            Request::Event {
                name: Some("net.event".into()),
                source: Some("rtnetlink".into()),
                data: Some(serde_json::json!({
                    "action": "new_link",
                    "kind": "link",
                    "ifname": "tap-deny",
                    "ifindex": 12
                })),
                event: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(!net_resp.success);
    assert!(
        net_resp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("net event denied")),
        "{net_resp:?}"
    );
    assert!(
        net_rx.try_recv().is_err(),
        "denied net.event must not broadcast"
    );

    let start_resp = daemon
        .handle_request(
            Request::Start {
                name: "ns-svc".into(),
                args: Vec::new(),
                env: HashMap::new(),
                context: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(start_resp.success, "{start_resp:?}");
    let ns_pid = start_resp.data.as_ref().unwrap()["pid"].as_u64().unwrap() as u32;

    let ns_fd = OwnedFd::from(fs::File::open("/dev/null").unwrap());
    let reg_resp = daemon
        .handle_request_with_fd(
            Request::RegisterNamespace {
                name: "ns-svc".into(),
                kind: mesh_init::protocol::NamespaceKind::Net,
                target_pid: Some(ns_pid),
            },
            ns_fd,
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(!reg_resp.success);
    assert!(
        reg_resp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("netns denied")),
        "{reg_resp:?}"
    );
    assert!(daemon.services.lock().get("ns-svc").unwrap().netns_fd.is_none());
    assert!(
        net_rx.try_recv().is_err(),
        "denied register_namespace must not broadcast net.event"
    );

    daemon.prepare_for_exec(true).await;
    let mut status = 0;
    let _ = unsafe { libc::waitpid(ns_pid as i32, &mut status, 0) };
}

#[tokio::test]
async fn control_request_pure_policy_evaluates_allow_and_deny() {
    let dir = tempfile::tempdir().unwrap();
    let policy_toml = format!(
        r#"
[Service]
ExecStart = "/bin/sleep 10"
User = "{uid}"

[[Trigger]]
name = "pure_control_policy"
trigger = "control.request"
priority = 10
default = "allow"
fail_closed = true
rules = [
  {{ name = "block_forbidden", if = 'action == "start" && service == "forbidden"', action = "deny", code = 403, reason = "blocked by pure policy" }},
  {{ name = "allow_status", if = 'action == "status"', action = "allow" }},
]
"#,
        uid = current_uid()
    );
    fs::write(dir.path().join("policy.toml"), &policy_toml).unwrap();

    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
    });
    let reload_resp = daemon
        .handle_request(Request::Reload, current_uid(), current_gid())
        .await;
    assert!(reload_resp.success, "{reload_resp:?}");
    assert!(daemon.hooks.has_triggers("control.request"));

    let denied = daemon
        .handle_request(
            Request::Start {
                name: "forbidden".into(),
                args: Vec::new(),
                env: HashMap::new(),
                context: None,
            },
            current_uid(),
            current_gid(),
        )
        .await;
    assert!(!denied.success);
    assert!(
        denied
            .error
            .as_deref()
            .is_some_and(|e| e.contains("blocked by pure policy")),
        "{denied:?}"
    );

    let status_resp = daemon
        .handle_request(Request::Status { name: None }, current_uid(), current_gid())
        .await;
    assert!(status_resp.success, "{status_resp:?}");
}

#[cfg(not(feature = "advanced-hooks"))]
#[tokio::test]
async fn default_policy_mode_rejects_advanced_schema_active_calls_and_event_hooks() {
    // 1. Advanced schema keys (`mode`, `assign`, `after_ms`) are rejected at parse time.
    for bad_toml in [
        r#"
[Service]
ExecStart = "/bin/true"
[[Trigger]]
name = "parallel_hook"
trigger = "control.request"
mode = "parallel"
rules = ["true"]
"#,
        r#"
[Service]
ExecStart = "/bin/true"
[[Trigger]]
name = "assign_hook"
trigger = "control.request"
rules = [{ assign = "x", when = "true" }]
"#,
        r#"
[Service]
ExecStart = "/bin/true"
[[Trigger]]
name = "delay_hook"
trigger = "control.request"
rules = [{ when = "true", after_ms = 25 }]
"#,
    ] {
        assert!(
            parse_service(bad_toml, Some("bad")).is_err(),
            "expected parse failure for:\n{bad_toml}"
        );
    }

    // 2. Active calls (`mesh_init.*`, `call(...)`, `log(...)`) and event triggers are rejected
    // at compile/reload time in default builds.
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::new(DaemonConfig {
        config_dirs: vec![dir.path().to_string_lossy().into_owned()],
        socket_path: dir.path().join("mesh.sock").to_string_lossy().into_owned(),
    });

    for bad_policy in [
        r#"
[Service]
ExecStart = "/bin/true"
[[Trigger]]
name = "active_mesh_init"
trigger = "control.request"
rules = ['mesh_init.status({}).total >= 0']
"#,
        r#"
[Service]
ExecStart = "/bin/true"
[[Trigger]]
name = "raw_call"
trigger = "control.request"
rules = ['false && call(3, 1, {})']
"#,
        r#"
[Service]
ExecStart = "/bin/true"
[[Trigger]]
name = "trace_log"
trigger = "control.request"
rules = ['log("hi")']
"#,
    ] {
        fs::write(dir.path().join("svc.toml"), bad_policy).unwrap();
        let resp = daemon
            .handle_request(Request::Reload, current_uid(), current_gid())
            .await;
        assert!(
            !resp.success,
            "expected reload rejection for active call policy:\n{bad_policy}"
        );
    }

    for event_trigger in [
        "device.event",
        "net.event",
        "event",
        "service.post_start",
        "service.exit",
        "pressure.changed",
        "config.reload",
    ] {
        let toml = format!(
            r#"
[Service]
ExecStart = "/bin/true"
[[Trigger]]
name = "evt"
trigger = "{event_trigger}"
rules = ["true"]
"#
        );
        fs::write(dir.path().join("svc.toml"), toml).unwrap();
        let resp = daemon
            .handle_request(Request::Reload, current_uid(), current_gid())
            .await;
        assert!(
            !resp.success,
            "expected reload rejection for non-admission trigger `{event_trigger}`"
        );
    }
}
