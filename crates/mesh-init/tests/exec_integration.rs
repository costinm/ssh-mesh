use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn id(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn child_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child present")
    }

    fn take(&mut self) -> Child {
        self.0.take().expect("child present")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn mesh_init_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mesh-init"))
}

fn find_static_busybox() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("/opt/busybox/bin/busybox"),
        PathBuf::from("/bin/busybox"),
        PathBuf::from("/usr/bin/busybox"),
    ];
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(
            PathBuf::from(home).join("opt/ssh-mesh-dev/nix/runtime-deps/opt/busybox/bin/busybox"),
        );
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn spawn_daemon(
    bin: &Path,
    base: &Path,
    sock: &Path,
    config_dir: &Path,
    log_dir: &Path,
    extra_args: &[&str],
) -> ChildGuard {
    let child = Command::new(bin)
        .args(extra_args)
        .env("MESH_INIT_DIR", config_dir)
        .env("MESH_INIT_SOCK", sock)
        .env("MESH_INIT_JOBS_DIR", base.join("jobs"))
        .env("MESH_LOG_DIR", log_dir)
        .env("MESH_HOME_BASE", base.join("homes"))
        .env("MESH_RUN_BASE", base.join("run"))
        .env("MESH_INIT_FALLBACK_DIR", "")
        .env("MESH_INIT_DEFAULTS_DIR", "")
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mesh-init");
    ChildGuard::new(child)
}

fn extract_proto_option_str<'a>(block: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("option ({key}) = \"");
    let start = block.find(&needle)? + needle.len();
    let end = block[start..].find('"')?;
    Some(&block[start..start + end])
}

fn extract_proto_option_u32(block: &str, key: &str) -> Option<u32> {
    let needle = format!("option ({key}) = ");
    let start = block.find(&needle)? + needle.len();
    let end = block[start..].find(';')?;
    block[start..start + end].trim().parse().ok()
}

fn proto_field_json_type(decl: &str, opt: Option<&str>) -> &'static str {
    let tokens: Vec<&str> = decl.split_whitespace().collect();
    if tokens.first().copied() == Some("repeated") {
        return "array";
    }
    if tokens.first().is_some_and(|t| t.starts_with("map<")) {
        return "object";
    }
    let ty = if tokens.len() >= 2 {
        tokens[tokens.len() - 2]
    } else {
        ""
    };
    if let Some(opt) = opt {
        if opt.contains("fval.type") && opt.contains("\"object\"") {
            return "object";
        }
        if opt.contains("fval.type") && opt.contains("\"array\"") {
            return "array";
        }
    }
    if ty.starts_with(|c: char| c.is_ascii_uppercase()) {
        return "object";
    }
    match ty {
        "bool" => "boolean",
        "uint32" | "uint64" | "int32" | "int64" | "sint32" | "sint64" | "fixed32" | "fixed64"
        | "sfixed32" | "sfixed64" => "integer",
        "double" | "float" => "number",
        _ => "string",
    }
}

fn load_tools_catalog() -> mesh::tagged::TaggedCatalog {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto/mesh-init.proto");
    let raw = std::fs::read_to_string(&path).expect("read proto/mesh-init.proto");
    let stripped: String = raw
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");

    let mut messages: std::collections::BTreeMap<String, Vec<(u32, String, &'static str)>> =
        std::collections::BTreeMap::new();
    let mut cursor = stripped.as_str();
    while let Some(pos) = cursor.find("message ") {
        let after = &cursor[pos + "message ".len()..];
        let Some(brace) = after.find('{') else {
            break;
        };
        let msg_name = after[..brace].trim().to_owned();
        let rest = &after[brace + 1..];
        let end = rest.find('}').expect("closing brace for message");
        let body = &rest[..end];
        let mut fields = Vec::new();
        for stmt in body.split(';') {
            let stmt = stmt.trim();
            if stmt.is_empty() {
                continue;
            }
            let (lhs, opt) = match stmt.split_once('[') {
                Some((l, r)) => (l, Some(r)),
                None => (stmt, None),
            };
            let (decl, tag_str) = lhs.split_once('=').expect("field = tag");
            let tag: u32 = tag_str.trim().parse().expect("numeric tag");
            let name = decl.split_whitespace().last().expect("field name").to_owned();
            fields.push((tag, name, proto_field_json_type(decl, opt)));
        }
        messages.insert(msg_name, fields);
        cursor = &rest[end + 1..];
    }

    let svc_start = stripped.find("service MeshInit").expect("service MeshInit");
    let svc_rest = &stripped[svc_start..];
    let svc_body = &svc_rest[svc_rest.find('{').expect("opening brace") + 1..];
    let comp_name = extract_proto_option_str(svc_body, "fval.component").expect("component");
    let comp_id = extract_proto_option_u32(svc_body, "fval.component_id").expect("component_id");

    let mut tools = Vec::new();
    let mut rpc_cursor = svc_body;
    while let Some(pos) = rpc_cursor.find("rpc ") {
        let after = &rpc_cursor[pos + "rpc ".len()..];
        let open_paren = after.find('(').expect("open paren");
        let close_paren = open_paren + 1 + after[open_paren + 1..].find(')').expect("close paren");
        let req_msg = after[open_paren + 1..close_paren].trim();
        let block_open = close_paren + 1 + after[close_paren + 1..].find('{').expect("block open");
        let block_close = block_open + 1 + after[block_open + 1..].find('}').expect("block close");
        let block = &after[block_open + 1..block_close];
        let method_name = extract_proto_option_str(block, "fval.method").expect("method");
        let method_id = extract_proto_option_u32(block, "fval.method_id").expect("method_id");

        let mut props = serde_json::Map::new();
        if req_msg != "Empty" {
            for (tag, name, ty) in messages.get(req_msg).expect("request message") {
                props.insert(
                    name.clone(),
                    json!({ "type": ty, "x-protobuf-index": tag }),
                );
            }
        }
        tools.push(json!({
            "name": format!("{comp_name}.{method_name}"),
            "x-component-index": comp_id,
            "x-method-index": method_id,
            "inputSchema": {
                "type": "object",
                "properties": props,
            }
        }));
        rpc_cursor = &after[block_close + 1..];
    }
    mesh::tagged::TaggedCatalog::from_tools_json(&Value::Array(tools)).expect("valid catalog")
}

fn try_rpc_call(sock: &Path, req: &Value) -> Result<Value, String> {
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| "request missing method".to_owned())?;
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    let catalog = load_tools_catalog();
    let mut record = catalog
        .record_from_value(method, &params)
        .map_err(|e| e.to_string())?;
    record.id = Some(req.get("id").cloned().unwrap_or_else(|| json!(1)));
    let seq_sock = PathBuf::from(format!("{}.fval", sock.display()));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let reply = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let stream = mesh::seqpacket::UnixSeqpacket::connect(&seq_sock)
                .await
                .map_err(|e| e.to_string())?;
            stream
                .send_cbor_record(&record, &[])
                .await
                .map_err(|e| e.to_string())?;
            stream
                .recv_cbor_record()
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "seqpacket closed without reply".to_owned())
                .map(|(reply, _)| reply)
        })
        .await
        .map_err(|_| "seqpacket RPC timed out".to_owned())?
    })?;
    if let Some(error) = reply.error {
        return Ok(json!({ "id": reply.id, "error": { "message": error } }));
    }
    let result = reply.result.unwrap_or_else(|| json!({}));
    if result.get("success").and_then(Value::as_bool) == Some(false) {
        return Ok(json!({
            "id": reply.id,
            "error": { "message": result.get("error").cloned().unwrap_or(Value::Null) }
        }));
    }
    let data = result.get("data").cloned().unwrap_or_else(|| json!({}));
    Ok(json!({ "id": reply.id, "result": data }))
}

fn rpc_call(sock: &Path, req: &Value) -> Value {
    try_rpc_call(sock, req).unwrap_or_else(|e| panic!("CBOR RPC failed: {e}"))
}

fn wait_for_control_ready(sock: &Path, child: &mut ChildGuard) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let seq_sock = PathBuf::from(format!("{}.fval", sock.display()));
    while Instant::now() < deadline {
        if let Some(status) = child.child_mut().try_wait().unwrap() {
            panic!("mesh-init exited prematurely with {status}");
        }
        if seq_sock.exists()
            && let Ok(val) = try_rpc_call(
                sock,
                &json!({"id":1,"method":"mesh-init.status","params":{}}),
            )
            && val.get("result").is_some()
            && val.get("error").is_none()
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for control socket {}", sock.display());
}

#[test]
fn recurring_jobs_survive_disconnect_restart_and_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let sock = base.join("mesh.sock");
    let config = base.join("etc");
    std::fs::create_dir(&config).unwrap();
    let marker = base.join("service");
    std::fs::write(
        config.join("probe.toml"),
        format!(
            "[Service]\nExecStart = \"/bin/touch {}\"\nWorkingDirectory = \"{}\"\n",
            marker.display(),
            base.display()
        ),
    )
    .unwrap();
    let mut child = spawn_daemon(
        &mesh_init_bin(),
        base,
        &sock,
        &config,
        &base.join("logs"),
        &[],
    );
    wait_for_control_ready(&sock, &mut child);
    let call = |method: &str, params: Value| {
        let response = rpc_call(
            &sock,
            &json!({"jsonrpc":"2.0","id":1,
            "method":format!("mesh-init.{method}"),"params":params}),
        );
        assert!(response["result"].is_object(), "{response}");
        response["result"].clone()
    };
    let uid = nix::unistd::Uid::effective().as_raw();
    let job = json!({"name":"timer","schedule":{"minimum_latency_secs":1,"periodic_secs":1},"service":"probe"});
    let persisted_timer = base.join("jobs").join(format!("{uid}-timer.toml"));
    call("schedule_job", job.clone());
    assert!(persisted_timer.exists());
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::symlink_metadata(&persisted_timer)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let raw = std::fs::read_to_string(&persisted_timer).unwrap();
    assert!(raw.contains("[owner]"));
    assert!(raw.contains("[spec]"));
    assert!(!raw.contains("[Service]"));
    assert_eq!(call("list_jobs", json!({}))["jobs"][0]["name"], "timer");
    assert_eq!(
        call("cancel_job", json!({"name":"timer"}))["cancelled"],
        true
    );
    assert!(!persisted_timer.exists());
    assert_eq!(
        call("cancel_job", json!({"name":"timer"}))["cancelled"],
        false
    );
    assert_eq!(call("list_jobs", json!({}))["jobs"], json!([]));
    let literal = base.join("literal argument");
    if !nix::unistd::Uid::effective().is_root() {
        call(
            "schedule_job",
            json!({"name":"own","argv":["/bin/touch", literal],"schedule":{"periodic_secs":60}}),
        );
    }
    std::thread::sleep(Duration::from_millis(1100));
    assert!(!marker.exists());
    if !nix::unistd::Uid::effective().is_root() {
        assert!(literal.exists());
        call("cancel_job", json!({"name":"own"}));
    }
    call("schedule_job", job);
    assert!(!marker.exists());
    call("enqueue_work", json!({"name":"timer","work":{"id":"first"}}));
    drop(child);
    child = spawn_daemon(&mesh_init_bin(), base, &sock, &config, &base.join("logs"), &[]);
    wait_for_control_ready(&sock, &mut child);
    assert_eq!(call("list_jobs",json!({}))["jobs"][0]["work_count"],1);
    for _ in 0..2 {
        let end = Instant::now() + Duration::from_secs(5);
        while !marker.exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(marker.exists());
        std::fs::remove_file(&marker).unwrap();
    }
    assert_eq!(call("list_jobs",json!({}))["jobs"][0]["work_count"],0);
    call("cancel_job",json!({"name":"timer"}));
    assert_eq!(call("list_jobs", json!({}))["jobs"], json!([]));

    // One-shot delayed job auto-persists on schedule and cleans up on completion.
    let once_file = base.join("jobs").join(format!("{uid}-once.toml"));
    call(
        "schedule_job",
        json!({"name":"once","service":"probe","schedule":{"minimum_latency_secs":1}}),
    );
    assert!(once_file.exists());
    let end = Instant::now() + Duration::from_secs(5);
    while (!marker.exists() || once_file.exists()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(marker.exists());
    assert!(!once_file.exists());
    std::fs::remove_file(&marker).unwrap();

    call("schedule_job",json!({"name":"events","constraints":{"triggers":["sync"]},"service":"probe"}));
    for _ in 0..2 {
        call("event",json!({"name":"sync"}));
        let end = Instant::now() + Duration::from_secs(3);
        while (!marker.exists() || call("list_jobs",json!({}))["jobs"][0]["state"] != "pending") && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(25));
        }
        std::fs::remove_file(&marker).unwrap();
    }
}

fn wait_child_output(
    mut guard: ChildGuard,
    timeout: Duration,
) -> (std::process::ExitStatus, String, String) {
    let mut child = guard.take();
    let mut stdout_pipe = child.stdout.take().unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let out_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout_pipe.read_to_string(&mut s);
        s
    });
    let err_handle = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr_pipe.read_to_string(&mut s);
        s
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timed out waiting for child exit after {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    let stdout = out_handle.join().unwrap();
    let stderr = err_handle.join().unwrap();
    (status, stdout, stderr)
}

fn write_sleep_service(config_dir: &Path, home_dir: &Path) {
    std::fs::create_dir_all(home_dir).unwrap();
    let sleep_bin = if Path::new("/bin/sleep").exists() {
        "/bin/sleep"
    } else {
        "/usr/bin/sleep"
    };
    let toml = format!(
        "[Service]\nExecStart = \"{sleep_bin} 60\"\nType = \"exec\"\n\n[Environment]\nHOME = {:?}\n",
        home_dir.to_string_lossy()
    );
    std::fs::write(config_dir.join("sleeper.toml"), toml).unwrap();
}

#[test]
fn exec_preserves_pid_stops_services_restores_stdio_closes_fds_and_resets_signals() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let config_dir = base.join("etc");
    let log_dir = base.join("logs");
    let sock = base.join("mesh.sock");
    let seq_sock = base.join("mesh.sock.fval");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&log_dir).unwrap();
    write_sleep_service(&config_dir, &base.join("homes/sleeper"));

    let mut child = spawn_daemon(&mesh_init_bin(), base, &sock, &config_dir, &log_dir, &[]);
    let expected_pid = child.id();
    wait_for_control_ready(&sock, &mut child);

    let status_reply = rpc_call(
        &sock,
        &json!({"jsonrpc":"2.0","id":2,"method":"mesh-init.status","params":{"name":"sleeper"}}),
    );
    let sleeper_pid = status_reply
        .pointer("/result/pid")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("expected sleeper pid in {status_reply:?}")) as i32;

    let script = concat!(
        "echo PID=$$;",
        "echo CUSTOM=$MESH_EXEC_CUSTOM_VAR;",
        "echo ARGS=$1:$2;",
        "grep -E '^(SigBlk|SigIgn):' /proc/$$/status;",
        "i=3; leaked=''; ",
        "while [ $i -lt 128 ]; do ",
        "  if [ -e \"/proc/$$/fd/$i\" ]; then ",
        "    leaked=\"$leaked $i->$(readlink /proc/$$/fd/$i 2>/dev/null || echo ?)\"; ",
        "  fi; ",
        "  i=$((i+1)); ",
        "done; ",
        "echo LEAKED=$leaked"
    );

    let reply = rpc_call(
        &sock,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "mesh-init.pivot",
            "params": {
                "command": "/bin/sh",
                "args": ["-c", script, "init-sh", "arg-one", "arg-two"],
                "env": {"MESH_EXEC_CUSTOM_VAR": "preserved-value"}
            }
        }),
    );
    assert!(reply.get("error").is_none(), "{reply:?}");
    assert_eq!(reply.pointer("/result/pid"), Some(&json!(expected_pid)));
    assert_eq!(reply.pointer("/result/stop_services"), Some(&json!(true)));

    let (exit_status, stdout, stderr) = wait_child_output(child, Duration::from_secs(15));
    assert!(
        exit_status.success(),
        "exit={exit_status:?}\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains(&format!("PID={expected_pid}\n")),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("CUSTOM=preserved-value\n"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("ARGS=arg-one:arg-two\n"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("SigBlk:\t0000000000000000\n"),
        "expected unblocked signals in stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("SigIgn:\t0000000000000000\n"),
        "expected un-ignored signals (including SIGPIPE) in stdout:\n{stdout}"
    );
    assert!(stdout.contains("LEAKED=\n"), "unexpected open FDs:\n{stdout}");
    assert!(!sock.exists(), "control socket should be removed before exec");
    assert!(
        !seq_sock.exists(),
        "seqpacket socket should be removed before exec"
    );
    assert!(
        !Path::new(&format!("/proc/{sleeper_pid}")).exists(),
        "sleeper service {sleeper_pid} should have been stopped before exec"
    );
}

#[test]
fn exec_with_stop_services_false_keeps_managed_service_running() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let config_dir = base.join("etc");
    let log_dir = base.join("logs");
    let sock = base.join("mesh.sock");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&log_dir).unwrap();
    write_sleep_service(&config_dir, &base.join("homes/sleeper"));

    let mut child = spawn_daemon(&mesh_init_bin(), base, &sock, &config_dir, &log_dir, &[]);
    let expected_pid = child.id();
    wait_for_control_ready(&sock, &mut child);

    let status_reply = rpc_call(
        &sock,
        &json!({"jsonrpc":"2.0","id":2,"method":"mesh-init.status","params":{"name":"sleeper"}}),
    );
    let sleeper_pid = status_reply
        .pointer("/result/pid")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("expected sleeper pid in {status_reply:?}")) as i32;

    let reply = rpc_call(
        &sock,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "mesh-init.pivot",
            "params": {
                "command": "/bin/sh",
                "args": ["-c", "echo KEPT_PID=$$"],
                "stop_services": false
            }
        }),
    );
    assert!(reply.get("error").is_none(), "{reply:?}");
    assert_eq!(reply.pointer("/result/stop_services"), Some(&json!(false)));

    let (exit_status, stdout, stderr) = wait_child_output(child, Duration::from_secs(10));
    assert!(
        exit_status.success(),
        "exit={exit_status:?}\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains(&format!("KEPT_PID={expected_pid}\n")),
        "stdout:\n{stdout}"
    );

    let alive = unsafe { libc::kill(sleeper_pid, 0) } == 0;
    // Clean up the background sleeper process in the test regardless of assertion result.
    unsafe { libc::kill(sleeper_pid, libc::SIGKILL) };
    assert!(
        alive,
        "sleeper service {sleeper_pid} should still be alive when stop_services=false"
    );
}

#[test]
fn pivot_restarts_services_and_rebinds_activation_socket() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let units = base.join("etc");
    let sock = base.join("mesh.sock");
    let listener = base.join("service.sock");
    std::fs::create_dir_all(&units).unwrap();
    let sleep = if Path::new("/bin/sleep").exists() { "/bin/sleep" } else { "/usr/bin/sleep" };
    std::fs::write(units.join("listener.toml"), format!(r#"
[Service]
Type = "exec"
ExecStart = "{sleep} 60"
Restart = "always"
RestartSec = "0s"
WorkingDirectory = "{base}"
[Socket]
Accept = false
ListenStream = "{listener}"
"#, base = base.display(), listener = listener.display())).unwrap();
    let mut child = spawn_daemon(&mesh_init_bin(), base, &sock, &units, &base.join("logs"), &[]);
    let supervisor = child.id();
    wait_for_control_ready(&sock, &mut child);
    let mut previous = None;
    for cycle in 0..=2 {
        let deadline = Instant::now() + Duration::from_secs(12);
        let pid = loop {
            assert!(Instant::now() < deadline, "listener did not start after pivot {cycle}");
            if child.child_mut().try_wait().unwrap().is_some() {
                panic!("supervisor exited during pivot {cycle}");
            }
            if let Ok(status) = try_rpc_call(
                &sock,
                &json!({"id":1,"method":"mesh-init.status","params":{"name":"listener"}}),
            ) && let Some(pid) = status.pointer("/result/pid").and_then(Value::as_u64)
                && Some(pid) != previous
                && UnixStream::connect(&listener).is_ok()
            {
                break pid;
            }
            std::thread::sleep(Duration::from_millis(40));
        };
        if let Some(old) = previous {
            assert!(!Path::new(&format!("/proc/{old}")).exists());
        }
        previous = Some(pid);
        if cycle < 2 {
            let reply = rpc_call(&sock, &json!({"jsonrpc":"2.0","id":2,"method":"mesh-init.pivot",
                "params":{"command":mesh_init_bin(),"stop_services":true}}));
            assert_eq!(reply.pointer("/result/pid"), Some(&json!(supervisor)), "{reply}");
        }
    }
    rpc_call(&sock, &json!({"jsonrpc":"2.0","id":3,"method":"mesh-init.shutdown","params":{}}));
    let (status, _, stderr) = wait_child_output(child, Duration::from_secs(10));
    assert!(status.success(), "{stderr}");
    assert!(!listener.exists());
}

#[test]
fn exec_without_command_reexecs_via_upgraded_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let config_dir = base.join("etc");
    let log_dir = base.join("logs");
    let sock = base.join("mesh.sock");
    let bin_dir = base.join("current");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();

    let symlink_path = bin_dir.join("mesh-init");
    symlink(mesh_init_bin(), &symlink_path).unwrap();

    let mut child = spawn_daemon(&symlink_path, base, &sock, &config_dir, &log_dir, &[]);
    let expected_pid = child.id();
    wait_for_control_ready(&sock, &mut child);

    let v2_script = base.join("mesh-init-v2");
    std::fs::write(&v2_script, "#!/bin/sh\necho UPGRADED pid=$$\n").unwrap();
    std::fs::set_permissions(&v2_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Atomically swap the symlink target to the upgraded executable before triggering exec.
    let staged_link = bin_dir.join("mesh-init.new");
    symlink(&v2_script, &staged_link).unwrap();
    std::fs::rename(&staged_link, &symlink_path).unwrap();

    let reply = rpc_call(
        &sock,
        &json!({"jsonrpc":"2.0","id":2,"method":"mesh-init.pivot","params":{}}),
    );
    assert!(reply.get("error").is_none(), "{reply:?}");
    assert_eq!(
        reply.pointer("/result/command"),
        Some(&json!(symlink_path.to_string_lossy()))
    );

    let (exit_status, stdout, stderr) = wait_child_output(child, Duration::from_secs(10));
    assert!(
        exit_status.success(),
        "exit={exit_status:?}\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains(&format!("UPGRADED pid={expected_pid}\n")),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn exec_pivot_root_inside_unshare_auto_detects_and_switches_root() {
    let Some(busybox) = find_static_busybox() else {
        eprintln!("skipping pivot_root integration test: no static busybox available");
        return;
    };
    let probe = Command::new("unshare").args(["-rm", "/bin/true"]).output();
    if !matches!(probe, Ok(ref out) if out.status.success()) {
        eprintln!("skipping pivot_root integration test: unshare -rm unavailable");
        return;
    }

    for with_old_root in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let config_dir = base.join("etc");
        let log_dir = base.join("logs");
        let sock = base.join("mesh.sock");
        let new_root = base.join("newroot");
        let host_marker = base.join("host-only-marker");

        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(new_root.join("bin")).unwrap();
        std::fs::create_dir_all(new_root.join("sbin")).unwrap();
        std::fs::create_dir_all(new_root.join("etc")).unwrap();
        if with_old_root {
            std::fs::create_dir_all(new_root.join("oldroot")).unwrap();
        }
        std::fs::write(&host_marker, "host-secret\n").unwrap();
        std::fs::write(new_root.join("etc/new-root-marker"), "new-root-ok\n").unwrap();

        std::fs::copy(&busybox, new_root.join("bin/busybox")).unwrap();
        std::fs::set_permissions(
            new_root.join("bin/busybox"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        symlink("/bin/busybox", new_root.join("bin/sh")).unwrap();
        // Root-relative absolute symlink exercises resolve_in_root during validation,
        // while keeping argv[0] ending in "sh" so busybox invokes its shell applet.
        symlink("/bin/sh", new_root.join("sbin/sh")).unwrap();

        let child = Command::new("unshare")
            .arg("-rm")
            .arg(mesh_init_bin())
            .env("MESH_INIT_DIR", &config_dir)
            .env("MESH_INIT_SOCK", &sock)
            .env("MESH_LOG_DIR", &log_dir)
            .env("MESH_HOME_BASE", base.join("homes"))
            .env("MESH_RUN_BASE", base.join("run"))
            .env("MESH_SYSTEM_UID", "none")
            .env("MESH_INIT_FALLBACK_DIR", "")
            .env("MESH_INIT_DEFAULTS_DIR", "")
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn unshare -rm mesh-init");

        let mut child = ChildGuard::new(child);
        let expected_pid = child.id();
        wait_for_control_ready(&sock, &mut child);

        let host_marker_str = host_marker.to_string_lossy();
        let script = if with_old_root {
            format!(
                "/bin/busybox test -f /etc/new-root-marker && \
                 /bin/busybox test ! -e {host_marker_str} && \
                 /bin/busybox test -f /oldroot{host_marker_str} && \
                 echo PIVOT_OLD_OK pid=$$"
            )
        } else {
            format!(
                "/bin/busybox test -f /etc/new-root-marker && \
                 /bin/busybox test ! -e {host_marker_str} && \
                 echo PIVOT_OK pid=$$"
            )
        };

        let mut params = json!({
            "command": "/sbin/sh",
            "args": ["-c", script],
            "root": new_root.to_string_lossy(),
            "root_mode": "auto"
        });
        if with_old_root {
            params["old_root"] = json!("/oldroot");
        }

        let reply = rpc_call(
            &sock,
            &json!({"jsonrpc":"2.0","id":2,"method":"mesh-init.pivot","params":params}),
        );
        assert!(reply.get("error").is_none(), "{reply:?}");
        assert_eq!(
            reply.pointer("/result/root_mode"),
            Some(&json!("pivot_root")),
            "{reply:?}"
        );
        assert_eq!(reply.pointer("/result/pid"), Some(&json!(expected_pid)));
        if with_old_root {
            assert_eq!(
                reply.pointer("/result/old_root"),
                Some(&json!("/oldroot"))
            );
        }

        let (exit_status, stdout, stderr) = wait_child_output(child, Duration::from_secs(10));
        assert!(
            exit_status.success(),
            "with_old_root={with_old_root} exit={exit_status:?}\nstdout={stdout}\nstderr={stderr}"
        );
        let expected_marker = if with_old_root {
            format!("PIVOT_OLD_OK pid={expected_pid}\n")
        } else {
            format!("PIVOT_OK pid={expected_pid}\n")
        };
        assert!(
            stdout.contains(&expected_marker),
            "with_old_root={with_old_root} stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

#[test]
fn pivot_via_dynamic_schema_tagged_cbor() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let config_dir = base.join("etc");
    let log_dir = base.join("logs");
    let sock = base.join("mesh.sock");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&log_dir).unwrap();

    let mut child = spawn_daemon(&mesh_init_bin(), base, &sock, &config_dir, &log_dir, &[]);
    let expected_pid = child.id();
    wait_for_control_ready(&sock, &mut child);

    let seq_sock = base.join("mesh.sock.fval");
    let catalog = load_tools_catalog();
    let mut record = catalog
        .parse_argv(
            "mesh-init.pivot",
            &[
                "command=/bin/sh".to_owned(),
                r#"args=["-c","echo CBOR_PIVOT pid=$$ var=$PIVOT_CBOR_VAR"]"#.to_owned(),
                r#"env={"PIVOT_CBOR_VAR":"dynamic-schema"}"#.to_owned(),
                "stop_services=false".to_owned(),
            ],
        )
        .expect("parse_argv mesh-init.pivot");
    record.id = Some(json!(99));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let reply = rt.block_on(async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match mesh::seqpacket::UnixSeqpacket::connect(&seq_sock).await {
                Ok(stream) => break stream,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(err) => panic!("connect seqpacket sock {}: {err}", seq_sock.display()),
            }
        };
        stream
            .send_cbor_record(&record, &[])
            .await
            .expect("send cbor record");
        let (reply, fds) = stream
            .recv_cbor_record()
            .await
            .expect("recv cbor record")
            .expect("reply present");
        assert!(fds.is_empty(), "expected no returned fds");
        reply
    });

    assert_eq!(reply.id, Some(json!(99)));
    let result = reply.result.expect("cbor reply result");
    assert_eq!(result.get("success"), Some(&json!(true)), "{result:?}");
    assert_eq!(result.pointer("/data/command"), Some(&json!("/bin/sh")));
    assert_eq!(result.pointer("/data/pid"), Some(&json!(expected_pid)));
    assert_eq!(result.pointer("/data/stop_services"), Some(&json!(false)));

    let (exit_status, stdout, stderr) = wait_child_output(child, Duration::from_secs(10));
    assert!(
        exit_status.success(),
        "exit={exit_status:?}\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains(&format!("CBOR_PIVOT pid={expected_pid} var=dynamic-schema\n")),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
