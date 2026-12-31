# mesh-init environment variables

Canonical contract: [`../../proto/mesh-init.proto`](../../proto/mesh-init.proto) (`MeshInitConfig`, `ServiceUnitConfig`, `JobSpec`) and [`../../proto/trace.proto`](../../proto/trace.proto) (`LogConfig`). Optional supervisor configuration is read from `/home/admin/etc/mesh-init.toml` (root) or `$HOME/etc/mesh-init.toml` (non-root) with precedence **env var > `mesh-init.toml` > built-in default**.

Common variables inherited from the `mesh` crate are documented in
[`../mesh/ENV.md`](../mesh/ENV.md). That includes `MESH_HOME`,
`MESH_HOME_BASE`, `MESH_OPT_BASE`, `MESH_APP_HOME`, `MESH_APP_OPT`,
`MESH_RES_DIR`, `MESH_SYSTEM_UID`, `MESH_SSH_MESH_UID`, `MESH_SHELL_UID`,
`MESH_TRACE_LEVEL`, `MESH_LOG_DIR`, `MESH_LOG_NAME`, `MESH_LOG_FILE_MAX_BYTES`,
`MESH_LOG_MAX_TOTAL_BYTES`, `LISTEN_FD`, `LISTEN_FDS`, and `LISTEN_FDNAMES`.

## mesh-init

Root supervisors default to `<admin_home>/logs` (`/home/admin/logs`), and
non-root supervisors to `$HOME/logs`. `MESH_LOG_DIR` overrides the directory.
`mesh-init.log` contains structured supervisor warnings/errors; in daemon mode,
inherited stdout/stderr from the supervisor and its children append to
`mesh-init-console.log`, including startup panics before tracing initializes.
Both files are created before services start, with mode `0640`; root assigns
them and newly created log directories (`0750`) to the admin account when present
and its primary group. Existing directory ownership/permissions are preserved;
an operator-selected directory must already allow admin to traverse it.
This works with mesh-init as PID 1 and without systemd.
Explicit service `StandardOutput`/`StandardError` settings still take precedence.
`MESH_LOG_NAME` overrides the structured log filename inside `MESH_LOG_DIR`; the console log remains `mesh-init-console.log` in `MESH_LOG_DIR`. Both files use the common `mesh::logging` writer and rotate with `MESH_LOG_FILE_MAX_BYTES` and `MESH_LOG_MAX_TOTAL_BYTES` (per log). Ownership and
mode are retained on replacement files. A bounded pipe collects inherited
output, so long-running children do not keep writing to a renamed old file.
`MESH_SERVICE_NAME` also controls the structured filename through the common
path resolver; mesh-init does not pre-create a separate structured file.
`--help` and `seed` output stay
on the invoking terminal. Foreground command mode (`mesh-init COMMAND ...`)
retains the caller's stdout/stderr; its structured supervisor logs still go to
the file, but command output is not captured in the console file.
A failure to prepare logs is reported on the original
stderr and does not prevent the supervisor from starting.

| Variable | Default | Effect |
| --- | --- | --- |
| `MESH_INIT_PRIVILEGED_UIDS` | `0,2900,150` | Comma-separated UIDs allowed to operate on services for other UIDs/GIDs (overrides `[identities].privileged_uids`). |
| `MESH_INIT_MAX_ACTIVATION_CHILDREN` | `64` | Maximum concurrent `Accept=true` or template children (overrides `[limits].max_activation_children`). |
| `MESH_INIT_REAP_ALL` | `false` unless PID 1 | When `1` or `true`, reap orphan descendants via `waitpid(-1)` when not PID 1 (overrides `[runtime].reap_all`). |
| `MESH_INIT_MAX_CONTROL_CONNECTIONS` | `64` | Maximum concurrent control-socket connections (overrides `[limits].max_control_connections`). |
| `MESH_INIT_RTNETLINK` | `true` | Set `0`/`off`/`false` to disable the built-in `NETLINK_ROUTE` (`net.event`) listener (overrides `[runtime].rtnetlink`). |
| `MESH_INIT_UEVENT_GROUP` | `1` | Linux `NETLINK_KOBJECT_UEVENT` multicast group bitmask (`0` disables; overrides `[runtime].uevent_group`). |
| `MESH_INIT_SEED` | `true` | Set `0`/`off` to disable first-boot default seeding when live fallback is unused (overrides `[runtime].seed`). |

## Direct VM boot (Linux prototype)

Pass `MESH_INIT_VM=1` as a kernel init environment variable to opt in when
mesh-init is PID 1. Stage `/dev`, `/proc`, `/sys`, `/run`, and `/tmp` as
directories on the already-mounted virtiofs root. Pass a staged static
executable as the init command to run it under the supervisor. No workspace
or network setup is performed. Setup failure or supervisor exit powers off
the guest; the VM path never hands off PID 1.

## Child environment

| Variable | Set for | Effect |
| --- | --- | --- |
| `XDG_RUNTIME_DIR` | Non-root services and their lifecycle hooks under root mesh-init on Linux | With the default `user-runtime-dir` feature, mesh-init prepares `/run/user/<uid>` (mode `0700`) before `ExecStartPre` or the main process, unless the launcher inherited or passed a value. Values in service TOML are ignored. Services with the same UID share the directory. Services with `RootDirectory` or restrictive `ProtectHome` manage their own runtime. Unsafe or unavailable directories are logged and left unchanged. |
| `NOTIFY_SOCKET` | every spawned service | Path of the service's sd_notify-compatible datagram channel. The service may send `READY=1`, `WATCHDOG=1`, `STOPPING=1`, `STATUS=…`, `FDSTORE=1`+`FDNAME=…`, and the mesh extensions `X_MESH_IDLE=1`/`X_MESH_BUSY=1` (with `X_MESH_ACTIVE=`, `X_MESH_CONNS=`, `X_MESH_WAKE_AT=`). mesh-init verifies the sender PID belongs to the service cgroup before applying anything. Set `NOTIFY_SOCKET = "none"` in `[Environment]` to disable the channel. |
| `MESH_IDLE_GRACE` | every spawned service | Idle grace period in seconds for the mesh activity tracker (see `../mesh/`): all counters (connections, requests, holds) must be zero for this long before the service reports idle. Default 2 s. |

## Pressure thresholds

| Variable | Default | Effect |
| --- | --- | --- |
| `MESH_INIT_PSI_LOW` | `5.0` | Memory PSI some avg10 entering the Low level (trim). |
| `MESH_INIT_PSI_MEDIUM` | `20.0` | Enter Medium (reclaim frozen/idle cgroups). |
| `MESH_INIT_PSI_HIGH` | `40.0` | Enter High (freeze idle services). |
| `MESH_INIT_PSI_CRITICAL` | `60.0` | Enter Critical (stop evictions). |

## Privileged UIDs

Set a non-root role's environment variable to `none` or `off` to disable it.
System, ssh-mesh and shell can all launch [compartments](CONFIG.md#compartments).

| UID  | Env var                  | Default | Purpose                                              |
|------|--------------------------|---------|------------------------------------------------------|
| 0    | (root)                   | —       | Unrestricted, always trusted.                        |
| 1000 | `MESH_SYSTEM_UID`        | 1000    | `system` (AID_SYSTEM): compositor, bar and application launcher. |
| 2900 | — | fixed | `admin`: host manifests, reload, shutdown, observer controls, and cross-UID service/job privilege (`pivot` and `config_dir` remain root/daemon-owner only; `system`/`1000` has no cross-UID impersonation). |
| 150  | `MESH_SSH_MESH_UID`      | 150     | ssh-mesh service account. Trusted for terminal/start operations and impersonation. **Not** authorized for system-wide observer methods (`freeze_process`, `move_process`, `cgroup_high`, `clear_refs`, `freeze_cgroup`) — those require root or admin. |
| 2000 | `MESH_SHELL_UID` | 2000 | `shell` (AID_SHELL): launch compartments and control its instances. No general impersonation or supervisor administration. |

`MESH_INIT_PRIVILEGED_UIDS` controls general impersonation separately.
Do not add the shell UID to that list. Reserve 10000–19999 for app UIDs/GIDs.

## Socket Activation Syntax

`mesh-init` implements a small systemd-compatible `[Socket]` subset inside each
service `.toml` file. For VSOCK stream listeners, use:

```toml
[Service]
ExecStart = "/opt/example/bin/server"

[Socket]
Accept = false

[[Socket.Listen]]
Type = "stream"
Address = "vsock:2:5000"
Name = "vsock"
```

Use `Address = "vsock::5000"` to omit the CID and bind `VMADDR_CID_ANY`.
For ordered mixed listeners, use `[[Socket.Listen]]` entries:

```toml
[Service]
ExecStart = "/opt/example/bin/server"

[Socket]
Accept = false

[[Socket.Listen]]
Type = "stream"
Address = "8443"
Name = "http-secure"

[[Socket.Listen]]
Type = "datagram"
Address = "127.0.0.1:8444"
Name = "udp-events"

[[Socket.Listen]]
Type = "stream"
Address = "vsock:2:5000"
Name = "vm-ipc"
```

Specialized:
| `MESH_DANGEROUS_ENV` | default dangerous env list | Comma-separated replacement for the dangerous caller env names mesh-init filters before starting services. Entries support exact names and trailing-`*` prefixes. The built-in list is `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `LD_BIND_NOW`, `LD_DEBUG`, `LD_DEBUG_OUTPUT`, `LD_DYNAMIC_WEAK`, `LD_HWCAP_MASK`, `LD_KEEPDIR`, `LD_NOEXEC`, `LD_ORIGIN_PATH`, `LD_POINTER_GUARD`, `LD_PROFILE`, `LD_SHOW_AUXV`, `LD_USE_LOAD_BIAS`, `BASH_ENV`, `ENV`, `BASH_FUNC_*`, `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5OPT`, `PERL5LIB`, `PERLLIB`, `NODE_OPTIONS`, `NODE_PATH`, `RUBYOPT`, `GEM_PATH`, `JAVA_TOOL_OPTIONS`, and `PATH`. Services can allow individual dangerous names with `AllowDangerousEnv`. |
| `MESH_TUN_CONTROL_SOCKET` | `/tmp/mesh-tun-control.sock` | Fallback control socket used when attaching a service namespace to mesh-tun and no service config `control_socket` is set. |
| `LISTEN_PID` | unset | Process ID that owns systemd-style inherited socket FDs. FDs are collected only when it matches the current process. |


Config and identity:

| `MESH_INIT_DIR` | root: `/home/admin/etc/mesh-init`; non-root: `$HOME/etc/mesh-init` | Full replacement directory for core service configs. |
| `MESH_INIT_JOBS_DIR` | root: `/var/lib/mesh-init/jobs`; non-root: `$XDG_STATE_HOME/mesh-init/jobs` (fallback `$HOME/.local/state/mesh-init/jobs`) | Private supervisor-owned state (0700) for auto-persisted runtime job records (`[owner]` + `[spec]`, 0600), work, and results. |
| `MESH_INIT_FALLBACK_DIR` | `share/mesh-init/fallback` relative to the executable’s install prefix, if present | Read-only core units loaded below the operator directory. A live fallback disables startup seeding. An explicit path overrides discovery; an empty value disables it and retains legacy seeding. |
| `MESH_INIT_DEFAULTS_DIR` | executable-relative `../share/mesh-init/defaults` | Legacy copy-based seed source, not a live config layer. Explicit `mesh-init seed` copies only missing files into the operator directory. |
| `MESH_INIT_SOCK` | `/run/mesh/mesh-init/mesh.sock` for root systems | Base mesh-init control socket path used to derive `${MESH_INIT_SOCK}.fval` unless `MESH_INIT_SEQPACKET_SOCK` is set. |
| `MESH_INIT_SEQPACKET_SOCK` | `${MESH_INIT_SOCK}.fval` | FVal4 `SOCK_SEQPACKET` control socket override; pairs each FVal4 record with any `SCM_RIGHTS` descriptors. |
| `MESH_INIT_UIDMAP` | `/home/admin/etc/uidmap` | Persistent root-mode on-demand app UID/GID map. |
| `MESH_INIT_UI_UID` | unset | Optional additional trusted launcher UID. Unnecessary when the compositor runs as system. |
| `MESH_INIT_COMPARTMENT_DIR` | `/var/lib/mesh-compartments` | Persistent, root-owned mapping and private profile homes. |
| `MESH_INIT_UID_MIN` | `2001` | First ordinary on-demand UID/GID. Allocation skips 2000, configured launcher IDs and 10000–19999 even with custom bounds. |
| `MESH_INIT_UID_MAX` | `59999` | Last UID/GID mesh-init may allocate for root-mode on-demand apps. |
| `MESH_RUN_USER_BASE` | `/run/user` | Absolute host runtime base for root-mode services and compartment allocation. The parent must exist and be trusted. Chroots retain `/run/user`. |
| `USER_INIT` | root: `/opt/<name>/etc/mesh-init/<name>.toml`, then `/home/<name>/etc/mesh-init/<name>.toml`; non-root: `$HOME/etc/mesh-init/<name>.toml` | Legacy replacement base for on-demand configs. When set, lookup is `<USER_INIT>/<name>/init.toml`. |

Deprecated - use explicit socket/config envs:

| `MESH_INIT_RUN` | `<admin_home>/run/mesh-init` | Deprecated runtime directory override; socket path is `<MESH_INIT_RUN>/control.sock`. |


## VM boot

When running as Linux PID 1 with `MESH_INIT_VM=1`, mesh-init accepts
`initos_ip=<IPv4>/<prefix>` and optional `initos_gw=<IPv4>` from the kernel's
init environment. The launcher must present the guest NIC as `eth0` (vrun
passes `net.ifnames=0`). With neither variable set, mesh-init leaves all
interfaces untouched. With `initos_ip` set, it configures `eth0`, brings
`lo` and `eth0` up, and installs a default route if `initos_gw` is set.
Invalid values or configuration failures are reported as VM boot errors.
No host tap or bridge is created by mesh-init.

## Generated Variables

Generated variables passed to child processes or activated services.

| Variable | Default | Effect |
| --- | --- | --- |
| `HOME` | service home from config or terminal request | Child process home. |
| `USER` | service/user name | Child process user name. |
| `LISTEN_FDS` | unset | Set to the number of listener FDs for Accept=false socket activation children. |
| `LISTEN_FDNAMES` | unset | Listener fd names for Accept=false children. `mesh-init` emits colon-separated names; receivers also accept spaces. Names come from `[[Socket.Listen]]` `Name` first, then `[Socket]` `FileDescriptorName`, otherwise from the service filename. |
| `MESH_INIT_CONTEXT_KIND` | unset | Activation context kind, when present. |
| `MESH_INIT_CONTEXT_USER` | unset | Activation context user, when present. |
| `MESH_INIT_CONTEXT_COMMAND` | unset | Activation-triggering command, when present. |
| `MESH_INIT_CONTEXT_JSON` | unset | Full activation context JSON, when serializable. |
| `SSH_MESH_ROUTE_USER` | unset | Compatibility alias for activation context user. |
| `SSH_MESH_ROUTE_COMMAND` | unset | Compatibility alias for activation-triggering command. |
| `SSH_MESH_ROUTE_CERTIFICATE_USER` | unset | Certificate principal/user from SSH activation context, when present. |
| `SSH_MESH_ROUTE_PEER_KEY_SHA` | unset | Authenticated peer key fingerprint from SSH activation context, when present. |
| `SSH_MESH_ROUTE_CLIENT_ID` | unset | Caller connection ID from SSH activation context, when present. |

Every service receives `HOME` for its service home and a deterministic `PATH`
beginning with `$HOME/bin`, `$HOME/.local/bin`, and
`$HOME/.nix-profile/bin`, followed by the system Nix profile,
`/run/current-system/sw/bin`, and conventional `/usr` paths. Explicit
`[Environment] HOME` or `PATH` values override these defaults. The default
working directory is `HOME`.
