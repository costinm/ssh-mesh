# mesh-init Config

Requires Linux 5.11 or newer for `close_range(CLOSE_RANGE_CLOEXEC)`.

`mesh-init` loads services from `*.toml` files. Service names come from the
filename stem: `worker.toml` defines service `worker`. Socket activation is
declared in the same file with an optional `[Socket]` table.

When started as root and `MESH_INIT_DIR` is unset, core config is loaded from
`/home/admin/etc/mesh-init`. `MESH_INIT_DIR` replaces that default directory.
Treat this tree as privileged: admin-authored units can currently execute
as root. Keep privileged binaries, environment files and symlink targets
outside desktop control. Only root can pivot a root supervisor or change
its configuration directories at runtime.
For `RootDirectory`, `BindPaths` or `BindReadOnlyPaths`, the manifest and
its ancestors must be owned by root or admin and must not be group- or
world-writable. This applies to the resolved path as well.
Non-root `mesh-init` defaults to `$HOME/etc/mesh-init`.

Packages can install a read-only directory at `share/mesh-init/fallback`
beside their `bin` directory. Mesh-init uses it automatically.
Set `MESH_INIT_FALLBACK_DIR` to override it with another directory of packaged `*.toml`
units to load them in place, without copying or requiring a populated operator
home. Unset or empty disables this layer and preserves legacy startup seeding.
The operator directory (default above, or `MESH_INIT_DIR`) takes precedence by
service filename: an operator unit replaces the entire fallback unit, never
merging fields. Unique units in either directory are loaded. Missing directories
are skipped. Root's default is independent of `HOME`, including unset/empty
`HOME`; existing `MESH_HOME`/`MESH_HOME_BASE` layout overrides still apply.

With a nonempty fallback setting, automatic startup seeding is disabled;
neither directory is created or populated by the loader. `MESH_INIT_DEFAULTS_DIR`
still controls only the legacy copy-based seed source, not this live layer.
An explicit `mesh-init seed [--preview]` still targets the operator directory.
The fallback is never a seed destination.

At startup, a malformed/unreadable operator unit is warned about and omitted,
not replaced with its fallback. Reload rejects the whole snapshot on such an
error, retaining live configuration. Shadowed fallback files are not parsed.
Use the reload RPC to pick up added/removed overrides; removing an override
reveals the fallback unit again. An individual `start` retains its existing
source-path refresh/cached-config behavior and is not a directory rescan.

After editing, adding or removing a core service file, call the `reload` RPC
(`mesh --rpc-format fval unix:///run/mesh/mesh-init/mesh.sock.fval mesh-init reload`).
Reload reconciles the activation sockets in place, so it also works when
mesh-init is PID 1. Unchanged sockets retain their bound descriptors and queued
connections. Moving a port or Unix socket to another service stops the old
service and transfers the listener to the new one; changing a running service
restarts that service with its updated configuration. Removed core services are
stopped and unloaded. Unchanged running services execute `ExecReload`.
A running service with `KillMode=none` or `SendSIGKILL=false` must be stopped
before its config can be replaced; reload rejects that policy before making
changes. Other replaced children are confirmed exited through captured pidfds
before any listener ownership is transferred or released.

A malformed or unreadable file rejects the whole config snapshot. A later
socket bind or child start failure is returned to the caller; successfully
applied changes remain in effect. Fix the reported error and call `reload`
again; failed sockets are retried even if their config did not change. Reload
does not replace the mesh-init executable or its own control socket.

Service definitions are node-local client policy: they describe how processes
on this node connect to a logical FQDN, including `[Mesh].Address`, transport,
and encoding. `ExecStart` is the local-exec
connection mechanism, comparable to invoking a remote serverless service over
HTTPS. Existing lifecycle, socket, environment, network, and resource fields
remain unchanged. A future `[Workload]` section will make provider-side
runtime/resource policy explicit; this iteration does not move existing
fields.

For on-demand `start NAME` requests without a loaded core config, root mode
looks for `/opt/NAME/etc/mesh-init/NAME.toml` and then
`/home/NAME/etc/mesh-init/NAME.toml`; `/home` wins. If `/home/NAME` exists,
its UID/GID become the service identity. If it does not exist, mesh-init
allocates a UID/GID in `/home/admin/etc/uidmap`, creates `/home/NAME`, and
creates `/run/user/UID` mode `0700`. If `USER_INIT` is set, config lookup uses
the legacy `<USER_INIT>/NAME/init.toml` path, but root-mode identity still
comes from `/home/NAME` or the uidmap allocator.

The mesh sidecar can start services on-demand when SSH or HTTP requests use the service
name, by calling the 'start' method on mesh-init. 

## TOML Service Files

Service files are TOML documents. The required table is `[Service]`.

### `[Service]`

Systemd-compatible fields:

- `ExecStart` (string, required): command line. The first word is resolved from
  the service PATH when it is not an absolute path; remaining words become
  argv. Single quotes, double quotes, and backslash escaping are supported.
- `ExecStartPre`, `ExecStartPost`, `ExecStop`, `ExecReload` (string or string
  list): hook commands run through `/bin/sh -c`.
- `Type` (string): supported values are `oneshot` (runs once at startup), and `exec` (starts as a daemon at boot). If omitted or empty, the service does not auto-start at boot and is only started on-demand via socket activation or an explicit start command.
- `User` (string): user name or numeric UID string. Names are resolved with passwd.
- `Group` (string): group name or numeric GID string. Names are resolved with the group database. When omitted, a named `User` uses its primary passwd GID.
- `RootDirectory` (string, optional): absolute operator-prepared application
  root; missing optional mount subdirs (`home`, `proc`, `sys`, `dev`, `nix`,
  `tmp`, `var/tmp`, `run`, `z`, `z/composefs`) are skipped without overlay,
  created in the merged upper with `RootOverlay`. When `home` is mounted as
  `tmpfs`, `$APP_HOME` is bind-mounted at `/home/<service>`.
  When `/nix/store` already exists inside `RootDirectory`, host `/nix` is not
  over-mounted so the image's own verified Nix store is preserved. `/tmp`,
  `/var/tmp`, `/run`, and private `/dev/shm` inside `RootDirectory` receive
  volatile `tmpfs` mounts, and non-root services receive `/run/user/<uid>` with
  `XDG_RUNTIME_DIR=/run/user/<uid>` automatically when `/run` is present.
- `RootOverlay` (bool, optional, default `false`): overlay `RootDirectory`
  with a per-app writable upper at `$APP_HOME/rootfs/rw`; concurrent sessions
  share the same upper (writes visible across sessions).
- `WorkingDirectory` (string): child working directory. Defaults to the
  service home, normally `/home/<service>`.
- `Restart` (string): `no`, `always`, `on-success`, `on-failure`,
  `on-abnormal`, or `on-abort`.
- `RestartSec`, `TimeoutStartSec`, `TimeoutStopSec` (duration string): seconds
  by default; `ms`, `s`, `min`, and `h` suffixes are accepted.
- `KillSignal` (string): common signal name such as `SIGTERM`, `TERM`, or a
  numeric signal.
- `KillMode` (string): parsed as `control-group`, `mixed`, `process`, or
  `none`. Current enforcement is process-oriented except `none`, which skips
  signalling the main process.
- `SendSIGKILL` (boolean): controls final SIGKILL after `TimeoutStopSec`.
- `UMask` (octal string): child umask.
- `StandardOutput`, `StandardError` (string): daemon-started service stdio.
  Supported values are `inherit`, `null`, `journal`, `journal+console`, `kmsg`,
  `kmsg+console`, `console`, `file:/path`, `append:/path`, and
  `truncate:/path`. Journal/kmsg/console values inherit mesh-init's own
  stdout/stderr destination. `StandardError = "stdout"` shares stdout.
- `TTYPath` (absolute device path, Linux only; requires the default
  `console-tty` Cargo feature, disableable via `--no-default-features`):
  mesh-init opens a dedicated terminal for `ExecStart` and makes it the
  controlling terminal for stdin, stdout, and stderr. The daemon needs
  read/write access and the kernel must allow the terminal operations;
  mesh-init never takes a terminal from another session. `User` and `Group`
  follow normal service rules, and `PrivateDevices = true` is supported (the TTY
  is opened and claimed before sandbox setup). Reserve the device for this
  service alone, with no getty, display server, or other reader. Use an unused
  text VT such as `/dev/tty8` and switch to it manually, or use a dedicated
  serial port such as `/dev/ttyS0`, `/dev/ttyUSB0`, or its
  `/dev/serial/by-id/...` symlink. When mesh-init runs as root, the service
  config path must be absolute and resolve through root-owned directories and
  symlinks without world-writable or non-sticky group-writable components (for
  example `/etc/mesh-init/...` or symlinks into `/nix/store`).
- `TTYActivateOnInput` (boolean, default `false`): With `Restart = "no"`,
  mesh-init waits for a key before launching the program. Switching to the VT
  alone does not start it. The wake byte is consumed, and queued input is
  discarded on handoff and rearm. The terminal rearms when the program exits,
  even on failure. Auto-start follows `Type`: set `Type = "exec"` to arm
  automatically at boot/reload, or omit `Type` to keep the unit dormant until
  explicitly started. Calling `start` on a `TTYActivateOnInput = true` unit
  arms the watcher (even before a hotplug device like `/dev/ttyUSB0` exists);
  missing or detached devices are not polled — a parked watcher wakes only on a
  matching Linux `uevent` (via built-in `NETLINK_KOBJECT_UEVENT`, failing soft if
  unavailable), an injected `device.event`, or an explicit `start`. Calling
  `start` on a `TTYActivateOnInput = false` unit launches `ExecStart`
  immediately on the device. Calling `stop` disarms the watcher and stops any
  running process.

  Boot-armed key-to-start VT service (use an existing non-root account and group):

  ```toml
  [Service]
  Type = "exec"
  ExecStart = "/usr/local/bin/console-frontend"
  User = "console-locker"
  Group = "console-locker"
  TTYPath = "/dev/tty8"
  TTYActivateOnInput = true
  Restart = "no"

  [Environment]
  TERM = "linux"
  ```

  On-demand USB serial service (`Type` omitted — dormant until `start usb-console`,
  e.g. triggered on device attach):

  ```toml
  [Service]
  ExecStart = "/usr/local/bin/usb-console-app"
  User = "console-locker"
  Group = "console-locker"
  TTYPath = "/dev/ttyUSB0"
  TTYActivateOnInput = true
  Restart = "no"
  ```
- `SupplementaryGroups` (string or string list): group names or numeric GID
  strings.
- `OOMScoreAdjust` (integer, -1000..1000): applied as the Linux OOM score
  adjustment and used as mesh priority. Internal priority is
  `OOMScoreAdjust + 1000`, clamped to `0..2000`; lower is more protected.
- `NoNewPrivileges` (boolean): applied with `prctl(PR_SET_NO_NEW_PRIVS)` when
  set.
- `PrivateNetwork` (boolean): applied with `unshare(CLONE_NEWNET)`.
- `PrivateTmp` (boolean): creates private tmpfs mounts for `/tmp` and
  `/var/tmp`.
- `PrivateDevices` (boolean): creates a minimal private `/dev` with `null`,
  `zero`, `full`, `random`, `urandom`, `tty`, `pts`, and `shm`.
- `ProtectSystem` (string): `true`, `full`, `strict`, or `off`. Any service
  that creates a private mount namespace also gets `/nix` and `/opt`
  bind-remounted read-only when those paths exist. `true` also makes `/usr`,
  `/boot`, and `/efi` read-only. `full` adds `/etc`. `strict` makes `/`
  read-only.
- `ProtectHome` (string): `true`, `yes`, `read-only`, `tmpfs`, or `off`.
  Applies to `/home`, `/root`, and `/run/user`. `true`/`yes` hides them with
  mode-000 tmpfs mounts, `read-only` bind-remounts them read-only, and `tmpfs`
  overlays them with mode-0755 tmpfs mounts. Missing paths are skipped.
- `ReadWritePaths`, `ReadOnlyPaths`, `InaccessiblePaths` (string or string
  list): path-based mount protections. Paths must be absolute.
- `BindPaths`, `BindReadOnlyPaths` (string or string list): bind mounts applied
  inside the private mount namespace (`[-]/abs/src[:/abs/dst]`, prefix `-` skips
  missing sources; omitting `:/abs/dst` mounts at the same path). Inside
  `RootDirectory`, destinations are resolved inside the chroot and applied before
  `chroot` (and also work without `RootDirectory`, e.g. binding `/mnt/app/nix:/nix`).
- `CapabilityBoundingSet`, `AmbientCapabilities` (string or string list):
  common Linux capability names. Supported names are `CAP_CHOWN`,
  `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_KILL`, `CAP_SETGID`, `CAP_SETUID`,
  `CAP_SETPCAP`, `CAP_NET_BIND_SERVICE`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, and
  `CAP_SYS_ADMIN`. `CapabilityBoundingSet = []` explicitly drops all supported
  capabilities; omitting the field leaves the bounding set unchanged.

Unsupported hardening values or capability names are logged with `WARN` and
fail only that service start. mesh-init continues running.

Before spawning a service, mesh-init creates `/run/mesh/<service-name>/`, sets
mode `0777`, and when running as root changes ownership to the service
`User`/`Group`. This directory is the default place for service-owned UDS
control sockets and runtime files. Socket servers must still perform
peer-credential authorization; the directory permission is for reachability and
socket lifecycle, not authorization.

- `AllowDangerousEnv` (array of strings, default `[]`): dangerous
  caller-supplied environment variables this service accepts. Exact names and
  trailing-`*` prefix patterns are supported. By default mesh-init drops
  dangerous caller env such as `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`,
  `ENV`, `BASH_FUNC_*`, `PYTHONPATH`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`, and
  `PATH`. Set `MESH_DANGEROUS_ENV` on mesh-init to replace the global dangerous
  list with comma-separated names/prefixes. Client-side code decides which env
  variables to send; mesh-init only filters what it receives.

Custom mesh-init health and lifecycle fields:

- `ReadyMatch` (string): substring to search for in stderr. The service is considered ready when this is seen.
- `WatchdogMatch` (string): substring to search for in stderr. Only lines containing this pattern reset the watchdog timer. Defaults to `"active"` if `WatchdogSec` is set.
- `WatchdogSec` (integer or duration string): watchdog timeout. If no line matching `WatchdogMatch` is printed in this duration, the service is killed and restarted.
- `IdleTerminationSec` (integer or duration string): stop the service after this duration of being idle, frozen or not. A service is idle when its activity counters (self-reported over NOTIFY_SOCKET or the legacy stderr metrics) are all zero and no output has been written to stderr.

Idle freeze (the service self-reports idle over NOTIFY_SOCKET; see ENV.md):

- `IdleAction` (string): `freeze`, `stop`, or `none`. `freeze` parks the cgroup
  with `cgroup.freeze` after the idle window and wakes it on the next
  connection; `stop` terminates the service; `none` (default) only counts.
- `IdleFreezeSec` (integer or duration string): idle window before the
  prepare-freeze handshake. A configured window implies `IdleAction = 
  "freeze"` when `IdleAction` is omitted.
- `IdleDetect` (string): detection for services without self-reports; only
  `"socket"` is defined (reserved, phase 2e). Requires mesh-init-owned
  listeners.

Pressure policy (phase 3):

- `Evictable` (boolean): set to `false` to shield the service from trim,
  freeze, and eviction under memory pressure. Defaults to evictable.
- `MemoryReclaimOnFreeze` (boolean): write `memory.reclaim` to the service
  cgroup after an idle or pressure freeze.

### Unsupported systemd features

The following systemd features are explicitly **not supported**:
- Service dependencies (`Wants=`, `Requires=`, `After=`, `Before=`) are not supported.
- `ExecStopPost` is not supported (only `ExecStartPre`, `ExecStartPost`, `ExecStop`, and `ExecReload` are supported).

`Type = "notify"` is supported: mesh-init sets `NOTIFY_SOCKET` for every
service it spawns and treats `READY=1` as readiness, `WATCHDOG=1` as a
watchdog ping, and `FDSTORE=1` as sockets to hand back on restart.

mesh-init extension fields:

- `MeshActivationMode = "managed"`: fixed `start_terminal` template.
  Set a non-root `User`, `Restart="no"` and an explicit `[[Peer]]` with
  `uid` for each permitted caller. Omit `[Socket]`, `Type` and `TTYPath`.
  For numeric users without `Group`, root resolves the primary group or
  uses the UID as GID. Root groups are refused. Leave `ProtectHome` off:
  it masks or write-protects `/run/user`, including the app runtime.
  Keep `SendSIGKILL=true` and `KillMode=control-group` or `mixed`.
  Use only `ExecStart`. Set an absolute `HOME` or `WorkingDirectory`;
  if both are omitted the UID must have a passwd home. Slot directories
  are never created. Changing or removing the template stops its instances.
  The caller passes a Unix stream for stdio. Admission is returned in the
  RPC reply; the executable confirms application startup on the stream.
  Each invocation uses a tracked `NAME@N` service and its own cgroup.
  If a wrapper exits first, the service stays active with no main PID
  until the last descendant exits. Stop and eviction target the scope.
  Stopped slots are reusable. `MESH_INIT_MAX_ACTIVATION_CHILDREN` bounds
  slots per template (default 64). No per-instance notify socket is created.
- Other `MeshActivationMode` values: `stdio` or `hybrid`. `stdio` passes accepted
  sockets as stdin/stdout/stderr. `hybrid` delivers accepted sockets to the
  service's FVal4 `SOCK_SEQPACKET` socket (`.fval`) via `mesh.accepted_fd`
  `(2000, 4)` with `SCM_RIGHTS`.
- `MeshActivationSocket` (string): Unix socket path used by `hybrid` activation
  (`.fval` is appended if omitted). If omitted, mesh-init uses the service's
  default control socket `.fval` path.

Removed fields: `MeshName`, `MeshArgs`, `MeshPriority`, and `MeshOneshot`.
Use the filename, `ExecStart`, `OOMScoreAdjust`, and `Type = "oneshot"`.

### `[Resources]`

mesh-init extension table for cgroup v2 resource controls:

- `MemoryMin` (string): maps to `memory.low`.
- `MemoryHigh` (string): maps to `memory.high`.
- `MemoryMax` (string): maps to `memory.max`.
- `CPUWeight` (integer): maps to `cpu.weight`.

Memory strings may use raw bytes or `K`, `M`, `G`, `T` suffixes.

### `[Environment]`

mesh-init extension table. Each key/value pair is passed as an environment
variable to the service.

### `[Network]`

mesh-init extension table for service network setup:

- `backend`: `none`, `pasta`, or `mesh-tun`.
- `command`: sidecar command for backends such as `pasta`.
- `args`: sidecar argv list.
- `env`: sidecar environment map.
- `control_socket`: shared mesh-tun control socket.
- `if_name`: interface name inside the service namespace.
- `address`: service-side address, for example `10.5.0.2/24`.
- `gateway`: default-route gateway.
- `mtu`: service-side interface MTU.
- `default_route`: boolean.
- `egress_redirect_port`: TCP redirect listener port.
- `egress_redirect_uid`: uid excluded from egress redirects.

### Auth Tables

mesh-init extension tables:

- `[[Peer]]`: embedded auth peer. Supported fields are the same as `auth.toml`,
  including `uid`, `id`, `email`, and `delegate`.
- `[[MeshImpersonation]]`: embedded impersonation rule with `from` and `to`.

#### SSH Broker Delegation (`auth.toml`)

At startup, `mesh-init` reads its app `etc/auth.toml` (default for root:
`/home/mesh-init/etc/auth.toml`). Use one exact mapping per principal:

```toml
[[peer]]
id = "admin"
uid = 2900

[[peer]]
email = "owner@example.org"
uid = 3101

[[peer]]
id = "user"
uid = 3102
```

Use the actual local account UIDs. The file and all ancestor directories must be
owned by `root` or `admin` (UID `2900`) when running as root (or `root` / the
supervisor UID when unprivileged), with no symlinks and no group or other write
access. Restart `mesh-init` to apply changes. Missing or invalid configuration
denies delegated calls; a mapping grants only the mapped account's existing
permissions.

Only the `MESH_SSH_MESH_UID` socket peer may assert `from`. `mesh-init` checks
each record, ignores any wire UID, and uses the mapped account's primary GID
(or the numeric UID if no passwd entry exists). Anonymous, unmapped, ambiguous,
and broker-UID mappings are denied. Unstamped broker requests are limited to
`start`, `stop`, `prepare_activation`, `start_terminal` (with `home`, `uid`,
and 1 or 3 FDs), `terminal_resize`, and `terminal_command`.
- `[[Trigger]]`: bounded CEL policy chains attached to admission hooks:
  - Default builds evaluate pure synchronous predicates (no active calls) on
    `control.request`, `service.pre_start`, and `service.pre_stop`.
  - Schema: `name` (string), `trigger` (`on` / `hook` aliases), `enabled` (bool,
    default `true`), `priority` (int, ascending), `policy` (`default` alias;
    `"continue"`, `"accept"`/`"allow"`, or `"deny"`), `fail_closed` (bool),
    `rules` (CEL strings or tables with `when`/`expr`/`if`, `verdict`/`action`
    [`"continue"`, `"accept"`/`"allow"`, `"deny"`, `"return"`], `code`, `reason`,
    `set`/`mutations`), and optional `[Trigger.limits]`.
  - Optional `--features advanced-hooks` adds active lifecycle/event triggers
    (`service.post_start`, `service.exit`, `pressure.changed`, `config.reload`,
    `device.event` [`MESH_INIT_UEVENT_GROUP`], `net.event` [`MESH_INIT_RTNETLINK`],
    and `event`), active host calls (`mesh_init.*` and local Unix/QMUX
    `mesh.call`), `assign`, and `after_ms`.
  - Triggers in non-root `uid != 0` `config_dir` directories are stripped by
    `apply_config_dir_policy`.

### Job Fields

Declarative admin-managed jobs live under `<config_dir>/jobs/<name>.toml`
(trusted directories only) and use the canonical `JobSpec` TOML schema shared
with [schedule_job](USAGE.md#jobs). They target explicit configured services
(`name` and `service` default to the filename stem when omitted) and reject
`[owner]`/`[JobOwner]`, `argv`, and `compartment`. Legacy `[Service]` +
`[Schedule]` job files remain readable with `[Service]` ignored.

- Top-level fields: `name`, `service`, `save_result`, `priority` (runtime RPC
  `schedule_job` also accepts `argv` and `compartment` for non-root callers).
- `[schedule]`: `periodic_secs`, `flex_secs`, `minimum_latency_secs`,
  `override_deadline_secs`.
- `[constraints]`: `network_type` (`none`, `any`, `unmetered`, `not_roaming`,
  `cellular`), `requires_charging`, `requires_device_idle`,
  `requires_battery_not_low`, `requires_storage_not_low`, `triggers`,
  `trigger_max_delay_secs`, and `[constraints.custom]`.
- `[backoff]`: `initial_secs`, `policy` (`exponential`, `linear`),
  `max_retries`, `max_secs`.

Runtime jobs submitted via `schedule_job` are auto-persisted by `mesh-init`
under `MESH_INIT_JOBS_DIR` as mode-`0600` `[owner]` + `[spec]` files inside a
private `0700` directory. `[owner]` is recorded strictly from socket
credentials; persisted runtime jobs preserve caller UID/GID, cannot run as a
different identity or gain extra permissions, and are cleaned up on terminal
completion, `max_retries` failure, or cancellation. Adding `[Schedule]` to a
service unit file alone does not register a job.

### `[Socket]`

Optional systemd-compatible socket activation table in the same TOML document
as `[Service]`.

An otherwise empty `[Socket]` declares one `Accept=false` stream listener at
the service's standard mesh socket, normally
`/run/mesh/<service>/mesh.sock`.

Systemd-compatible fields:

- `[[Socket.Listen]]`: ordered listener entry. `Type` is `stream` or
  `datagram`; `Address` is a TCP/UDP port or address, Unix socket path, or
  `vsock:CID:PORT` for stream listeners; `Name` is an optional fd name.
- `ListenStream`: shorthand string or string list for stream listeners.
- `ListenDatagram`: shorthand string or string list for datagram listeners.
- `Accept`: boolean. `false` passes listener FDs with systemd activation;
  `true` accepts connections in mesh-init. Datagram listeners only support
  `Accept=false`.
- `SocketMode`: Unix socket mode, for example `0o660`.
- `SocketUser`: Unix socket owner.
- `SocketGroup`: Unix socket group.
- `FileDescriptorName`: descriptor name or descriptor name list for
  `Accept=false` activation.

No xinetd-style listener-fd mode is supported. Hybrid accepted-fd forwarding is
selected in `[Service]` with `MeshActivationMode = "hybrid"`.

When a service has multiple `Accept=false` listeners, mesh-init passes all of
them to the child in declaration order using the systemd convention:
`LISTEN_FDS=N` and descriptors starting at fd 3. Use `[[Socket.Listen]]` when
mixed stream/datagram ordering matters. The shorthand arrays are expanded as
all `ListenStream` entries first, followed by UDP `ListenDatagram` entries and
then Unix datagram entries.
# Per-application roots

`RootDirectory` (string, optional): absolute path to an operator-prepared application root. When set, the service runs with that directory as its filesystem root (chroot). When omitted, the service runs in the host filesystem.

Requirements:
- Absolute path; relative paths and `..` rejected
- Root must exist and be a directory (not `/`)
- Must contain real directories: `/home`, `/proc`, `/sys`, `/dev`, `/nix`, `/z` (build the image with these)
- Missing mount points fail at launch; mesh-init does not create them

Default mounts (inside the root):
- `/home/APP` — read-write persistent app home (other `/home/*` hidden)
- `/proc`, `/sys`, `/nix`, `/z/composefs` — read-only
- `/dev` — minimal (null, zero, full, random, urandom, tty, pts, ptmx)

`WorkingDirectory` and executable paths resolve **inside** the root. `HOME` is `/home/APP`. The image must provide binaries, loaders, libraries, `/etc`, and shell.

Example: `examples/app-root.toml`

## Compartments

Reserve UID **and** GID 10000–19999 exclusively for applications on the host.
Root mesh-init accepts launches from system (1000), ssh-mesh (150) and
shell (2000). Each can run arbitrary code in any profile, including existing
profiles. Use the default build with `user-runtime-dir`. No passwd entries
or application units are needed.

Reserve 2000 for shell and 2900 for admin before deployment.
See [UID settings](ENV.md#privileged-uids).

The launcher sends [start_terminal](API.md#16-start_terminal--start-a-terminal-managed-template-or-compartment-with-attached-file-descriptors)
with a profile (1–100 ASCII letters, digits, `.`, `_`, `-`, starting with a
letter or digit) and an argument vector. Every launch gets a separate cgroup.
The profile shares one UID=GID, private HOME and `/run/user/UID`. Applications
start without supplementary groups or capabilities, with `NoNewPrivileges`
and umask `077`. Application UIDs can use only the five [job methods](USAGE.md#jobs)
on the root control sockets, scoped to their own profile.
Pre-start hooks see the proposed UID and HOME. The supervisor persists a new
profile only after admission; a later executable or spawn failure keeps it.

Keep `/var/lib/mesh-compartments/UID-PROFILE/home` on persistent storage
(`MESH_INIT_COMPARTMENT_DIR` overrides the base). Keep the parent directories
root-owned and non-writable by others. Preserve the whole tree and numeric
owners across upgrades. Deleting a mapping can recycle an identity.
Protect the UI home separately; normal Unix file permissions still apply.
