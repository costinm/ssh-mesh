# `mesh-init` API (3)

Transport, framing, and descriptor-passing rules are shared in
[mesh-api/PROTOCOLS.md](../mesh-api/PROTOCOLS.md). Root-run mesh-init exposes
its FVal4 (`fval::flat`) `SOCK_SEQPACKET` control socket (with `SCM_RIGHTS`) at
`/run/mesh/mesh-init/mesh.sock.fval` (JSON, JSON-RPC, MCP, and HTTP translation
live in `ssh-mesh`, `mesh-mcp`, and `mesh-cli`). Common `mesh.*` (component
`2000`) and `trace.*` (component `2001`) methods from
`mesh::registry::ServiceRegistry` are also served on that socket, with mutating
methods (`trace.set_level`, `mesh.lifecycle`) requiring root/admin UID (or the
daemon's own UID when unprivileged).

Named-service lifecycle methods (`start`, `stop`, `freeze`, `unfreeze`) are
owner-scoped for regular accounts (`system`/`1000`, `shell`/`2000`, user UIDs):
a peer may operate a service only when its UID matches the service's effective
UID — the `[Service] User` UID when set, otherwise the daemon's own UID, since
services without a `User` run as the daemon (root on a root-run daemon). `root`
(`0`) and `admin` (`2900`) may operate any service across UIDs. Direct calls use
kernel credentials. Delegated calls use the mapped account's permissions,
including the service owner check.

### SSH broker delegation

At startup mesh-init reads its app `etc/auth.toml` (default for root:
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

Use the actual local account UIDs. The file and ancestors must be owned by
root or `admin` (UID `2900`) when running as root (or root / the supervisor UID
when unprivileged), without symlinks or group/other write access.
Restart mesh-init to apply changes. Missing or invalid configuration denies
delegated calls. A mapping grants the account's existing permissions.

Only the `MESH_SSH_MESH_UID` socket peer can assert `from`. Mesh-init checks
each record, ignores the wire UID, and uses the mapped account's primary GID
(UID for numeric accounts without a passwd entry). Anonymous, unmapped,
ambiguous and broker-UID mappings are denied. Unstamped broker requests are
limited to `start`, `stop`, `prepare_activation`, `start_terminal` with a
home, UID and one or three FDs, `terminal_resize` and `terminal_command`.

Field tags are stable wire identities. The generated public catalog is
`resources/tools.json`; regenerate it and `src/api.rs` after changing this
document.

## 1. `status` — Query status for one service or all loaded services

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | |

### Response (JSON object; untagged)

Alongside the base state report, the response carries provenance fields added
with the idle-freeze and pressure work:

- `stop_reason` — `exited`, `requested`, `idle`, `evicted`, or `crash_limit`
  when the service is stopped.
- `freeze_reason` — `user`, `idle`, or `pressure` when the service is frozen.
- `activity` — the last reported counts: `connections`, `requests`, `holds`.
- `idle` — whether the last activity report was all-zero.
- `memory_bytes` — current `memory.current` of the service cgroup.
- `autostart` — whether the supervisor starts the unit automatically at startup.

## 2. `start` — Start a configured service by name

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | |
| 2 | `args` | `array` | |
| 3 | `env` | `object` | |
| 4 | `context` | `object` | Optional activation context metadata. |

## 3. `stop` — Gracefully terminate or signal a running service

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | |
| 2 | `signal` | `i32` | |

## 4. `freeze` — Suspend a running service

Writes `cgroup.freeze=1` and waits for the kernel to confirm the frozen
state. Freezing is refused for services without a cgroup; there is no
SIGSTOP fallback.

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | |
| 2 | `reason` | `string` | Optional. `user` (default) waits for an explicit unfreeze; `pressure` also thaws on activity or when pressure clears. |

## 5. `unfreeze` — Resume a frozen service

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | |

## 6. `reload` — Reload configuration and activation sockets without restarting

Requires root or admin on a root supervisor, or root or the daemon UID otherwise.

Rescan the core config directories. Added, removed, renamed and reordered
TCP/UDP, Unix and VSOCK listeners take effect without restarting mesh-init,
including when it is PID 1. Unchanged bound sockets and their queued connections
are retained; an address can move between services. Changed running services
are stopped and restarted with the new ordered `LISTEN_FDS`/`LISTEN_FDNAMES`.
Removed core services are stopped and their stored listener FDs are released.
On-demand service configs outside the core directories remain loaded.

Core units use whole-file operator-over-fallback precedence when
`MESH_INIT_FALLBACK_DIR` is set. Removing an operator override reveals the
fallback; shadowed fallback files are not parsed.
Unreadable or malformed core unit files are logged without blocking other units.
Reload keeps the last valid config from the same file, if available, and
does not enable a shadowed fallback. Binding, stopping, starting or
`ExecReload` failures return an error;
a bind failure can leave other successfully reconciled sockets active. After
fixing a failed bind, call `reload` again even if the config is unchanged.
Unchanged running services still run their configured `ExecReload` commands.
Reload refuses to replace a running service whose old config has `KillMode=none`
or `SendSIGKILL=false`; stop that service before reloading. Other replaced
children must have exited, confirmed through captured pidfds, before their
listeners can be transferred or released.

Success returns `{"reloaded":true,"changed":N}`, where `N` counts added,
changed and removed core services. No method-specific push messages are sent;
normal service lifecycle and listener diagnostics are traced.

## 14. `reconcile` — Reconcile managed services after host resume or recovery

### Response

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `checked` | `u64` | |
| 2 | `reconciled` | `u64` | |
| 3 | `failed` | `u64` | |

## 15. `shutdown` — Gracefully stop all services and shut down mesh-init

Requires root or admin on a root supervisor, or root or the daemon UID
on an unprivileged supervisor. Policy hooks may further restrict shutdown.

## 7. `processes` — List observed processes from the process observer

## 8. `process` — Return detailed information for one process

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `pid` | `u32` | |

## 9. `cgroups` — Return all observed cgroups

## 10. `cgroup` — Return detailed information for one cgroup path

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `path` | `string` | |

## 11. `pressure` — Return pressure watch state

### Request

### Response (JSON object; untagged)

Nice to read alongside the cgroup observation data: the pressure policy
maintains a current `level` of `none`, `low`, `medium`, `high`, or
`critical`, plus a list of recent actions (trim rounds, memory reclaims,
idle freezes, evictions, kills). The idle-freeze policy status is visible
through `status` on individual services; `pressure` answers for the host.

## 12. `cgroup_high` — Set memory.high for a cgroup based on current memory usage

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `path` | `string` | |
| 2 | `percentage` | `f64` | |
| 3 | `interval` | `u64` | |

## 13. `move_process` — Move a process to a named cgroup

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `pid` | `u32` | |
| 2 | `cgroup_name` | `string` | |

## 16. `start_terminal` — Start a terminal, managed template or compartment with seqpacket descriptors

**Terminal:** supply `uid` and `home` together. For a
user command this is the authenticated user's UID/GID/home. When a gateway has
resolved a registered service and authorized the caller for it, the target is
that service's configured identity and service home. mesh-init verifies that
the supplied home belongs to the requested UID before spawning; it does not
silently substitute the control client's home. Pass one PTY slave, one shared
stdio FD or three stdio FDs. Success returns `pid` and `terminal_id`.
Root supervisors place each terminal in its own `term-N.scope` before exec.

**Fixed template:** send only `name` and `fd_count=1` with a connected Unix
stream from the caller. The template must use `MeshActivationMode="managed"`
and explicitly list the caller's UID in `[[Peer]]`. Identity, environment
and command come from the template. Success returns `pid` and `instance`
(`NAME@N`). Admission failures use `data.reason` (`memory_pressure` or
`instance_limit`). Exchange application messages on the stream after success.

**Compartment:** send `compartment`, `argv` and `fd_count=1` with the same
connected Unix stream. `argv[0]` is an absolute executable. Remaining strings
are literal arguments. Omit `name`, credentials, PTY, environment, context
and `command`. Default callers are system (1000), ssh-mesh (150) and shell
(2000). Success returns `pid`, `uid` and `instance` (`compartment-PROFILE@N`).
The launcher may `stop`, `freeze` or `unfreeze` that instance. Admission errors match fixed
templates. See [configuration](CONFIG.md#compartments).

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | |
| 2 | `home` | `string` | |
| 3 | `uid` | `u32` | |
| 4 | `gid` | `u32` | |
| 5 | `pty` | `bool` | |
| 6 | `env` | `object` | |
| 7 | `context` | `object` | |
| 8 | `command` | `string` | |
| 9 | `fd_count` | `u32` | |
| 10 | `compartment` | `string` | Persistent profile name. |
| 11 | `argv` | `array` | Absolute executable and arguments. |

## 17. `register_namespace` — Register a namespace descriptor attached to its CBOR seqpacket request

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | |
| 2 | `kind` | `string` | |
| 3 | `target_pid` | `u32` | |

## 18. `pivot` — Replace the mesh-init process with another program

Replaces the running `mesh-init` process in place via `execve(2)` while
preserving its PID (including PID 1). When `command` and `root` are omitted,
`mesh-init` re-execs itself using its original absolute `argv[0]` when valid so
symlink upgrades (such as `/opt/ssh-mesh/bin/mesh-init`) load the new binary.
When `root` is set, `command` must be an absolute path inside the new root
(symlinks are resolved inside `root`), and `mesh-init` automatically selects
initrd `switch_root` (`MS_MOVE` + safe initramfs cleanup) or post-initrd
`pivot_root` unless overridden by `root_mode`.

When `mesh-init` runs as root, `pivot` requires root (`0`); when unprivileged, it allows
the daemon's own UID or root. `stop_services` defaults to `true`.

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `command` | `string` | Optional executable path (required when `root` is set). |
| 2 | `args` | `array` | Optional argument list; defaults to original args on self re-exec. |
| 3 | `env` | `object` | Optional environment variable overrides. |
| 4 | `stop_services` | `bool` | Stop managed services before `execve`; defaults to `true`. |
| 5 | `root` | `string` | Optional new root directory to switch into before `execve`. |
| 6 | `root_mode` | `string` | Root switch mode: `auto` (default), `switch_root`, or `pivot_root`. |
| 7 | `old_root` | `string` | Optional directory inside `root` for `pivot_root(new_root, old_root)`. |
| 8 | `move_mounts` | `bool` | Move `/dev`, `/sys`, `/run`, `/proc` into `root` when unmounted; defaults to `true`. |

### Response (JSON object; untagged)

Returns `command` (resolved command path), `args`, `pid`, and `stop_services`.
When `root` is provided, also includes `root`, `root_mode` (`switch_root` or
`pivot_root`), `move_mounts`, and optional `old_root`.

## 19. `prepare_activation` — Queue activation context for the next socket-activated connection

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | Service name to receive the queued activation context. |
| 2 | `context` | `object` | Activation context metadata. |

## 20. `terminal_resize` — Resize an active terminal session started via `start_terminal`

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `terminal_id` | `string` | Terminal session identifier returned by `start_terminal`. |
| 2 | `col_width` | `u32` | Terminal width in columns. |
| 3 | `row_height` | `u32` | Terminal height in rows. |
| 4 | `pix_width` | `u32` | Terminal width in pixels. |
| 5 | `pix_height` | `u32` | Terminal height in pixels. |

## 21. `terminal_command` — Send a control command to an active terminal session

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `terminal_id` | `string` | Terminal session identifier returned by `start_terminal`. |
| 2 | `command` | `string` | Control command (`close`, `hup`, or `signal`). |
| 3 | `data` | `object` | Optional command payload (for example `{"signal": 15}`). |

## 22. `process_only` — Return a single process record without cgroup expansion

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `pid` | `u32` | Target PID to inspect. |

## 23. `cgroup_procs` — List process records for PIDs in a cgroup directory

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `path` | `string` | Relative cgroup path under `/sys/fs/cgroup`. |

## 24. `clear_refs` — Write to `/proc/<pid>/clear_refs` (requires root or admin UID)

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `pid` | `u32` | Target PID. |
| 2 | `value` | `string` | Value written to `clear_refs` (for example `"1"`). |

## 25. `freeze_process` — Freeze or thaw a process's cgroup (requires root or admin UID)

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `pid` | `u32` | Target PID. |
| 2 | `freeze` | `bool` | `true` to freeze, `false` to thaw. |

## 26. `freeze_cgroup` — Freeze or thaw a cgroup directory (requires root or admin UID)

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `path` | `string` | Relative cgroup path under `/sys/fs/cgroup`. |
| 2 | `freeze` | `bool` | `true` to freeze, `false` to thaw. |

## 27. `config_dir` — Add, remove, or list runtime configuration directories

`action` selects `"add"`, `"remove"`, or `"list"` (defaulting to `"list"` when
omitted). `"list"` is read-only; `"add"` and `"remove"` require root (`0`) when `mesh-init` runs as root,
or root / the daemon's own UID when unprivileged.

When `uid` is set on a directory entry, every workload loaded from `dir` runs
with that `uid` and resolved `gid` (explicit `gid`, else primary GID from
`getpwuid_r`, else `uid`), clearing `User`/`Group` (and clearing
`SupplementaryGroups` and `AmbientCapabilities` for non-zero UIDs); units in
UID-scoped directories cannot override services from core/non-UID directories or
other UID-scoped directories. When `root_dir` is set, `RootDirectory` is
enforced on every workload in `dir` (private mount namespace via `CLONE_NEWNS`
plus `chroot`). When `workdir` is set, it supplies the default
`WorkingDirectory` for units that omit one (resolved inside `root_dir` when
`root_dir` is set).

`"remove"` stops all active (running, frozen, or stopping) services defined in
`dir`, including `NAME@N` instances of its managed templates. It waits for
exit via `pidfd`, drains removed cgroup scopes where
applicable, releases activation listeners and notify sockets, and removes the
directory from active tracking so later `reload` calls do not re-enable it and
encrypted homes/mounts can be locked or unmounted safely.

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `action` | `string` | Operation: `add`, `remove`, or `list` (default `list`). |
| 2 | `dir` | `string` | Absolute path to the configuration directory (required for `add` and `remove`). |
| 3 | `uid` | `u32` | Optional UID enforced on every workload loaded from this directory. |
| 4 | `gid` | `u32` | Optional GID enforced on every workload loaded from this directory (defaults to primary GID for `uid`, or `uid` if absent from passwd). |
| 5 | `root_dir` | `string` | Optional absolute root directory enforced as `RootDirectory` (mount namespace root) on every workload in this directory. |
| 6 | `workdir` | `string` | Optional absolute working directory applied when a unit omits `WorkingDirectory` (resolved inside `root_dir` when `root_dir` is set). |

### Response (JSON object; untagged)

- `list`: returns `dirs`, an array of active directory entries (`dir` plus
  optional `uid`, `gid`, `root_dir`, `workdir`).
- `add`: returns `action` (`"add"`), `dir`, `changed`, `services` (sorted names
  loaded from `dir`), and `dirs`.
- `remove`: returns `action` (`"remove"`), `dir`, `stopped` (services stopped
  during removal), `removed` (all service definitions removed), `changed`, and
  `dirs`.

## 28. `event` — Inject a system or custom event into `mesh-init`'s event and trigger processor

Requires root (`0`) or `admin` UID (2900) when
`mesh-init` runs as root, or root / the daemon's own UID when unprivileged.

When `name` is `"device.event"` or `"uevent"`, `data` is parsed as a structured
device event (`action`, optional `subsystem`, `devname`, `devpath`, `devtype`,
`devlinks`, `major`, `minor`, `properties`), broadcast internally to wake any
matching parked `TTYActivateOnInput` watchers, and dispatched through `device.event`
CEL triggers. When `name` is `"net.event"`, `data` is parsed as a structured
network/namespace event (`action`, optional `kind`, `ifname`, `ifindex`,
`link_kind`, `up`, `address`, `family`, `nsid`, `service`, `pid`, `netns`),
broadcast internally, and dispatched through `net.event` CEL triggers. All
accepted events are also dispatched through `event` CEL triggers with `name`,
`source`, `caller_uid`, and `data`.

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | Event name or kind (for example `"high_load"`, `"device.event"`, or `"net.event"`). |
| 2 | `source` | `string` | Optional origin label (defaults to `"external"`). |
| 3 | `data` | `object` | Optional structured event payload. |
| 4 | `event` | `object` | Optional raw/envelope payload (`{"name": ..., "source": ..., "data": ...}`). |

### Response (JSON object; untagged)

Returns `name`, `source`, `verdict` (`"continue"`, `"accept"`, or `"deny"`),
`chains_evaluated`, `outputs`, `mutations`, `device_dispatched` (`bool`), and
`net_dispatched` (`bool`).

## 29. `handler` — Register, unregister, or list kernel and service event handlers

Registers or removes event-driven reactions to `mesh-init`'s `net.event`
(`NETLINK_ROUTE`), `device.event` (`NETLINK_KOBJECT_UEVENT`), `service.exit`,
and custom `event` notifications. Root (`0`) and ssh-mesh (`150`) may manage
handlers for any service; non-privileged peers may register, unregister, and
list only handlers targeting services owned by their UID.

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `action` | `string` | Operation: `register`, `unregister`, or `list` (default `list`). |
| 2 | `name` | `string` | Handler identifier (`unregister` target or unique registration name). |
| 3 | `event` | `string` | Event name (`net.event`, `device.event`, `service.exit`, or custom `event`). |
| 4 | `match` | `object` | Key/glob filters matched against event fields (for example `{"ifname":"wlan*","action":"new_link"}`). |
| 5 | `do` | `string` | Reaction: `call` (service UDS RPC), `start`, `restart`, `stop`, or `unfreeze`. |
| 6 | `service` | `string` | Target managed service name. |
| 7 | `call_method` | `string` | Target `<component>.<method>` for `do=call`. |
| 8 | `params` | `object` | Optional RPC parameters for `do=call`. |
| 9 | `pass_event` | `bool` | Pass matched event fields to `start` (`MESH_EVENT_*` env) or `call` (`event` param). |
| 10 | `cooldown_ms` | `u64` | Minimum interval between firings in milliseconds (default `1000`). |
| 11 | `once` | `bool` | Disarm or unregister the handler after firing once. |

### Response (JSON object; untagged)

- `list`: returns `handlers`, an array of active declarative and dynamic
  handler descriptors.
- `register`: returns `registered` (`true`), `name`, `event`, `do`, and
  `service`.
- `unregister`: returns `unregistered` (`bool`) and `name`.

## 30. `schedule_job` — Register a periodic or event-triggered job

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `config` | `object` | `name`, `schedule.periodic_secs` or `constraints.triggers`, and either `service` or literal `argv` with optional `compartment`. |

Optional fields: `schedule.minimum_latency_secs`, `schedule.flex_secs`,
`schedule.override_deadline_secs`, `constraints`, `backoff`, `persisted`,
`save_result`. Trigger names match `event` requests. Use `event` with
`name=job.event` and a tagged `SystemEvent` in `data` to update constraints.

Names are unique among the submitting UID's jobs. Commands require
an absolute executable and run as the caller. A compartment peer stays in
its profile; system can select an application profile. Service jobs accept
no overrides. Callers can start their own units, system can also start app
units (10000–19999), admin can start root units, and root can start any
unit. Root jobs require a configured service. See [examples](USAGE.md#jobs).

### Response (JSON object; untagged)

`scheduled: true` and `name` acknowledge admission only. Invalid targets,
duplicate names, denied identities and full queues return errors. No push.

## 31. `cancel_job` — Remove a job submitted by this UID

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | Job name in the caller's queue. |

### Response (JSON object; untagged)

`cancelled` is false if absent. Already dispatched processes continue.

## 32. `list_jobs` — List this UID's jobs

### Request

No fields.

### Response (JSON object; untagged)

`jobs` contains `name`, `state`, `work_count`, `failures` and `next_eligible`
(Unix seconds or null). No push.

## 33. `enqueue_work` — Queue an item for the next eligible run

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `job_name` | `string` | Job submitted by this UID. |
| 2 | `work` | `object` | Unique `id` and optional string map `data`. |

### Response (JSON object; untagged)

`queued: true`. The child receives `MESH_JOB_WORK_ITEMS` (IDs) and
`MESH_JOB_WORK_JSON` (items). Failed runs retain their work.

## 34. `job_finished` — Report results for the submitting UID's running job

### Request

| Tag | Field | Type | Description |
|---:|---|---|---|
| 1 | `name` | `string` | Job name. |
| 2 | `reschedule` | `bool` | Request a retry with backoff. |
| 3 | `result` | `object` | Optional string map `data` and byte array `blob`. |

### Response (JSON object; untagged)

`reported: true`. Only one report per run. Exit completes the run even
without a report; nonzero exit requests a retry.
