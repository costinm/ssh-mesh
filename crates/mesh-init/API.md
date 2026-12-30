# `mesh-init` API (3)

Control contract for the `mesh-init` process supervisor and isolation
manager (component 3). Exposed over a Unix `SOCK_SEQPACKET` control socket
using FVal4 framing with `SCM_RIGHTS` descriptor passing (`start_terminal` and
`register_namespace` are the only methods that accept attached FDs). Common
`mesh` (2000) and `trace` (2001) methods are also served on that socket, with
mutating common methods (`mesh.lifecycle`, `trace.set_level`) requiring root
or admin UID (or the daemon's own UID when unprivileged).

Authentication uses kernel peer credentials (`SO_PEERCRED`). A trusted
`ssh-mesh` broker peer may assert a caller identity to be mapped to a local
account's UID/GID; anonymous, unmapped, ambiguous, or broker-UID mappings are
denied. Unstamped broker requests are limited to `start`, `stop`,
`prepare_activation`, `start_terminal` (with `home`, `uid`, and 1 or 3 FDs),
`terminal_resize`, and `terminal_command`.

Authorization tiers:
- Compartment peers (application UIDs 10000-19999 on a root supervisor) may
  call only the five job methods (`schedule_job`, `cancel_job`, `list_jobs`,
  `enqueue_work`, `job_finished`) scoped to their own profile.
- Named-service lifecycle methods (`start`, `stop`, `freeze`, `unfreeze`,
  `prepare_activation`, `register_namespace`) are owner-scoped to the
  service's effective UID/GID (configured User/Group, else daemon UID), or
  privileged UIDs (`root` 0, `admin` 2900, and the `ssh-mesh` broker UID).
  Compartment launchers may also `stop`, `freeze`, and `unfreeze` instances
  they launched. For unknown service names, `prepare_activation` requires a
  privileged UID or the daemon's own UID.
- Daemon admin methods (`reload`, `shutdown`, `event`) require `root` (0) or
  `admin` (2900) on a root supervisor, or `root`/daemon UID when unprivileged.
- `pivot` and mutating `config_dir` actions require `root` (0) on a root
  supervisor, or `root`/daemon UID when unprivileged.
- `reconcile` and mutating observer methods (`cgroup_high`, `move_process`,
  `clear_refs`, `freeze_process`, `freeze_cgroup`) require `root` (0) or
  `admin` (2900) on a root supervisor, or `root`/daemon UID when unprivileged.

Except for `reconcile`, responses currently carry untagged structured
payloads inside the RPC response envelope as documented per method.

## 1. `status` — Query status for one service or all loaded services

**Request:** [`MeshInitStatusRequest`](#meshinitstatusrequest)

Read-only (blocked for compartment peers). Returns a single `ServiceStatus`
object when `name` is provided (or an error if not found), or an array of
all `ServiceStatus` objects when omitted. Each object contains `name`,
`state` (`stopped`, `starting`, `running`, `frozen`, `stopping`, or
`failed`), `autostart`, `pid`, optional `network_pid`, `netns_registered`,
`userns_registered`, `mesh_tun_attached`, `uptime_secs`, `restarts`,
`consecutive_failures`, `next_restart_in_secs`, `cgroup_path`, optional
`stop_reason` (`exited`, `requested`, `idle`, `evicted`, or `crash_limit`),
optional `freeze_reason` (`user`, `idle`, or `pressure`), optional
`activity` counters, optional `idle` flag, and optional `memory_bytes`.

## 2. `start` — Start a configured service by name

**Request:** [`MeshInitStartRequest`](#meshinitstartrequest)

Owner-scoped (or privileged peer). Reloads the unit definition from disk
when file-backed and merges `args`, `env`, and `context`. Rejects managed
templates (use `start_terminal`). Behavior by current state: running with
unchanged config returns `{pid, already_running: true}`; running with
changed config initiates a stop/restart and returns `{restarting: true}`;
TTY-on-input unit arms its watcher and returns `{armed: true,
already_armed, restarting?}`; frozen or freezing wakes the service and
returns `{pid, outcome}`; stopped spawns the process and returns `{pid}`.
Fails if the service is unknown, resources are insufficient, a policy hook
denies the start, or spawning fails.

## 3. `stop` — Gracefully terminate or signal a running service

**Request:** [`MeshInitStopRequest`](#meshinitstoprequest)

Owner-scoped (or compartment launcher or privileged peer). Disarms any
armed TTY watcher, thaws a frozen service before signalling, runs unit
`ExecStop` commands, and sends `signal` (or the unit's configured kill
signal) unless `KillMode=none`. Returns an empty success acknowledgement on
completion. Fails if not found, not running/frozen/armed, denied by a
`service.pre_stop` hook, or `ExecStop`/signalling fails.

## 4. `freeze` — Suspend a running service via cgroup freeze

**Request:** [`MeshInitFreezeRequest`](#meshinitfreezerequest)

Owner-scoped (or compartment launcher or privileged peer). Requires the
service to be running and assigned to a cgroup; freezing without a cgroup
is refused with no `SIGSTOP` fallback. Sends a `mesh.lifecycle` `freeze`
notification, writes `cgroup.freeze=1`, and waits for kernel confirmation
(rolling back and sending `unfreeze` if confirmation fails). Returns an
empty success acknowledgement; fails if not found, not running, lacking a
cgroup, or confirmation times out or fails.

## 5. `unfreeze` — Resume a frozen or freezing service

**Request:** [`MeshInitUnfreezeRequest`](#meshinitunfreezerequest)

Owner-scoped (or compartment launcher or privileged peer). Valid for frozen
or freezing services (cancels an in-progress freeze). Runs
`service.pre_start` hooks, thaws the cgroup, resets watchdog and idle
timers, and sends a `mesh.lifecycle` `unfreeze` notification. Returns an
empty success acknowledgement; fails if not found, not frozen/freezing,
denied by a hook, or thaw fails.

## 6. `reload` — Reload configuration and activation sockets without restarting

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged. Rescans active config directories; malformed
or unreadable core unit files are logged without blocking other units and
retain their last valid config (without unmasking a shadowed fallback).
Unchanged bound activation sockets and queued connections are preserved;
changed running services (and affected managed template instances) are
stopped and restarted with updated listening descriptors; removed core
services are stopped and their listeners released; unchanged running
services run `ExecReload`; on-demand units outside tracked directories
remain loaded. Refuses to replace running services configured with
`KillMode=none` or `SendSIGKILL=false`. Returns `{reloaded: true,
changed: N}`.

## 14. `reconcile` — Reconcile managed services after host resume or recovery

**Response:** [`MeshInitReconcileResponse`](#meshinitreconcileresponse)

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged. Inspects all services expected to be
running, thaws any whose cgroup is unexpectedly frozen, and delivers an
ordered pair of external `freeze` (`observed=true`) then `unfreeze`
(`observed=false`) `mesh.lifecycle` notifications to each candidate so
services can recover after host suspend/resume. Returns
`MeshInitReconcileResponse`.

## 15. `shutdown` — Gracefully stop all services and shut down mesh-init

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged (policy hooks may further restrict shutdown).
Acknowledges immediately and closes the control connection, then
asynchronously stops all managed services and exits the supervisor.

## 7. `processes` — List observed processes from the latest snapshot

Read-only (blocked for compartment peers). Returns an array of
`ProcessInfo` records (`pid`, `ppid`, `comm`, `cgroup_path`, `cmdline`,
`mem_info`, `uid`) from the observer's latest background snapshot. On
unprivileged supervisors, results are filtered to the supervisor's UID.

## 8. `process` — Return detailed information for one process and its cgroup hierarchy

**Request:** [`MeshInitProcessRequest`](#meshinitprocessrequest)

Read-only (blocked for compartment peers). Inspects one live PID and
returns `{process, cgroup, parent_cgroups}` with full cgroup memory/PSI
metrics and ancestor cgroups up to `/sys/fs/cgroup`. Fails if the PID does
not exist.

## 9. `cgroups` — Return all observed cgroups and their memory statistics

Read-only (blocked for compartment peers). Scans active process cgroups and
`/sys/fs/cgroup`, returning a map from full cgroup directory path to memory
statistics (`ProcMemInfo`).

## 10. `cgroup` — Return detailed information for one cgroup path

**Request:** [`MeshInitCgroupRequest`](#meshinitcgrouprequest)

Read-only (blocked for compartment peers). Takes a full cgroup v2 directory
path and returns `{path, mem_info, memory_pressure, io_pressure,
cpu_pressure, pids}`. Fails if the directory does not exist.

## 11. `pressure` — Return active per-cgroup PSI watch records

Read-only (blocked for compartment peers). Returns a map from watched
cgroup path to `{cgroup_path, watch_started, last_event, previous_event,
event_count}`, where each event carries PSI `avg10`, `avg60`, `avg300`,
`total` (microseconds), and optional `raw`. Does not return host
pressure-policy level or policy action history.

## 12. `cgroup_high` — Set memory.high for a cgroup based on current memory usage

**Request:** [`MeshInitCgroupHighRequest`](#meshinitcgrouphighrequest)

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged. `path` must canonicalize to a strict
subdirectory under `/sys/fs/cgroup`. Reads `memory.current` in `path` and
sets `memory.high` to `floor(current * percentage / 100)` (or `"max"` when
`percentage < 0`). When `interval > 0` and `percentage >= 0`, schedules an
asynchronous reset to `"max"` after `interval` seconds. Returns an empty
success acknowledgement.

## 13. `move_process` — Move a process to a named cgroup scope

**Request:** [`MeshInitMoveProcessRequest`](#meshinitmoveprocessrequest)

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged. Creates (if absent) a scope named
`cgroup_name` (default `<comm>-<pid>.scope`, appending `.scope` when no dot
is present) under the target process UID's delegated slice and writes `pid`
to its `cgroup.procs`. Existing memory charges stay with the prior cgroup.
Returns an empty success acknowledgement.

## 16. `start_terminal` — Start a terminal, managed template, or compartment with attached file descriptors

**Request:** [`MeshInitStartTerminalRequest`](#meshinitstartterminalrequest)

Supports three mutually exclusive modes using attached `SCM_RIGHTS` file
descriptors:

- **Terminal mode** (`name` + `home` + `uid`, optional `gid`, `pty`, `env`,
  `context`, `command`, `fd_count`): attaches 1 PTY slave FD (`pty=true`),
  1 shared stdio FD, or 3 stdin/stdout/stderr FDs (`pty=false`).
  Owner-scoped unless the caller is privileged; `home` must exist and be
  owned by `uid`. Rejects managed templates. Returns `{pid, terminal_id}`.
- **Fixed template mode** (`name` + 1 connected Unix stream FD owned by
  the caller; `fd_count=1` or omitted; all other fields omitted): target
  unit must be a managed template listing the caller's UID as an authorized
  peer. Returns `{pid, instance}` (`NAME@N`). Admission failures include
  `data.reason` (`"memory_pressure"` or `"instance_limit"`).
- **Compartment mode** (`compartment` + `argv` + 1 connected Unix stream FD
  owned by the caller; `fd_count=1` or omitted; `name` and all other fields
  omitted): requires a root supervisor built with compartment support and
  an authorized launcher UID (`system` 1000, `ssh-mesh` 150, `shell` 2000,
  or configured UI UID). Allocates or reuses a persistent UID/GID in
  `10000`–`19999` and private home. Returns `{pid, uid, instance}`
  (`compartment-PROFILE@N`); the launcher may subsequently `stop`,
  `freeze`, or `unfreeze` that instance. Admission failures match fixed
  templates.

## 17. `register_namespace` — Register an attached namespace descriptor for a running service

**Request:** [`MeshInitRegisterNamespaceRequest`](#meshinitregisternamespacerequest)

Requires exactly 1 attached `SCM_RIGHTS` namespace file descriptor.
Owner-scoped to the named running service (or privileged peer). Associates
a `"net"` (default) or `"user"` namespace descriptor with the service,
emits `net.event` hooks and broadcasts, and attaches the configured network
backend when applicable. Returns `{name, kind, registered: true}`.

## 18. `pivot` — Replace the mesh-init process in place with optional root switch

**Request:** [`MeshInitPivotRequest`](#meshinitpivotrequest)

Requires `root` (0) on a root supervisor, or `root` / daemon UID when
unprivileged. Rejected in VM mode or if shutdown or pivot is already in
progress. Validates the target executable (self re-exec when `command` and
`root` are omitted; `command` required and resolved inside `root` when
`root` is set). Replies immediately with `{command, args, pid,
stop_services}` (plus `root`, `root_mode`, `move_mounts`, and optional
`old_root` when `root` is set), closes the control connection, then
asynchronously stops managed services (when `stop_services` is true,
default), switches root if requested, and executes the new binary
preserving PID (including PID 1).

## 19. `prepare_activation` — Queue activation context for the next socket-activated connection

**Request:** [`MeshInitPrepareActivationRequest`](#meshinitprepareactivationrequest)

Owner-scoped to the target service's UID/GID (or privileged UID); for
unknown service names, requires a privileged UID or the daemon's own UID.
Appends `context` to a per-service FIFO queue (capped at 32 entries per
service, dropping oldest, and 1024 entries globally across all services —
returning an error at the global cap) to be consumed by the next
socket-activated connection for `name`. Blocked for compartment peers;
subject to `control.request` policy hooks. Returns an empty success
acknowledgement.

## 20. `terminal_resize` — Resize an active PTY terminal session

**Request:** [`MeshInitTerminalResizeRequest`](#meshinitterminalresizerequest)

Updates window dimensions for an active PTY session started via
`start_terminal`. Allowed for the session owner (launching UID) or daemon
admin (`root`/`admin` on a root supervisor, `root`/daemon UID when
unprivileged). Returns `{terminal_id}`; fails if the session is unknown,
caller is unauthorized, or session has no PTY.

## 21. `terminal_command` — Send a control command or signal to an active terminal session

**Request:** [`MeshInitTerminalCommandRequest`](#meshinitterminalcommandrequest)

Allowed for the session owner (launching UID) or daemon admin
(`root`/`admin` on a root supervisor, `root`/daemon UID when unprivileged).
`"close"` and `"hup"` send `SIGHUP`; `"signal"` sends `data.signal`.
Returns `{terminal_id, pid, signal}`.

## 22. `process_only` — Return a single process record without cgroup expansion

**Request:** [`MeshInitProcessOnlyRequest`](#meshinitprocessonlyrequest)

Read-only (blocked for compartment peers). Returns a single `ProcessInfo`
record for `pid` without cgroup or parent-cgroup expansion. Fails if the
PID does not exist.

## 23. `cgroup_procs` — List process records for PIDs in a cgroup directory

**Request:** [`MeshInitCgroupProcsRequest`](#meshinitcgroupprocsrequest)

Read-only (blocked for compartment peers). Takes a full cgroup v2 directory
path and returns an array of `ProcessInfo` records for PIDs listed in its
`cgroup.procs` (empty array if unreadable or empty).

## 24. `clear_refs` — Write to /proc/<pid>/clear_refs

**Request:** [`MeshInitClearRefsRequest`](#meshinitclearrefsrequest)

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged. Writes validated reset value
`"1"`–`"6"` (or `"1"` through `"5"` sequentially for `"7"`) to
`/proc/<pid>/clear_refs`. Returns `{message}`.

## 25. `freeze_process` — Stop or continue a single process via SIGSTOP or SIGCONT

**Request:** [`MeshInitFreezeProcessRequest`](#meshinitfreezeprocessrequest)

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged. Sends `SIGSTOP` (`freeze=true`) or
`SIGCONT` (`freeze=false`) directly to `pid`. Does not freeze the process's
cgroup and bypasses managed service lifecycle state. Returns an empty
success acknowledgement.

## 26. `freeze_cgroup` — Freeze or thaw a cgroup directory directly

**Request:** [`MeshInitFreezeCgroupRequest`](#meshinitfreezecgrouprequest)

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged. `path` must canonicalize to a strict
subdirectory under `/sys/fs/cgroup`. Writes `"1"` (`freeze=true`) or `"0"`
(`freeze=false`) directly to its `cgroup.freeze` file, bypassing managed
service lifecycle state and notifications. Returns an empty success
acknowledgement.

## 27. `config_dir` — Add, remove, or list runtime configuration directories

**Request:** [`MeshInitConfigDirRequest`](#meshinitconfigdirrequest)

`action` selects `"list"` (default, read-only), `"add"`, or `"remove"`.
`"add"` and `"remove"` require `root` (0) on a root supervisor, or `root` /
daemon UID when unprivileged. `"add"` registers or updates a directory
(enforcing optional `uid`, `gid`, `root_dir`, and `workdir`; units in
UID-scoped directories cannot override core or other UID-scoped units, and
non-root UID directories strip privileged overrides) and reconciles units,
returning `{action: "add", dir, changed, services, dirs}`. `"remove"` stops
active services and managed template instances defined in `dir`, releases
their activation listeners and notify sockets, removes `dir` from tracking
so future reloads ignore it, and returns `{action: "remove", dir, stopped,
removed, changed, dirs}`. `"list"` returns `{dirs}`.

## 28. `event` — Inject a system, device, network, job, or custom event

**Request:** [`MeshInitEventRequest`](#meshiniteventrequest)

Requires `root` (0) or `admin` (2900) on a root supervisor, or `root` /
daemon UID when unprivileged. Normalizes `name`, `source` (default
`"external"`), `data`, and fallback `event`. For `"device.event"` /
`"uevent"` and `"net.event"`, parses structured payloads, runs matching
triggers, and broadcasts to internal watchers and handlers. For
`"job.event"`, parses a tagged job system event and dispatches eligible
jobs; other custom events evaluate `event` triggers, update custom job
conditions, and invoke matching handlers. Returns `{name, source, verdict,
chains_evaluated, outputs, mutations, device_dispatched, net_dispatched}`.

## 29. `handler` — Register, unregister, or list kernel and service event handlers

**Request:** [`MeshInitHandlerRequest`](#meshinithandlerrequest)

`action` selects `"list"` (default), `"register"`, or `"unregister"`.
Privileged peers (`root`, `admin`, `ssh-mesh`) may manage handlers for any
service; regular peers may only list, register, and unregister handlers
targeting services owned by their UID/GID. `"register"` requires `event`
and `service` (plus `call_method` when `do="call"`, and forbids
`service="mesh-init"` for `do="call"`); `"do"` defaults to `"call"` when
`call_method` is present, else `"start"`; returns `{registered: true, name,
event, do, service}`. `"unregister"` removes a dynamic handler by `name`,
returning `{unregistered: bool, name}`. `"list"` returns `{handlers}`
containing active declarative and dynamic descriptors visible to the
caller.

## 30. `schedule_job` — Register a periodic, delayed, deadline-bounded, or event-triggered job

**Request:** [`JobSpec`](#jobspec)
**Response:** [`MeshInitScheduleJobResponse`](#meshinitschedulejobresponse)

Available to local peers (including compartment UIDs `10000`–`19999`,
scoped to their own profile) under a root supervisor, or to the daemon's
own UID when unprivileged. Accepts flat `JobSpec` fields (`name`, either
`service` or literal `argv` with optional `compartment`, plus `schedule`,
`constraints`, `backoff`, `save_result`, `priority`) requiring a positive
`schedule.periodic_secs`, `schedule.minimum_latency_secs`,
`schedule.override_deadline_secs`, or non-empty `constraints.triggers`.
Auto-persists admitted runtime jobs with supervisor-recorded `JobOwner`
credentials in `MESH_INIT_JOBS_DIR` (preserving caller UID/GID with no
extra permissions) and removes persisted state on terminal completion,
max-retry failure, or cancellation. Rejects unknown fields, non-restarting,
TTY-activated, or managed-template targets for `service` jobs, root `argv`
jobs (root jobs must target a configured service), overrides on service
jobs, and `argv` exceeding 256 items or 16 KiB total. Service job
authorization: callers may target their own UID/GID units; `system` (1000)
may also target compartment UIDs (`10000`–`19999`); `root` and `admin` may
target any unit. Returns `MeshInitScheduleJobResponse` (`{scheduled: true,
name}`) acknowledging admission only.

## 31. `cancel_job` — Remove a job submitted by this UID

**Request:** [`MeshInitCancelJobRequest`](#meshinitcanceljobrequest)
**Response:** [`MeshInitCancelJobResponse`](#meshinitcanceljobresponse)

Removes the named job and any auto-persisted definition/pending work from
the calling UID's queue. Returns `MeshInitCancelJobResponse`
(`{cancelled: bool}`, `false` if absent). Already-running instances of the
job are not terminated.

## 32. `list_jobs` — List this UID's scheduled jobs

**Response:** [`MeshInitListJobsResponse`](#meshinitlistjobsresponse)

Returns `MeshInitListJobsResponse` (`{jobs}`) containing `JobStatus`
entries owned by the calling UID (`name`, `state`, `work_count`,
`failures`, `next_eligible` Unix timestamp in seconds or null).

## 33. `enqueue_work` — Queue a work item for the next eligible run of a job

**Request:** [`MeshInitEnqueueWorkRequest`](#meshinitenqueueworkrequest)
**Response:** [`MeshInitEnqueueWorkResponse`](#meshinitenqueueworkresponse)

Appends a `WorkItem` (`id` without commas, optional string map `data`,
serialized JSON <= 1024 bytes) to an existing job (`name`) owned by the
calling UID. Returns `MeshInitEnqueueWorkResponse` (`{queued: true}`).
Dispatched runs receive queued items via `MESH_JOB_WORK_ITEMS` and
`MESH_JOB_WORK_JSON`; failed runs retain their work items.

## 34. `job_finished` — Report results for the submitting UID's running job

**Request:** [`MeshInitJobFinishedRequest`](#meshinitjobfinishedrequest)
**Response:** [`MeshInitJobFinishedResponse`](#meshinitjobfinishedresponse)

Reports completion status and optional `WorkResult` (`data` string map and
`blob` byte array) for the calling UID's currently running job. Returns
`MeshInitJobFinishedResponse` (`{reported: true}`). Accepted at most once
per run; process exit completes the run even without a report (nonzero exit
requests a retry).


# Types

## `MeshInitStatusRequest`

Query status for a single service or all loaded services.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Optional service name; omit to query all loaded services. |

## `MeshInitStartRequest`

Start a configured service or re-arm a TTY-activated unit.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Configured service name to start. |
| 2 | `args` | `array` | no |  |  | Optional string array of extra arguments appended to the unit's command arguments. |
| 3 | `env` | `object` | no |  |  | Optional string map of extra environment variables; dangerous loader variables are scrubbed unless allowed by unit config. |
| 4 | `context` | `object` | no |  |  | Optional activation context object projected into service environment variables. |

## `MeshInitStopRequest`

Stop or signal a running, frozen, or TTY-armed service or instance.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Name of the running, frozen, or TTY-armed service or instance to stop. |
| 2 | `signal` | `i32` | no |  |  | Optional POSIX signal number such as 15 or 9; defaults to the unit's configured kill signal, typically SIGTERM. |

## `MeshInitFreezeRequest`

Freeze a running service or instance via its cgroup.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Name of the running service or instance to freeze. |
| 2 | `reason` | `string` | no |  |  | Optional freeze reason: "user" by default requiring explicit unfreeze, or "pressure" which may also thaw on activity or when pressure clears. Unknown values default to "user". |

## `MeshInitUnfreezeRequest`

Resume a frozen or freezing service or instance.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Name of the frozen or freezing service or instance to resume. |

## `MeshInitReconcileResponse`

Counts returned after reconciling unexpectedly frozen services.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `checked` | `u64` | no |  |  | Number of services expected to be running whose freeze state was checked. |
| 2 | `reconciled` | `u64` | no |  |  | Number of unexpectedly frozen service cgroups that were thawed. |
| 3 | `failed` | `u64` | no |  |  | Count of cgroup inspection or unfreeze errors plus failed lifecycle resume notifications. |

## `MeshInitProcessRequest`

Identify a process to inspect with cgroup hierarchy details.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `pid` | `u32` | no |  |  | Required. Target Linux process ID to inspect. |

## `MeshInitCgroupRequest`

Identify a cgroup v2 directory to inspect.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `path` | `string` | no |  |  | Required. Full cgroup v2 directory path, for example "/sys/fs/cgroup/mesh.slice/demo.scope". |

## `MeshInitCgroupHighRequest`

Adjust memory.high for a cgroup relative to its current usage.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `path` | `string` | no |  |  | Required. Full cgroup v2 directory path whose memory.high limit will be adjusted. |
| 2 | `percentage` | `f64` | no |  |  | Required. Target memory.high as a percentage of current memory usage when >= 0.0, or a negative value to reset memory.high to "max". |
| 3 | `interval` | `u64` | no |  |  | Optional duration in seconds before automatically resetting memory.high back to "max" when > 0 and percentage >= 0.0; 0 disables automatic reset. |

## `MeshInitMoveProcessRequest`

Move a process into a named scope under its UID's delegated slice.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `pid` | `u32` | no |  |  | Required. Target Linux process ID to move. |
| 2 | `cgroup_name` | `string` | no |  |  | Optional scope name created under the target process UID's delegated cgroup slice, appending ".scope" if no dot is present; defaults to "<comm>-<pid>.scope". |

## `MeshInitStartTerminalRequest`

Request for starting an interactive terminal, fixed managed template, or isolated compartment.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Service or session name. Required in terminal mode (with home and uid) and fixed template mode; must be omitted in compartment mode. |
| 2 | `home` | `string` | no |  |  | Home directory owned by uid. Required together with uid in terminal mode; must be omitted in template and compartment modes. |
| 3 | `uid` | `u32` | no |  |  | Target numeric UID. Required together with home in terminal mode; must be omitted in template and compartment modes. |
| 4 | `gid` | `u32` | no |  |  | Optional target numeric GID in terminal mode (defaults to uid on root supervisors); must be omitted in template and compartment modes. |
| 5 | `pty` | `bool` | no |  |  | Terminal mode only: true treats the single attached FD as a PTY slave controlling terminal. Must be false or omitted in template and compartment modes. |
| 6 | `env` | `object` | no |  |  | Terminal mode only: optional string map of extra environment variables (dangerous loader variables are scrubbed). Must be omitted or empty in template and compartment modes. |
| 7 | `context` | `object` | no |  |  | Terminal mode only: optional activation context object projected into child environment variables. Must be omitted in template and compartment modes. |
| 8 | `command` | `string` | no |  |  | Terminal mode only: optional shell command string executed with "-c" instead of starting a login shell. Must be omitted in template and compartment modes. |
| 9 | `fd_count` | `u32` | no |  |  | Optional expected count of attached SCM_RIGHTS FDs: 1 or 3 in terminal mode (1 when pty is true); 1 (or omitted) in template and compartment modes. |
| 10 | `compartment` | `string` | no |  |  | Compartment mode only: persistent profile name (1 to 100 ASCII letters, digits, ".", "_", "-", starting with a letter or digit). Required together with argv; must be omitted in terminal and template modes. |
| 11 | `argv` | `array` | no |  |  | Compartment mode only: string array with an absolute executable at index 0 followed by literal arguments. Required together with compartment; must be omitted in terminal and template modes. |

## `MeshInitRegisterNamespaceRequest`

Register an attached namespace file descriptor for a running managed service.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Name of the running managed service. |
| 2 | `kind` | `string` | no |  |  | Optional namespace kind: "net" by default, or "user". |
| 3 | `target_pid` | `u32` | no |  |  | Optional PID inside the namespace used for network attachment; defaults to any previously registered namespace PID or the service's main PID. |

## `MeshInitPivotRequest`

Parameters for replacing the running mesh-init process in place, with optional root switch.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `command` | `string` | no |  |  | Optional executable path; required (and resolved inside root) when root is set. When both command and root are omitted, re-execs the original executable path. |
| 2 | `args` | `array` | no |  |  | Optional string array of arguments passed to the replacement executable; defaults to original startup arguments on self re-exec. |
| 3 | `env` | `object` | no |  |  | Optional string map of environment variable overrides applied before replacing the process. |
| 4 | `stop_services` | `bool` | no |  |  | Whether to stop managed services before replacing the process; defaults to true. |
| 5 | `root` | `string` | no |  |  | Optional new root directory to switch into before executing command. |
| 6 | `root_mode` | `string` | no |  |  | Optional root switch mode: "auto" (default), "switch_root", or "pivot_root". |
| 7 | `old_root` | `string` | no |  |  | Optional directory path relative to root used as old_root when mode is "pivot_root". |
| 8 | `move_mounts` | `bool` | no |  |  | Whether to move /dev, /sys, /run, and /proc mounts into root when not already mounted there; defaults to true. |

## `MeshInitPrepareActivationRequest`

Queue activation context metadata for the next socket-activated connection.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Service name whose next socket-activated connection will consume the queued context. |
| 2 | `context` | `object` | no |  |  | Required. Activation context object with fields such as kind, user, command, certificate_user, peer_key_sha, client_id, and env. |

## `MeshInitTerminalResizeRequest`

Update the PTY window dimensions of an active terminal session.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `terminal_id` | `string` | no |  |  | Required. Active terminal session ID returned by start_terminal. |
| 2 | `col_width` | `u32` | no |  |  | Required. Terminal width in columns. |
| 3 | `row_height` | `u32` | no |  |  | Required. Terminal height in rows. |
| 4 | `pix_width` | `u32` | no |  |  | Terminal width in pixels, or 0 if unknown. |
| 5 | `pix_height` | `u32` | no |  |  | Terminal height in pixels, or 0 if unknown. |

## `MeshInitTerminalCommandRequest`

Deliver a control command or signal to an active terminal session.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `terminal_id` | `string` | no |  |  | Required. Active terminal session ID returned by start_terminal. |
| 2 | `command` | `string` | no |  |  | Required. Control command: "close", "hup", or "signal". |
| 3 | `data` | `object` | no |  |  | Optional payload object; required for command "signal" as {"signal": <i32>}. |

## `MeshInitProcessOnlyRequest`

Identify a single process record to fetch without cgroup expansion.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `pid` | `u32` | no |  |  | Required. Target Linux process ID to inspect. |

## `MeshInitCgroupProcsRequest`

Identify a cgroup v2 directory whose member processes should be listed.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `path` | `string` | no |  |  | Required. Full cgroup v2 directory path, for example "/sys/fs/cgroup/mesh.slice/demo.scope". |

## `MeshInitClearRefsRequest`

Reset memory reference tracking bits for a process via /proc/<pid>/clear_refs.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `pid` | `u32` | no |  |  | Required. Target Linux process ID. |
| 2 | `value` | `string` | no |  |  | Required. Reset selector "1" through "7": 1 referenced, 2 anon, 3 file, 4 soft-dirty, 5 peak RSS, 6 huge pages, 7 applies 1 through 5 sequentially. |

## `MeshInitFreezeProcessRequest`

Stop or continue a single process directly via POSIX signals.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `pid` | `u32` | no |  |  | Required. Target Linux process ID. |
| 2 | `freeze` | `bool` | no |  |  | Required. True sends SIGSTOP; false sends SIGCONT. |

## `MeshInitFreezeCgroupRequest`

Freeze or thaw a cgroup v2 directory directly.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `path` | `string` | no |  |  | Required. Full cgroup v2 directory path. |
| 2 | `freeze` | `bool` | no |  |  | Required. True freezes the cgroup; false thaws it. |

## `MeshInitConfigDirRequest`

Add, remove, or list tracked runtime configuration directories.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `action` | `string` | no |  |  | Optional operation: "add", "remove", or "list" (default "list"). |
| 2 | `dir` | `string` | no |  |  | Absolute path without ".." to the configuration directory; required for "add" and "remove". |
| 3 | `uid` | `u32` | no |  |  | Optional UID enforced on every workload loaded from this directory (strips unit User/Group overrides and untrusted triggers for non-root UIDs). |
| 4 | `gid` | `u32` | no |  |  | Optional GID enforced on every workload loaded from this directory (defaults to primary GID for uid, or uid if no passwd entry exists). |
| 5 | `root_dir` | `string` | no |  |  | Optional absolute path to an existing directory other than "/" enforced as the mount namespace root for every workload in this directory. |
| 6 | `workdir` | `string` | no |  |  | Optional absolute default working directory applied when a unit omits WorkingDirectory (resolved inside root_dir when root_dir is set). |

## `MeshInitEventRequest`

Inject a structured system, device, network, job, or custom event.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Event name or kind (for example "high_load", "device.event", "uevent", "net.event", or "job.event"). Required unless supplied inside event. |
| 2 | `source` | `string` | no |  |  | Optional origin label (defaults to "external"). |
| 3 | `data` | `object` | no |  |  | Optional structured event payload object; schema depends on name (device, network, tagged job event, or custom fields). |
| 4 | `event` | `object` | no |  |  | Optional envelope object or string supplying fallback name, source, and data fields when top-level fields are omitted. |

## `MeshInitHandlerRequest`

Register, unregister, or list event-driven service handlers.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `action` | `string` | no |  |  | Optional operation: "register", "unregister", or "list" (default "list"). |
| 2 | `name` | `string` | no |  |  | Handler identifier: required target for "unregister"; optional unique name for "register" (defaults to "rpc:<service>:<event>"). |
| 3 | `event` | `string` | no |  |  | Event name to subscribe to for "register" (for example "net.event", "device.event", "uevent", "service.exit", or a custom event). |
| 4 | `match` | `object` | no |  |  | Optional map of event field names to glob patterns (supporting "*" wildcards) that must all match. |
| 5 | `do` | `string` | no |  |  | Optional reaction for "register": "call", "start", "restart", "stop", or "unfreeze". Defaults to "call" when call_method is set, else "start". |
| 6 | `service` | `string` | no |  |  | Target managed service name; required for "register". Cannot be "mesh-init" when do is "call". |
| 7 | `call_method` | `string` | no |  |  | Target "<component>.<method>" RPC name; required when do is "call". |
| 8 | `params` | `object` | no |  |  | Optional RPC parameter object passed when do is "call". |
| 9 | `pass_event` | `bool` | no |  |  | Optional flag forwarding matched event fields to "start" (MESH_EVENT_* env vars) or "call" (event param); default false. |
| 10 | `cooldown_ms` | `u64` | no |  |  | Optional minimum interval between handler firings in milliseconds; default 1000. |
| 11 | `once` | `bool` | no |  |  | Optional flag to disarm the handler after firing once; default false. |

## `ScheduleConfig`

Timing schedule for periodic, delayed, or deadline-bounded jobs.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `periodic_secs` | `u64` | no |  |  | Periodic execution interval in seconds (> 0 for recurring timer jobs). |
| 2 | `flex_secs` | `u64` | no |  |  | Optional flex window before period end in seconds (must be < periodic_secs). |
| 3 | `minimum_latency_secs` | `u64` | no |  |  | Optional minimum delay in seconds before the first eligible run. |
| 4 | `override_deadline_secs` | `u64` | no |  |  | Optional maximum delay in seconds after which the job runs even if constraints are unmet (non-zero when periodic_secs is unset). |

## `ConstraintConfig`

Runtime host and event constraints gating when a job may execute.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `network_type` | `string` | no |  |  | Network requirement: "" or "none" (default), "any", "unmetered", "not_roaming", or "cellular". |
| 2 | `requires_charging` | `bool` | no |  |  | Require external power / charging. |
| 3 | `requires_device_idle` | `bool` | no |  |  | Require the host to be idle. |
| 4 | `requires_battery_not_low` | `bool` | no |  |  | Require battery level not low. |
| 5 | `requires_storage_not_low` | `bool` | no |  |  | Require storage not low. |
| 6 | `triggers` | `string[]` | no |  |  | Event names that trigger execution when delivered via mesh-init.event. |
| 7 | `trigger_max_delay_secs` | `u64` | no |  |  | Optional maximum trigger batching delay in seconds. |
| 8 | `custom` | `map<string, bool>` | no |  |  | Custom boolean condition flags that must all match current host state. |

## `BackoffConfig`

Retry backoff policy applied after failed or rescheduled job runs.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `initial_secs` | `u64` | no |  |  | Initial retry delay in seconds (defaults to 1 when omitted or 0). |
| 2 | `policy` | `string` | no |  |  | Retry backoff policy: "exponential" (default when omitted or empty) or "linear". |
| 3 | `max_retries` | `u32` | no |  |  | Optional maximum retry attempts (0 or omitted means unlimited). |
| 4 | `max_secs` | `u64` | no |  |  | Maximum retry delay ceiling in seconds (defaults to 86400 when omitted or 0). |

## `JobSpec`

Canonical job activation specification shared by declarative
`<config_dir>/jobs/<name>.toml` files and `mesh-init.schedule_job`.

A job with an activation condition or trigger is conceptually the same
activation model as a regular service with an activation trigger.

Declarative files under `<config_dir>/jobs/*.toml` are persistent
operator/admin configuration reconciled on reload (never modified by RPC),
targeting explicit configured services (which alone may run under configured
service UIDs or permissions). In declarative files, `name` and `service`
default to the filename stem when omitted, and `[owner]`/`[JobOwner]`,
`argv`, and `compartment` are rejected.

Jobs submitted via RPC are runtime activations: `mesh-init` auto-persists
active jobs together with supervisor-recorded `JobOwner` credentials in its
private state directory (`MESH_INIT_JOBS_DIR`, default `/var/lib/mesh-init/jobs`
for root or `$XDG_STATE_HOME/mesh-init/jobs` / `$HOME/.local/state/mesh-init/jobs`
non-root) so they survive supervisor restarts, and removes that state on
terminal completion, max-retry failure, or cancellation. Persisted runtime
jobs strictly preserve the submitting caller's UID/GID and cannot run as a
different identity or gain any extra permissions.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Unique job name within the owning UID's queue (required on RPC; defaults to filename stem in declarative job files). |
| 2 | `service` | `string` | no |  |  | Target configured non-restarting, non-TTY, non-managed service name. Mutually exclusive with `argv` and `compartment` (defaults to filename stem in declarative job files when `argv` is empty). |
| 3 | `compartment` | `string` | no |  |  | Optional compartment profile name for literal `argv` execution. Mutually exclusive with `service`. |
| 4 | `argv` | `string[]` | no |  |  | Literal executable at index 0 (absolute path) followed by literal arguments (max 256 items, 16 KiB total). Mutually exclusive with `service`; rejected for root callers. |
| 5 | `schedule` | `ScheduleConfig` | no |  |  | Timing schedule (periodic interval, flex window, minimum latency, override deadline). |
| 6 | `constraints` | `ConstraintConfig` | no |  |  | Optional execution constraints and event triggers. |
| 7 | `backoff` | `BackoffConfig` | no |  |  | Optional retry backoff policy on failure or reschedule. |
| 8 | `save_result` | `bool` | no |  |  | Retain completed work-item results reported via `job_finished` under the job's private state directory. |
| 9 | `priority` | `u32` | no |  |  | Scheduling priority order (lower values dispatch earlier; default 0). |

## `MeshInitScheduleJobResponse`

Acknowledgement returned after admitting a job into the calling UID's queue.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `scheduled` | `bool` | no |  |  | True when the job was admitted. |
| 2 | `name` | `string` | no |  |  | Registered job name within the calling UID's queue. |

## `MeshInitCancelJobRequest`

Remove a scheduled job from the calling UID's queue.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Job name in the calling UID's queue. |

## `MeshInitCancelJobResponse`

Result of attempting to cancel a scheduled job.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `cancelled` | `bool` | no |  |  | True if a job with this name existed in the calling UID's queue and was removed. |

## `JobStatus`

Runtime status summary for one job owned by the calling UID.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Job name within the calling UID's queue. |
| 2 | `state` | `string` | no |  |  | Current lifecycle state: "pending", "running", "completed", or "failed". |
| 3 | `work_count` | `u32` | no |  |  | Number of queued work items waiting for delivery. |
| 4 | `failures` | `u32` | no |  |  | Consecutive failure count since the last successful run. |
| 5 | `next_eligible` | `u64` | no |  |  | Earliest next eligible run as a Unix timestamp in seconds (0 or omitted when immediately eligible or unscheduled). |

## `MeshInitListJobsResponse`

List of jobs owned by the calling UID.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `jobs` | `JobStatus[]` | no |  |  | Jobs owned by the calling UID. |

## `WorkItem`

Queued work payload delivered to the next eligible run of a job (and persisted under `<state_dir>/jobs/<key>/work/<id>.toml`).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `id` | `string` | no |  |  | Unique work item identifier within the job (valid service-name characters, no commas). |
| 2 | `data` | `map<string, string>` | no |  |  | Optional key-value string payload (total serialized item <= 1024 bytes). |
| 3 | `enqueued_at` | `string` | no |  |  | Supervisor-assigned RFC 3339 enqueue timestamp (persisted metadata; overwritten by mesh-init on enqueue). |
| 4 | `delivery_count` | `u32` | no |  |  | Supervisor-tracked delivery attempt count (persisted metadata; managed by mesh-init). |

## `MeshInitEnqueueWorkRequest`

Enqueue a work item for the next eligible run of a job.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Existing job name owned by the calling UID. |
| 2 | `work` | `WorkItem` | no |  |  | Required. Work item payload (serialized JSON <= 1024 bytes). |

## `MeshInitEnqueueWorkResponse`

Acknowledgement returned after enqueueing a work item.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `queued` | `bool` | no |  |  | True when the work item was accepted into the job's queue. |

## `WorkResult`

Optional completion result reported by a running job (and persisted under `<state_dir>/jobs/<key>/completed/<id>_result.toml` when `save_result` is true).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `data` | `map<string, string>` | no |  |  | Optional key-value string result metadata. |
| 2 | `blob` | `bytes` | no |  |  | Optional raw binary result payload. |

## `MeshInitJobFinishedRequest`

Report completion status and optional result data for a running job.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Required. Name of the calling UID's running job. |
| 2 | `reschedule` | `bool` | no |  |  | Required. True to request a retry with backoff; false to mark the run succeeded. |
| 3 | `result` | `WorkResult` | no |  |  | Optional structured result payload. |

## `MeshInitJobFinishedResponse`

Acknowledgement returned after recording a job completion report.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `reported` | `bool` | no |  |  | True when the completion report was recorded. |

## `Empty`

Empty payload for parameterless requests, or placeholder response type for RPCs returning untagged structured payloads documented on each RPC.

