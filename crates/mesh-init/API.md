# `mesh-init` API (3)

Transport, framing, JSON-RPC, tagged-CBOR, and descriptor-passing rules are
shared in [mesh-api/PROTOCOLS.md](../mesh-api/PROTOCOLS.md). Root-run mesh-init
exposes its primary tagged-CBOR seqpacket endpoint (with `SCM_RIGHTS`) at
`/run/mesh/mesh-init/mesh.sock.cbor` and a JSON-RPC 2.0 stream compatibility
endpoint at `/run/mesh/mesh-init/mesh.sock`.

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
Unreadable or malformed selected config files reject the reload before changing live
state. Binding, stopping, starting or `ExecReload` failures return an error;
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

## 16. `start_terminal` — Start a terminal with descriptors attached to its CBOR seqpacket request

The caller supplies an already-authorized target identity and its home. For a
user command this is the authenticated user's UID/GID/home. When a gateway has
resolved a registered service and authorized the caller for it, the target is
that service's configured identity and service home. mesh-init verifies that
the supplied home belongs to the requested UID before spawning; it does not
silently substitute the control client's home.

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

When `mesh-init` runs as root, `pivot` requires root (`0`) or the configured
system UID (`MESH_SYSTEM_UID`, default `1000`); when unprivileged, it allows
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
