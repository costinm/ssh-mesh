# mesh common environment variables

Canonical schemas, defaults, and env-var overrides live in [`../../proto/mesh.proto`](../../proto/mesh.proto) (`MeshRuntimeConfig`), [`../../proto/auth.proto`](../../proto/auth.proto) (`AuthConfig`, `PrivilegedUids`), and [`../../proto/trace.proto`](../../proto/trace.proto) (`LogConfig`).

Precedence for all settings: **activated FD > env var > config file > built-in default**.

## App Layout And Resources (`proto/mesh.proto::MeshRuntimeConfig`)

| Variable | Default | Effect |
| --- | --- | --- |
| `MESH_HOME` | `$PWD/mesh` for non-root, unset for root | Pseudo-root for mesh app layout (`<MESH_HOME>/home/<app>`, `<MESH_HOME>/opt/<app>`, `<MESH_HOME>/run/mesh`). |
| `MESH_APP_HOME` | `<home_base>/<app>` | Overrides the full mutable app home path used by `AppPaths::for_app`. |
| `MESH_APP_OPT` | `<opt_base>/<app>` | Overrides the full packaged/read-only app path used by `AppPaths::for_app`. |
| `MESH_RUN_BASE` | `$HOME/.local/run` for non-root, `/run/mesh` for root | Base directory for public mesh IPC endpoints (`<MESH_RUN_BASE>/<app>/mesh.sock`). |
| `MESH_RES_DIR` | `<app_home>/etc/resources`, then `<app_opt>/resources` | Replaces the normal resource lookup overlay with one explicit resource directory. |
| `MESH_SCHEMA_DIR` | `$HOME/opt/*/share/mesh/schemas`, `/opt/*/share/mesh/schemas`, `$HOME/var/schemas`, `/var/schemas` | Colon-separated schema cache root override. |
| `MESH_SERVICE_DIR` | standard mesh-init config dirs | Service-definition directory or unit file used for bare service endpoint resolution. |
| `MESH_GATEWAY_SOCKET` | resolved `ssh-mesh` socket | Local `ssh-mesh` gateway Unix socket for client egress forwarding. |
| `MESH_IDLE_GRACE` | `5` | Service-side grace period in seconds after activity finishes before reporting `IDLE=1`. |
| `MESH_MCP_DIR` | schema roots + `<app_home>/etc/mcp` | Colon-separated schema/tools directories searched by `mesh-mcp`. |

Deprecated layout overrides: `MESH_HOME_BASE`, `MESH_OPT_BASE`.

## Listener Activation And Auth (`proto/auth.proto`)

| Variable | Default | Effect |
| --- | --- | --- |
| `MESH_ENFORCE_DELEGATION` | `false` | Overrides `AuthConfig.enforce_delegation`. When `1`/`true`/`yes`, `MeshListener` requires trusted delegate peers to send a valid delegation envelope before serving a UDS connection. |
| `MESH_SYSTEM_UID` | `1000` | UID of the `system` desktop/launcher account (can launch compartments; no cross-UID impersonation or observer admin controls—`admin` 2900 owns those). Set to `none`/`off` to disable. |
| `MESH_SSH_MESH_UID` | `150` | UID of the `ssh-mesh` broker account. Trusted for terminal/start operations and impersonation, **not** system-wide observer methods. Set to `none`/`off` to disable. |
| `MESH_SHELL_UID` | `2000` | UID of the `shell` compartment launcher account. Set to `none`/`off` to disable. |
| `LISTEN_FDS` | unset | Number of inherited listener FDs starting at fd 3, systemd-style. |
| `LISTEN_FDNAMES` | empty | Colon- or space-separated names for inherited listener FDs. |
| `<APP>_RUN` | `<app_home>/run/<app>` | `mesh` CLI socket override for the target app (for example `MESH_INIT_RUN`). |

Deprecated activation override: `LISTEN_FD`.

## Logging And Tracing (`proto/trace.proto::LogConfig`)

| Variable | Default | Effect |
| --- | --- | --- |
| `MESH_TRACE_LEVEL` | `info` | Initial `tracing` `EnvFilter` directive for `mesh::local_trace` daemons (overrides `LogConfig.trace_level`). |
| `MESH_LOG_DIR` | writable `/home/<app>/logs`, otherwise `$HOME/logs` | Directory for rotated JSON trace logs (overrides `LogConfig.log_dir`). |
| `MESH_LOG_NAME` | `<service>.log` | Base filename inside `MESH_LOG_DIR` (no path separators; overrides `LogConfig.log_name`). Regular files are always size-rotated. |
| `MESH_LOG_FILE_MAX_BYTES` | `8m` (8 MiB) | Maximum size per active log file before rotation to `<name>.1` (suffixes k/m/g or kib/mib/gib). `0` selects the default (8 MiB). |
| `MESH_LOG_MAX_TOTAL_BYTES` | `64m` (64 MiB) | Maximum combined size across active and rotated log files. `0` selects the default (64 MiB). |

`mesh::logging` owns operational file opening, bounded rotation, and optional stdio capture. `local_trace::init_with_log_config` applies `env > LogConfig > default`.

## Generated Variables

Generated variables passed to child processes or activated services.

| Variable | Default | Effect |
| --- | --- | --- |
| `MESH_SERVICE_NAME` | unset | Supervised service unit name injected by `mesh-init`. |
| `MESH_INIT_CONTEXT_KIND` | unset | Activation context kind, when present. |
| `MESH_INIT_CONTEXT_USER` | unset | Activation context user, when present. |
| `MESH_INIT_CONTEXT_COMMAND` | unset | Activation-triggering command, when present. |
| `MESH_INIT_CONTEXT_JSON` | unset | Full activation context JSON, when serializable. |
| `MESH_JOB_WORK_ITEMS` | unset | Comma-separated work item IDs passed to scheduled job commands when a job has pending work. |
| `MESH_JOB_WORK_JSON` | unset | JSON array of queued work items passed to scheduled job commands. |
| `SSH_MESH_ROUTE_CERTIFICATE_USER` | unset | Certificate principal/user from SSH activation context, when present. |
| `SSH_MESH_ROUTE_PEER_KEY_SHA` | unset | Authenticated peer key fingerprint from SSH activation context, when present. |
| `SSH_MESH_ROUTE_CLIENT_ID` | unset | Caller connection ID from SSH activation context, when present. |

## Deprecated Generated Aliases

| Variable | Default | Effect |
| --- | --- | --- |
| `SSH_MESH_ROUTE_USER` | unset | Compatibility alias for activation context user. |
| `SSH_MESH_ROUTE_COMMAND` | unset | Compatibility alias for activation-triggering command. |
