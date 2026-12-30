# `ssh-mesh` API (4)

Local administrative control surface for the `ssh-mesh` daemon (component 4).
Administrative RPCs (`certs_reload`, `sshc_connect`, `sshc_exec`,
`sshc_forward`) are accepted only over local peer-UID-authorized IPC control
sockets and are not exposed to untrusted remote callers. Legacy
slash-separated aliases (`certs/reload`, `sshc/connect`) remain accepted by
the gateway for backward compatibility. Method ID 1 ("jsonl_call") is retired
and must not be reused. Manual `sshc` REST endpoints are deprecated in favor
of auto-translated JSON-to-FVal calls against this contract.

## 2. `certs_reload` — Reload HTTPS server certificates atomically without restarting

**Request:** [`SshMeshCertsReloadRequest`](#sshmeshcertsreloadrequest)
**Response:** [`SshMeshCertsReloadResponse`](#sshmeshcertsreloadresponse)

Local admin RPC available on peer-UID-authorized IPC control sockets. Omit
`certificates` to reread the paths discovered at startup or installed by
the last successful reload; supply a non-empty list of certificate paths to
replace that set (including newly issued domains). Reload never scans
directories or runs periodically. Each certificate file must contain at
least one DNS SAN and match a sibling private key (`<stem>.key`, or
`privkey` beside `fullchain`). Validation is atomic: any read, SAN, or
key-match error leaves the active certificate set unchanged and returns an
error. Existing TLS connections remain open; new TLS handshakes use the
replacement set. Legacy alias `certs/reload` is also accepted.

## 3. `sshc_connect` — Open an outbound SSH client connection

**Request:** [`SshMeshSshcConnectRequest`](#sshmeshsshcconnectrequest)
**Response:** [`SshMeshSshcConnectResponse`](#sshmeshsshcconnectresponse)

Local admin RPC available on peer-UID-authorized IPC control sockets.
Resolves optional `port` and `user` defaults from SSH config when omitted,
validates the server host key (CA certificate if configured and presented,
else `server_key`, else saved discovery entry, else TOFU), authenticates
with the daemon's configured SSH key or certificate, and returns the
assigned connection `id`. Fails with an error if `host` is missing,
connection/handshake fails, host key verification fails, or authentication
is rejected. Legacy alias `sshc/connect` is also accepted.

## 4. `sshc_exec` — Execute a remote command, subsystem, or shell via FDs or streaming

**Execution:** stream
**Request:** [`SshMeshSshcExecRequest`](#sshmeshsshcexecrequest)
**Response:** [`SshMeshSshcExecResponse`](#sshmeshsshcexecresponse)

Local admin RPC over `SOCK_SEQPACKET` (`execution=stream`) avoiding
unbounded buffered stdout/stderr strings. Uses ControlMaster-equivalent
session setup (`pty`, `subsystem`, `term`, `col_width`, `row_height`).
Attach 3 `SCM_RIGHTS` FDs (stdin, stdout, stderr) for `fd_count=3`, 1 shared
stdio/PTY FD for `fd_count=1`, or omit FDs (`fd_count=0`) to stream packets
bidirectionally after the pre-body response header.

## 5. `sshc_forward` — Add a transient local or remote TCP port forward to an SSH client session

**Request:** [`SshMeshSshcForwardRequest`](#sshmeshsshcforwardrequest)
**Response:** [`SshMeshSshcForwardResponse`](#sshmeshsshcforwardresponse)

Local admin RPC available on peer-UID-authorized IPC control sockets.
Matches `LocalForwardConfig` / `RemoteForwardConfig` (`bind_address`,
`port`, `host`, `host_port`). Does not persist to the ssh-mesh node config;
persistent forwards belong under `clients.<name>.local_forward` or
`clients.<name>.remote_forward`.


# Types

## `SshMeshCertsReloadRequest`

Parameters for reloading HTTPS TLS server certificates without restarting ssh-mesh.
Persistent certificate paths are configured in the ssh-mesh node config
(/home/ssh-mesh/etc, $HOME/etc, or SSH_MESH_CONFIG); RPC-supplied replacements
are transient for the running process lifetime unless written to config.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `certificates` | `string[]` | no |  |  | Optional non-empty list of PEM certificate file paths replacing the active set; omit to reread the startup or previously installed paths. |

## `SshMeshCertsReloadResponse`

Result of a successful TLS certificate reload.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `loaded` | `u32` | no |  |  | Number of certificate files validated and installed into the active SNI resolver. |

## `SshMeshSshcConnectRequest`

Parameters for opening an outbound SSH client connection.
Persistent client definitions live under `clients.<name>` in the ssh-mesh
node config (/home/ssh-mesh/etc, $HOME/etc, or SSH_MESH_CONFIG). Connections
created via this RPC are transient and do not modify config files.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `host` | `string` | no |  |  | Required. Remote SSH hostname, SSH config alias, or IP address. |
| 2 | `port` | `u16` | no |  |  | Optional remote SSH TCP port (0 or omitted uses SSH config or default port). |
| 3 | `user` | `string` | no |  |  | Optional remote SSH username (omitted or empty uses SSH config or default user). |
| 4 | `server_key` | `string` | no |  |  | Optional expected server public key in OpenSSH format; omit or pass empty string to verify via CA certificate, saved discovery key, or Trust-On-First-Use (TOFU). |

## `SshMeshSshcConnectResponse`

Result of opening an outbound SSH client connection.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `id` | `u64` | no |  |  | Unique connection identifier assigned to the new SSH client session. |

## `SshForwardSpec`

Port-forward specification matching `LocalForwardConfig` and `RemoteForwardConfig`
in ssh-mesh (`bind_address:port` forwarded to `host:host_port`, matching OpenSSH
`-L`/`-R`). Persistent forwards are declared under
`clients.<name>.local_forward` / `clients.<name>.remote_forward` in the
ssh-mesh node config (/home/ssh-mesh/etc, $HOME/etc, or SSH_MESH_CONFIG).
Forwards added via RPC are transient for the active SSH session only.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `bind_address` | `string` | no |  |  | Address to bind for listening (defaults to "127.0.0.1" when omitted or empty). |
| 2 | `port` | `u16` | no |  |  | Listening port (local port for "local" forwards; remote port for "remote" forwards; 0 requests an ephemeral port). |
| 3 | `host` | `string` | no |  |  | Forwarding destination host (remote host for "local" forwards; local host for "remote" forwards). |
| 4 | `host_port` | `u16` | no |  |  | Forwarding destination port (remote port for "local" forwards; local port for "remote" forwards). |

## `SshMeshSshcExecRequest`

Parameters for executing a command, subsystem, or shell over an outbound SSH
client connection without unbounded stdout/stderr buffering. Mirrors the
ControlMaster mux session model across 3-FD, 1-FD, and FVal stream modes.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `cid` | `u64` | no |  |  | Optional existing connection ID from sshc_connect (0 or omitted to reuse or auto-connect via target_host). |
| 2 | `target_host` | `string` | no |  |  | Optional remote SSH hostname or SSH config alias when cid is omitted or 0. |
| 3 | `target_port` | `u16` | no |  |  | Optional remote SSH TCP port when connecting via target_host (0 uses SSH config or default port 22). |
| 4 | `user` | `string` | no |  |  | Optional remote SSH username when connecting via target_host. |
| 5 | `server_key` | `string` | no |  |  | Optional expected server public key in OpenSSH format when connecting via target_host. |
| 6 | `command` | `string` | no |  |  | Command to execute (or subsystem name when subsystem=true); empty opens an interactive shell. |
| 7 | `pty` | `bool` | no |  |  | Request a pseudo-terminal on the remote SSH channel (matches ControlMaster mux want_tty). |
| 8 | `subsystem` | `bool` | no |  |  | Invoke command as an SSH subsystem rather than exec (matches ControlMaster mux subsystem). |
| 9 | `term` | `string` | no |  |  | PTY terminal type (defaults to "xterm"; matches ControlMaster mux terminal_type). |
| 10 | `col_width` | `u32` | no |  |  | PTY width in columns (defaults to 80). |
| 11 | `row_height` | `u32` | no |  |  | PTY height in rows (defaults to 24). |
| 12 | `fd_count` | `u8` | no |  |  | Number of attached SCM_RIGHTS FDs: 3 (stdin, stdout, stderr matching ControlMaster mux), 1 (shared stdio/PTY), or 0/omitted (FVal stream mode). |

## `SshMeshSshcExecResponse`

Completion summary (1-FD / 3-FD modes) or pre-body header (stream mode) for sshc_exec.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `exit_code` | `u32` | no |  |  | Remote exit status in 1-FD/3-FD modes (0 if omitted by peer); always 0 in the pre-body header of stream mode. |
| 2 | `id` | `u64` | no |  |  | SSH client connection ID used for this session. |

## `SshMeshSshcForwardRequest`

Parameters for establishing a transient local or remote TCP port forward over
an outbound SSH client connection. Persistent forwards live under
`clients.<name>.local_forward` / `clients.<name>.remote_forward` in the
ssh-mesh node config (/home/ssh-mesh/etc, $HOME/etc, or SSH_MESH_CONFIG);
forwards created by this RPC are transient and do not persist across reconnects
or restarts.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `cid` | `u64` | no |  |  | Optional existing connection ID from sshc_connect (0 or omitted to reuse or auto-connect via target_host). |
| 2 | `target_host` | `string` | no |  |  | Optional remote SSH hostname or SSH config alias when cid is omitted or 0. |
| 3 | `target_port` | `u16` | no |  |  | Optional remote SSH TCP port when connecting via target_host (0 uses SSH config or default port 22). |
| 4 | `user` | `string` | no |  |  | Optional remote SSH username when connecting via target_host. |
| 5 | `server_key` | `string` | no |  |  | Optional expected server public key in OpenSSH format when connecting via target_host. |
| 6 | `direction` | `string` | no |  |  | Forward direction: "local" (listen locally, dial remotely) or "remote" (listen remotely, dial locally). |
| 7 | `forward` | `SshForwardSpec` | no |  |  | Forward bind/target specification matching LocalForwardConfig / RemoteForwardConfig. |

## `SshMeshSshcForwardResponse`

Result of establishing a transient local or remote TCP port forward.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `actual_port` | `u16` | no |  |  | Actual bound listening port (local port for "local"; server-assigned remote port for "remote"). |
| 2 | `id` | `u64` | no |  |  | SSH client connection ID carrying the forward. |
