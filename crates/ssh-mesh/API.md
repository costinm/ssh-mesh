<!-- Generated from proto/ssh-mesh.proto via fval-gen; edit proto/ssh-mesh.proto instead. -->

# `ssh-mesh` API (4)

Local administrative control surface for the `ssh-mesh` daemon (component 4).
Administrative RPCs (`certs/reload`, `sshc/connect`) are accepted only over
local peer-UID-authorized IPC control sockets and are not exposed to
untrusted remote callers.

## 1. `jsonl_call` — Send a JSON-RPC request to a component Unix socket and return the unwrapped result

**Request:** [`SshMeshJsonlCallRequest`](#sshmeshjsonlcallrequest)

Legacy schema entry retained for wire ID stability; no runtime handler
currently implements `ssh-mesh.jsonl_call` (direct service routing
dispatches component calls directly instead). Calling it returns an
unknown-method error.

## 2. `certs/reload` — Reload HTTPS server certificates atomically without restarting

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
replacement set.

## 3. `sshc/connect` — Open an outbound SSH client connection

**Request:** [`SshMeshSshcConnectRequest`](#sshmeshsshcconnectrequest)
**Response:** [`SshMeshSshcConnectResponse`](#sshmeshsshcconnectresponse)

Local admin RPC available on peer-UID-authorized IPC control sockets.
Resolves optional `port` and `user` defaults from SSH config when omitted,
validates the server host key (CA certificate if configured and presented,
else `server_key`, else saved discovery entry, else TOFU), authenticates
with the daemon's configured SSH key or certificate, and returns the
assigned connection `id`. Fails with an error if `host` is missing,
connection/handshake fails, host key verification fails, or authentication
is rejected.


# Types

## `SshMeshJsonlCallRequest`

Parameters for forwarding a JSON-RPC request to a component Unix socket (legacy schema entry; no active handler).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `socket_path` | `string` | no |  |  | Filesystem path of the target component Unix socket. |
| 2 | `method_name` | `string` | no |  |  | RPC method name to invoke on the target socket. |
| 3 | `params` | `object` | no |  |  | Optional parameter object for the target RPC. |

## `SshMeshCertsReloadRequest`

Parameters for reloading HTTPS TLS server certificates without restarting ssh-mesh.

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

## `Empty`

Empty response placeholder for RPCs whose return payload is untagged.

