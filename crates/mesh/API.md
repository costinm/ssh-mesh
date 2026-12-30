# `mesh` API (2000)

Common service discovery and supervisor-to-service lifecycle component (2000),
reserved alongside `trace` (2001) so every service can expose them beside its
own numbered component. `initialize` is the public read-only discovery
endpoint. Method ID 2 ("tools") is retired; callers discover tools from
schema.fval or optional local tools.json files. Private methods (`lifecycle`,
`accepted_fd`) carry supervisor-to-service control traffic and must reject
unauthorized peers.

## 3. `lifecycle` — Receive a supervisor lifecycle transition or freeze-preparation handshake

**Visibility:** private
**Tier:** internal
**Request:** [`MeshLifecycleRequest`](#meshlifecyclerequest)
**Response:** [`MeshLifecycleResponse`](#meshlifecycleresponse)

Private supervisor-to-service RPC (`visibility=private`, `tier=internal`).
Delivers `freeze`, `unfreeze`, `stop`, `trim` (with `trim_level`), or
`prepare_freeze` (with `epoch`) events over the service control socket.
Broadcast notifications return `MeshLifecycleResponse` with `subscribers`.
For `prepare_freeze`, the service pauses accepting new work, checks whether
any request is in flight, and replies with `freeze` (`"ready"` or
`"busy"`), the echoed `epoch`, and an optional `error` string. Unauthorized
peers are rejected with permission denied.

## 4. `accepted_fd` — Receive a supervisor-accepted client socket descriptor via SCM_RIGHTS

**Visibility:** private
**Tier:** internal
**Request:** [`MeshAcceptedFdRequest`](#meshacceptedfdrequest)

Private supervisor-to-service RPC (`visibility=private`, `tier=internal`).
Sent by a supervisor in hybrid socket-activation mode over a Unix
`SOCK_SEQPACKET` control socket with exactly one accepted client socket file
descriptor attached via `SCM_RIGHTS`. Returns an empty success
acknowledgement when the service takes ownership of the descriptor, or an
RPC error if rejected.

## 1. `initialize` — Return common service identity and descriptive metadata

**Tier:** core
**Response:** [`MeshInitializeResponse`](#meshinitializeresponse)

Read-only discovery method returning the service's canonical name, version,
and optional title and usage instructions. Safe to call repeatedly with no
side effects.


# `trace` API (2001)

Common diagnostic and dynamic log-level control component (2001) exposed on
mesh service control endpoints. Read-only calls (`subscribe`, `get_level`)
are safe for monitoring; mutating calls (`set_level`) require administrative
or owner authorization on privileged daemons.

## 1. `subscribe` — Acknowledge trace-subscription capability on this control endpoint

**Tier:** debug
**Response:** [`TraceSubscribeResponse`](#tracesubscriberesponse)

Read-only capability check. Returns `{subscribed: true, service}` without
streaming log records on this connection; live trace delivery uses the
separate local-trace pub/sub socket protocol.

## 2. `set_level` — Update this process's dynamic tracing filter

**Tier:** debug
**Request:** [`TraceSetLevelRequest`](#tracesetlevelrequest)
**Response:** [`TraceSetLevelResponse`](#tracesetlevelresponse)

Replaces the process-wide reloadable tracing filter. An empty string
restores the process default filter; omitting `level` selects `"info"`.
Non-empty directives may have `,info` appended so structured event counters
continue to record `INFO`-level events. Returns an error without changing
the active filter if the directive is invalid or dynamic filter reload is
unavailable. Requires root or admin authorization on privileged daemons.

## 3. `get_level` — Return this process's current tracing filter

**Tier:** debug
**Response:** [`TraceGetLevelResponse`](#tracegetlevelresponse)

Read-only query returning the last successfully configured filter string
(or the startup default).


# Types

## `MeshLifecycleRequest`

Notification payload sent by a supervisor to report or coordinate a service lifecycle transition.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `action` | `string` | no |  |  | Transition kind: "freeze", "unfreeze", "stop", "prepare_freeze", or "trim". |
| 2 | `cause` | `string` | no |  |  | Reason for the transition: "requested", "external", "idle", "pressure", or "activity". |
| 3 | `observed` | `bool` | no |  |  | True when reporting an externally observed transition (for example after host resume); false for a supervisor-initiated transition. |
| 4 | `epoch` | `u64` | no |  |  | Freeze handshake epoch number; required when action is "prepare_freeze", omitted otherwise. |
| 5 | `trim_level` | `string` | no |  |  | Memory reclaim trim level: "background", "ui", or "complete"; required when action is "trim", omitted otherwise. |

## `MeshLifecycleResponse`

Acknowledgement or freeze-preparation handshake verdict returned by mesh.lifecycle.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `subscribers` | `u64` | no |  |  | Number of local in-process listeners that received the broadcast notification. |
| 2 | `freeze` | `string` | no |  |  | Freeze-preparation verdict returned in reply to "prepare_freeze": "ready" or "busy". |
| 3 | `epoch` | `u64` | no |  |  | Echoed freeze handshake epoch when replying to "prepare_freeze". |
| 4 | `error` | `string` | no |  |  | Optional human-readable reason or error detail accompanying a handshake reply. |

## `MeshInitializeResponse`

Common identity and descriptive metadata reported by a mesh service.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Canonical logical service name (for example "mesh-init" or "ssh-mesh"). |
| 2 | `version` | `string` | no |  |  | Service implementation version string. |
| 3 | `title` | `string` | no |  |  | Optional human-readable display title. |
| 4 | `instructions` | `string` | no |  |  | Optional concise usage guidance for clients and tools. |

## `ActivationContext`

Metadata describing why a socket-activated service connection was initiated.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `kind` | `string` | no |  |  | Protocol or caller-specific activation kind (for example "ssh" or "route-stream"). |
| 2 | `user` | `string` | no |  |  | Authenticated incoming username or route identity. |
| 3 | `command` | `string` | no |  |  | Optional command that triggered the activation. |
| 4 | `certificate_user` | `string` | no |  |  | Optional certificate principal/user from the authenticated peer. |
| 5 | `peer_key_sha` | `string` | no |  |  | Optional fingerprint of the authenticated peer key. |
| 6 | `client_id` | `u64` | no |  |  | Optional caller connection identifier. |
| 7 | `env` | `map<string, string>` | no |  |  | Additional environment variables to pass to the activated service. |

## `MeshAcceptedFdRequest`

Supervisor handoff for one accepted client socket file descriptor attached via SCM_RIGHTS.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `service` | `string` | no |  |  | Managed service name that owns the activation listener. |
| 2 | `socket` | `string` | no |  |  | Activation control socket path used to deliver the descriptor. |
| 3 | `peer_uid` | `u32` | no |  |  | Optional kernel peer UID of the accepted client socket, when available. |
| 4 | `context` | `ActivationContext` | no |  |  | Optional activation context metadata queued prior to the connection. |

## `Empty`

Empty payload for RPCs taking no request parameters or returning an empty acknowledgement.


## `TraceSubscribeResponse`

Capability acknowledgement returned by trace.subscribe.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `subscribed` | `bool` | no |  |  | Always true on success, confirming trace capability on this endpoint. |
| 2 | `service` | `string` | no |  |  | Canonical logical name of the responding service. |

## `TraceSetLevelRequest`

Request to update the process-wide dynamic tracing filter.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `level` | `string` | no |  |  | Tracing filter directive string (for example "debug" or "ssh_mesh=debug,warn"). Empty string restores the startup default; omitting the field sets "info". |

## `TraceSetLevelResponse`

Effective tracing filter installed after a successful trace.set_level call.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `level` | `string` | no |  |  | Active filter string now applied to the process (non-empty custom filters may include an appended ",info" floor for structured event counters). |
| 2 | `message` | `string` | no |  |  | Optional human-readable status message. |

## `TraceGetLevelResponse`

Current configured tracing filter returned by trace.get_level.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `level` | `string` | no |  |  | Last successfully configured filter string, or the startup default if unchanged. |
| 2 | `message` | `string` | no |  |  | Optional human-readable status note. |
