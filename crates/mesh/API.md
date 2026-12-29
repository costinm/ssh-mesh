<!-- Generated from proto/mesh.proto, proto/trace.proto, and proto/http.proto via fval-gen; edit those .proto files instead. -->

# `mesh` API (2000)

Common service discovery and supervisor-to-service lifecycle component (2000),
reserved alongside `trace` (2001) and `http` (2002) so every service can expose
them beside its own numbered component. Public methods (`initialize`, `tools`)
are read-only discovery endpoints. Private methods (`lifecycle`, `accepted_fd`)
carry supervisor-to-service control traffic and must reject unauthorized peers.

## 3. `lifecycle` — Receive a supervisor lifecycle transition or freeze-preparation handshake

**Visibility:** private
**Tier:** internal
**Request:** [`MeshLifecycleRequest`](#meshlifecyclerequest)
**Response:** [`MeshLifecycleResponse`](#meshlifecycleresponse)

Private supervisor-to-service RPC (`visibility=private`, `tier=internal`).
Delivers `freeze`, `unfreeze`, `stop`, `trim`, or `prepare_freeze` events
over the service control socket. Broadcast notifications return
`MeshLifecycleResponse` with the count of local subscribers. For
`prepare_freeze`, the service pauses accepting new work, checks whether any
request is in flight, and replies with an untagged handshake object
containing `freeze` (`"ready"` or `"busy"`), the echoed `epoch`, and an
optional `error` string. Unauthorized peers are rejected with permission
denied.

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

## 2. `tools` — Return the service's public method catalog

**Tier:** core
**Response:** [`MeshToolsResponse`](#meshtoolsresponse)

Read-only discovery method returning the public tool descriptors served by
this endpoint, including numeric component/method wire IDs and schemas.
Private/internal methods are excluded.


# Types

## `MeshLifecycleRequest`

Notification payload sent by a supervisor to report or coordinate a service lifecycle transition.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `action` | `string` | no |  |  | Transition kind: "freeze", "unfreeze", or "stop", or an externally tagged object {"prepare_freeze": {"epoch": N}} or {"trim": {"level": "background", "ui", or "complete"}}. |
| 2 | `cause` | `string` | no |  |  | Reason for the transition: "requested", "external", "idle", "pressure", or "activity". |
| 3 | `observed` | `bool` | no |  |  | True when reporting an externally observed transition (for example after host resume); false for a supervisor-initiated transition. |

## `MeshLifecycleResponse`

Acknowledgement returned after receiving a broadcast lifecycle notification.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `subscribers` | `u64` | no |  |  | Number of local in-process listeners that received the broadcast notification. |

## `MeshInitializeResponse`

Common identity and descriptive metadata reported by a mesh service.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `name` | `string` | no |  |  | Canonical logical service name (for example "mesh-init" or "ssh-mesh"). |
| 2 | `version` | `string` | no |  |  | Service implementation version string. |
| 3 | `title` | `string` | no |  |  | Optional human-readable display title. |
| 4 | `instructions` | `string` | no |  |  | Optional concise usage guidance for clients and tools. |

## `MeshToolsResponse`

Public method catalog exposed by the service.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `tools` | `array` | no |  |  | Array of public method descriptor objects (name, description, component and method wire indices, and input/output schemas). |

## `MeshAcceptedFdRequest`

Supervisor handoff for one accepted client socket file descriptor attached via SCM_RIGHTS.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `service` | `string` | no |  |  | Managed service name that owns the activation listener. |
| 2 | `socket` | `string` | no |  |  | Activation control socket path used to deliver the descriptor. |
| 3 | `peer_uid` | `u32` | no |  |  | Optional kernel peer UID of the accepted client socket, when available. |
| 4 | `context` | `object` | no |  |  | Optional activation context metadata object queued prior to the connection (fields such as kind, user, command, certificate_user, peer_key_sha, client_id, and env). |

## `Empty`

Empty payload for RPCs taking no request parameters or returning an empty acknowledgement.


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

## `Empty`

Empty payload for RPCs that take no request parameters.


# `http` API (2002)

REST-style resource requests encoded in the common mesh envelope (component
2002). Method IDs 1 through 6 match CoAP request codes (`GET`, `POST`,
`PUT`, `DELETE`, `FETCH`, `PATCH`) for 1:1 CoAP/HTTP gateway translation. The
target path is carried in the envelope `params` array (strings or unsigned
integers), and dispatch selects the longest registered prefix of
`[2002, verb, path...]`. Request and response headers occupy the envelope
`fields` map: keys `0..63` are reserved (`0` = response-only HTTP `status`
code, `1` = `content_length`, `2` = `content_type`); resource-specific
headers use numeric keys `>= 64` or string keys. Request and response bodies
follow the self-delimiting envelope header directly on the stream until
`content_length` bytes or stream `FIN`. Component 2002 defines only the
protocol contract; services register handlers for their own resource paths.

## 1. `get` — Read a resource

**Tier:** core
**Request:** [`HttpGetRequest`](#httpgetrequest)

Safe, idempotent read of the resource addressed by envelope `params`.
Carries no request body. Response headers include HTTP `status` (key `0`),
optional `content_length` (key `1`) and `content_type` (key `2`), followed
by any representation bytes on the stream.

## 2. `post` — Submit a body to a resource

**Tier:** core
**Request:** [`HttpPostRequest`](#httppostrequest)

Non-idempotent submission to the resource addressed by envelope `params`.
Request body follows the header on the stream. Response carries HTTP
`status` and optional response headers and body.

## 3. `put` — Create or replace a resource

**Tier:** core
**Request:** [`HttpPutRequest`](#httpputrequest)

Idempotent full replacement of the resource addressed by envelope `params`
using the request body on the stream. Response carries HTTP `status` and
optional response headers and body.

## 4. `delete` — Remove a resource

**Tier:** core

Idempotent deletion of the resource addressed by envelope `params`. Carries
no request body. Response carries HTTP `status` and optional response
headers and body.

## 5. `fetch` — Read a resource selected by a request body

**Tier:** core
**Request:** [`HttpFetchRequest`](#httpfetchrequest)

Safe, idempotent read (CoAP FETCH, RFC 8132) whose request body selects or
filters the representation of the resource addressed by envelope `params`.
Response carries HTTP `status` and optional response headers and body.

## 6. `patch` — Partially modify a resource

**Tier:** core
**Request:** [`HttpPatchRequest`](#httppatchrequest)

Applies a partial update described by the request body to the resource
addressed by envelope `params`. Response carries HTTP `status` and optional
response headers and body.


# Types

## `HttpGetRequest`

Reserved request headers for a resource read (GET).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 2 | `content_type` | `string` | no |  |  | Optional accepted media type (MIME string or numeric CoAP content-format) when the resource offers multiple representations. |

## `HttpPostRequest`

Reserved request headers for submitting a body to a resource (POST).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `content_length` | `u64` | no |  |  | Optional number of body bytes that follow the request header on the stream. |
| 2 | `content_type` | `string` | no |  |  | Optional media type of the request body. |

## `HttpPutRequest`

Reserved request headers for replacing a resource (PUT).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `content_length` | `u64` | no |  |  | Optional number of body bytes that follow the request header on the stream. |
| 2 | `content_type` | `string` | no |  |  | Optional media type of the request body. |

## `HttpFetchRequest`

Reserved request headers for reading a resource selected by a request body (FETCH).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `content_length` | `u64` | no |  |  | Optional number of selection body bytes that follow the request header on the stream. |
| 2 | `content_type` | `string` | no |  |  | Optional media type of the selection body. |

## `HttpPatchRequest`

Reserved request headers for partially updating a resource (PATCH).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `content_length` | `u64` | no |  |  | Optional number of patch body bytes that follow the request header on the stream. |
| 2 | `content_type` | `string` | no |  |  | Optional media type of the patch body. |

## `Empty`

Empty request payload, or placeholder response type; HTTP responses return header fields (reserved status key 0, optional content_length key 1, and content_type key 2) followed by an optional body stream.
