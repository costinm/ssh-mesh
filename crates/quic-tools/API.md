# `probe` API (8)

Transport-neutral throughput, ordering, and flow-control probe component (8)
registered across Android, Linux, and ESP32 peers so any node can probe any
other over multiplexed or single-stream byte transports. Two cooperating RPCs
execute each test:

- `probe.start` runs on the initiating node (addressed by `to`, or the node
  receiving the request) and opens one stream (`download` or `upload`) or two
  concurrent streams (`both`) to `probe.handler` on `peer`. It carries no
  body in either direction.
- `probe.handler` runs on the probed target node (`peer`) with request and
  response bodies carrying the selected upload or download workload.

Each chunk `k` of `packet_size` bytes in the deterministic payload starts
with big-endian `u32(k)` and fills remaining bytes with `stream_offset mod
256` (generated and validated by `ProbePayload`). Exact byte counts and
stream `FIN` are always required; full byte-pattern checking is opt-in via
`verify=true`. Default probe timeout scales with transfer size
(`clamp(bytes / 8192, 30, 300)` seconds) unless overridden by an envelope
timeout.

## 1. `start` — Initiate a throughput and flow-control probe toward a target peer

**Tier:** debug
**UI:** advanced
**Request:** [`ProbeStartRequest`](#probestartrequest)
**Response:** [`ProbeStartResponse`](#probestartresponse)

Instructs the receiving node (or the envelope destination `to`, tag 15) to
run a probe against `peer` (or `via`) and return the measured summary.
Client-side routing selectors (`peer`, `to`, `link`, `via`) are stripped
before forwarding workload parameters to the peer's `probe.handler`. When
`link` is supplied, the initiating driver selects that local bearer or
endpoint (by named peer endpoint or matching transport URI/scheme) and
returns an error if the requested `link` is unsupported or unavailable for
the target. Fails with an error on invalid arguments, missing `peer`/`via`,
unsupported `link`, unreachable peer, payload mismatch, or timeout.

## 2. `handler` — Serve a streaming probe workload on the target node

**Tier:** debug
**UI:** advanced
**Execution:** stream
**Request:** [`ProbeHandlerRequest`](#probehandlerrequest)
**Response:** [`ProbeHandlerResponse`](#probehandlerresponse)

Stream handler (`execution=stream`) invoked on the probed node. For
`upload`, the caller sends `bytes` of deterministic payload followed by
`FIN`; the responder validates the upload through `FIN` and replies with
`ProbeHandlerResponse` (`bytes = 0`, `uploaded_bytes = bytes`). For
`download`, the responder replies with `ProbeHandlerResponse` followed
directly by `bytes` of deterministic payload and `FIN`. Unsupported
parameters (such as `peer`, `direction="both"`, multi-stream, priority,
ACK tuning on single-stream handlers, or bytes above the peer limit) are
rejected with an error header and no body.


# Types

## `ProbeStartRequest`

Parameters for initiating a throughput, ordering, and flow-control probe against a target peer.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `bytes` | `u64` | no |  |  | Required. Total payload bytes per active direction (must be >= 1; up to 64 MiB on host drivers, subject to stricter peer limits on constrained devices). |
| 2 | `packet_size` | `u16` | no |  |  | Nominal chunk or frame payload size in bytes (>= 4; defaults to 1168 on host gateways when omitted). |
| 6 | `ack_frequency` | `u8` | no |  |  | Optional QUIC ACK-eliciting packet threshold (1..=8; default 2 when supported). Rejected by single-stream handlers. |
| 7 | `ack_delay_ms` | `u8` | no |  |  | Optional maximum receiver ACK delay in milliseconds (1..=25; default 5 when supported). Rejected by single-stream handlers. |
| 8 | `low_priority_bytes` | `u32` | no |  |  | Optional additional bytes sent on a background low-priority stream. Rejected by single-stream handlers. |
| 9 | `high_priority_bytes` | `u32` | no |  |  | Optional additional bytes sent on an urgent high-priority stream. Rejected by single-stream handlers. |
| 10 | `parallel_streams` | `u8` | no |  |  | Optional concurrent normal stream count (1..=4; default 1). Values above 1 are rejected by single-stream handlers. |
| 11 | `initial_consume_delay_ms` | `u32` | no |  |  | Optional initial receiver pause in milliseconds before reading payload (default 0). |
| 12 | `consume_delay_ms` | `u32` | no |  |  | Optional per-chunk receiver pause in milliseconds for backpressure testing (default 0). |
| 13 | `peer` | `string` | no |  |  | Target probed node URI (for example "mesh://<id>", "udp://<host:port>", "quic://<host:port>", "qmux://<target>", "espnow://<mac>", "usb://", or "ble://"). Required unless "via" specifies a full route. |
| 14 | `direction` | `string` | no |  |  | Optional transfer direction relative to the probe client: "download" (default), "upload", or simultaneous "both" (two concurrent streams). |
| 15 | `to` | `string` | no |  |  | Optional node that executes the probe as client (envelope destination). |
| 16 | `verify` | `bool` | no |  |  | Optional deterministic byte-pattern verification on received bytes (default false; exact byte counts and FIN are always validated). |
| 17 | `link` | `string` | no |  |  | Optional client-local bearer or interface selector (for example "espnow", "udp6", "nan", "ble", "uart", or an interface name). Stripped before invoking probe.handler. |
| 18 | `via` | `string` | no |  |  | Optional relay hop or circuit route selector ("<first-hop>:<dcid>", "via://...", "mesh://<id>", or hex circuit CID). Stripped before invoking probe.handler. |

## `ProbeStartResponse`

Measured transfer summary returned by probe.start.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `status` | `string` | no |  |  | Probe outcome: "ok" or "error". |
| 2 | `peer` | `string` | no |  |  | Normalized effective destination URI that was probed. |
| 3 | `requested_bytes` | `u64` | no |  |  | Requested payload bytes per direction. |
| 4 | `received_bytes` | `u64` | no |  |  | Total payload bytes transferred and confirmed across active directions (including peer-confirmed upload); pattern-checked only when verify=true. |
| 5 | `elapsed_us` | `u64` | no |  |  | Total measured transfer duration in microseconds. |
| 6 | `link` | `string` | no |  |  | Optional local link or bearer selector used for the probe, when provided or known. |
| 7 | `via` | `string` | no |  |  | Optional relay hop or circuit route used for the probe, when applicable. |
| 8 | `upload_bytes` | `u64` | no |  |  | Optional upload payload bytes transferred and peer-confirmed (0 for download-only). |
| 9 | `download_bytes` | `u64` | no |  |  | Optional download payload bytes received and confirmed (0 for upload-only). |
| 10 | `upload_elapsed_us` | `u64` | no |  |  | Optional measured upload duration in microseconds (0 for download-only). |
| 11 | `download_elapsed_us` | `u64` | no |  |  | Optional measured download duration in microseconds (0 for upload-only). |
| 12 | `mbps` | `f64` | no |  |  | Optional aggregate throughput in megabits per second across active directions. |
| 13 | `upload_mbps` | `f64` | no |  |  | Optional upload throughput in megabits per second. |
| 14 | `download_mbps` | `f64` | no |  |  | Optional download throughput in megabits per second. |

## `ProbeHandlerRequest`

Workload parameters received by probe.handler on the target node (client routing tags omitted).

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `bytes` | `u64` | no |  |  | Required. Total payload bytes for this single-direction stream (up to 64 MiB on host drivers, subject to stricter peer limits on constrained devices). |
| 2 | `packet_size` | `u16` | no |  |  | Chunk size in bytes (>= 4) used to build or validate the deterministic payload. |
| 6 | `ack_frequency` | `u8` | no |  |  | Optional QUIC ACK-eliciting packet threshold (1..=8). Rejected by single-stream handlers. |
| 7 | `ack_delay_ms` | `u8` | no |  |  | Optional maximum receiver ACK delay in milliseconds (1..=25). Rejected by single-stream handlers. |
| 8 | `low_priority_bytes` | `u32` | no |  |  | Optional additional bytes on a low-priority stream. Rejected by single-stream handlers. |
| 9 | `high_priority_bytes` | `u32` | no |  |  | Optional additional bytes on a high-priority stream. Rejected by single-stream handlers. |
| 10 | `parallel_streams` | `u8` | no |  |  | Optional concurrent normal stream count (1..=4). Values above 1 are rejected by single-stream handlers. |
| 11 | `initial_consume_delay_ms` | `u32` | no |  |  | Optional initial receiver pause in milliseconds before reading payload (default 0). |
| 12 | `consume_delay_ms` | `u32` | no |  |  | Optional per-chunk receiver pause in milliseconds for backpressure testing (default 0). |
| 14 | `direction` | `string` | no |  |  | Stream direction relative to the probe client: "download" (default) or "upload". Clients implement "both" with two concurrent single-direction streams. |
| 16 | `verify` | `bool` | no |  |  | Optional deterministic byte-pattern validation (default false; exact byte counts and FIN are always required). |

## `ProbeHandlerResponse`

Response header returned by probe.handler prior to any download payload bytes.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `bytes` | `u64` | no |  |  | Number of download payload bytes immediately following this header before stream FIN (0 for upload-only). |
| 2 | `packet_size` | `u64` | no |  |  | Chunk size in bytes (>= 4) used to generate the deterministic payload byte pattern. |
| 3 | `uploaded_bytes` | `u64` | no |  |  | Optional count of upload payload bytes received and confirmed before request FIN; omitted for download-only runs. |
