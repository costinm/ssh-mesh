<!-- Generated from proto/probe.proto via fval-gen; edit proto/probe.proto instead. -->

# `probe` API (8)

Transport-neutral throughput, ordering, and flow-control probe component (8)
operable over multiplexed or single-stream byte transports. Two cooperating
RPCs execute each test: `probe.start` runs on the initiating node and opens
one stream (`download` or `upload`) or two concurrent streams (`both`) to
`probe.handler` on the target peer. Each chunk `k` of `packet_size` bytes in
the deterministic payload starts with big-endian `u32(k)` and fills remaining
bytes with `stream_offset mod 256`. Exact byte counts and stream `FIN` are
always required; full byte-pattern checking is opt-in via `verify=true`.
Default probe timeout scales with transfer size
(`clamp(bytes / 8192, 30, 300)` seconds) unless overridden by an envelope
timeout.

## 1. `start` — Initiate a throughput and flow-control probe toward a target peer

**Request:** [`ProbeStartRequest`](#probestartrequest)
**Response:** [`ProbeStartResponse`](#probestartresponse)

Instructs the receiving node to run a probe against `peer` (or `via`) and
return the measured summary. Client-side routing selectors (`peer`, `link`,
`via`) are stripped before forwarding the workload parameters to the peer's
`probe.handler`. Host gateways may include additional untagged breakdown
fields (`upload_bytes`, `download_bytes`, `upload_elapsed_us`,
`download_elapsed_us`, `mbps`, `upload_mbps`, `download_mbps`) alongside
the typed response fields. Fails with an error on invalid arguments,
missing `peer`/`via`, unreachable peer, payload mismatch, or timeout.

## 2. `handler` — Serve a streaming probe workload on the target node

**Execution:** stream
**Response:** [`ProbeHandlerResponse`](#probehandlerresponse)

Stream handler (`execution=stream`) invoked on the probed node. On the
wire, the request header carries workload tags `1..=16` from
`ProbeStartRequest` (`bytes` and `packet_size` required; `peer`, `link`,
and `via` must be omitted; `direction` must be `"download"` or `"upload"`,
not `"both"`). For `upload`, the caller sends `bytes` of deterministic
payload followed by `FIN`; the responder validates the upload through `FIN`
and replies with `ProbeHandlerResponse` (`bytes = 0`,
`uploaded_bytes = bytes`). For `download`, the responder replies with
`ProbeHandlerResponse` followed directly by `bytes` of deterministic
payload and `FIN`. Unsupported parameters (such as `peer`/`link`/`via`,
`direction="both"`, or multi-stream/priority/ACK options on single-stream
handlers) are rejected with an error header and no body.


# Types

## `ProbeStartRequest`

Parameters for initiating a throughput, ordering, and flow-control probe against a target peer.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `bytes` | `u32` | no |  |  | Required. Total payload bytes per active direction (must be >= 1; up to 64 MiB on host drivers, subject to stricter peer limits on constrained devices). |
| 2 | `packet_size` | `u16` | no |  |  | Nominal chunk or frame payload size in bytes (>= 4; defaults to 1168 on host gateways when omitted). |
| 6 | `ack_frequency` | `u8` | no |  |  | Optional QUIC ACK-eliciting packet threshold (1..=8; default 2 when supported). Rejected by single-stream handlers. |
| 7 | `ack_delay_ms` | `u8` | no |  |  | Optional maximum receiver ACK delay in milliseconds (1..=25; default 5 when supported). Rejected by single-stream handlers. |
| 8 | `low_priority_bytes` | `u32` | no |  |  | Optional additional bytes sent on a background low-priority stream. Rejected by single-stream handlers. |
| 9 | `high_priority_bytes` | `u32` | no |  |  | Optional additional bytes sent on an urgent high-priority stream. Rejected by single-stream handlers. |
| 10 | `parallel_streams` | `u8` | no |  |  | Optional concurrent normal stream count (1..=4; default 1). Values above 1 are rejected by single-stream handlers. |
| 11 | `initial_consume_delay_ms` | `u32` | no |  |  | Optional initial receiver pause in milliseconds before reading payload (default 0). |
| 12 | `consume_delay_ms` | `u32` | no |  |  | Optional per-chunk receiver pause in milliseconds for backpressure testing (default 0). |
| 13 | `peer` | `string` | no |  |  | Target probed node URI (for example "mesh://<id>", "udp://<host:port>", "quic://<host:port>", "qmux://<target>", or "espnow://<mac>"). Required unless "via" specifies a full route. |
| 14 | `direction` | `string` | no |  |  | Optional transfer direction relative to the probe client: "download" (default), "upload", or "both" (two concurrent streams). |
| 16 | `verify` | `bool` | no |  |  | Optional deterministic byte-pattern verification on received bytes (default false; exact byte counts and FIN are always validated). |
| 17 | `link` | `string` | no |  |  | Optional client-local bearer or interface selector (for example "udp://...", "uart", "espnow://...", or "ble"). Stripped before invoking probe.handler. |
| 18 | `via` | `string` | no |  |  | Optional relay hop or circuit route selector ("<first-hop>:<dcid>", "via://...", or hex circuit CID). Stripped before invoking probe.handler. |

## `ProbeStartResponse`

Measured transfer summary returned by probe.start.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `status` | `string` | no |  |  | Probe outcome: "ok" or "error". |
| 2 | `peer` | `string` | no |  |  | Normalized effective destination URI that was probed. |
| 3 | `requested_bytes` | `u32` | no |  |  | Requested payload bytes per direction. |
| 4 | `received_bytes` | `u32` | no |  |  | Total payload bytes transferred and confirmed across active directions (upload plus download). |
| 5 | `elapsed_us` | `u32` | no |  |  | Total measured transfer duration in microseconds. |
| 6 | `link` | `string` | no |  |  | Optional local link or bearer selector used for the probe, when provided or known. |
| 7 | `via` | `string` | no |  |  | Optional relay hop or circuit route used for the probe, when applicable. |

## `ProbeHandlerResponse`

Response header returned by probe.handler prior to any download payload bytes.

| Tag | Field | Type | Required | Default | Max | Description |
|---:|---|---|---|---|---|---|
| 1 | `bytes` | `u32` | no |  |  | Number of download payload bytes immediately following this header before stream FIN (0 for upload-only). |
| 2 | `packet_size` | `u32` | no |  |  | Chunk size in bytes (>= 4) used to generate the deterministic payload byte pattern. |
| 3 | `uploaded_bytes` | `u32` | no |  |  | Optional count of upload payload bytes received and confirmed before request FIN; omitted for download-only runs. |

## `Empty`

Placeholder request type on probe.handler; on the wire, probe.handler accepts workload tags 1, 2, 6..12, 14, and 16 from ProbeStartRequest with client routing tags omitted.

