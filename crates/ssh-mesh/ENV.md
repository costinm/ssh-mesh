# ssh-mesh environment variables

Canonical contract: [`../../proto/ssh-mesh.proto`](../../proto/ssh-mesh.proto) (`MeshNodeConfig`), [`../../proto/peers.proto`](../../proto/peers.proto) (`PeerConfig`), and [`../../proto/trace.proto`](../../proto/trace.proto) (`LogConfig`). Precedence: **activated FD > env var > `mesh.toml` > built-in default**.

Common variables inherited from the `mesh` crate are documented in
[`../mesh/ENV.md`](../mesh/ENV.md). That includes `MESH_HOME`,
`MESH_APP_HOME`, `MESH_APP_OPT`, `MESH_RES_DIR`, `MESH_TRACE_LEVEL`,
`MESH_LOG_DIR`, `MESH_LOG_NAME`, `MESH_LOG_FILE_MAX_BYTES`,
`MESH_LOG_MAX_TOTAL_BYTES`, `LISTEN_FDS`, and `LISTEN_FDNAMES`.

`ssh-mesh` starts daemon listeners only from systemd-style activated listener
FDs. It does not bind startup TCP/UDS ports from environment variables. The
common activation variables are documented in [`../mesh/ENV.md`](../mesh/ENV.md).

## Listeners And Activation

`ssh-mesh` can own several listener surfaces. `LISTEN_FDNAMES` is preferred
when available. For compatibility with a single unnamed socket unit, fd order is
still accepted for the historical SSH+HTTP pair: put the SSH listener first and
the HTTP listener second. Optional surfaces require names so they do not consume
the wrong fd by order.

```ini
[Socket]
ListenStream=0.0.0.0:15022
ListenStream=0.0.0.0:15080
Accept=false
```

For named activation with one socket file, use one space-separated
`FileDescriptorName=` value in listener order. A single name applies to all fds
in that socket unit, matching the documented systemd shape.

| Surface | FD names | Socket type | Notes |
| --- | --- | --- | --- |
| SSH TCP | `ssh`, `ssh-tcp` | `ListenStream=` TCP | Falls back to first inherited TCP fd if unnamed. |
| Mesh H2/mTLS TCP | `h2`, `mesh`, `mesh-mtls`, `mtls` | `ListenStream=` TCP | Uses the admin/proxy router over the HTTPS/TLS stack with ALPN `h2` and `http/1.1`; requires server cert/key. The admin routes are served only when client certificates are required (`authorized_cas` or `SSH_MESH_HTTPS_CA`); without a CA only the public routes are. |
| HTTP TCP | `http`, `h2c` | `ListenStream=` TCP | Falls back to the next inherited TCP fd after SSH if unnamed. A listener bound to a loopback address serves the admin/proxy router; any other bind address (`0.0.0.0`, `::`, a host address) serves only the public routes: `/_m/_ssh`, `/_m/_ws/_ssh` (with `ws`), the ACME challenges and the upstream proxy. The bind address decides, not the client address, so a reverse proxy on this host does not turn network traffic into local traffic. Use the `admin` listener for the admin routes. |
| HTTP :80 | `http80` | `ListenStream=` TCP | Serves ACME HTTP-01 challenges and files from `<ssh-mesh_home>/web`. Use `ListenStream=0.0.0.0:80` when root should expose HTTP on port 80. |
| HTTPS TCP static web | `https` | `ListenStream=` TCP | Serves files from `<ssh-mesh_home>/web` over TLS using ACME certificates by SNI, or the legacy cert/key until certificates are explicitly installed. Use `ListenStream=0.0.0.0:443` when root should expose HTTPS on port 443. |
| Admin HTTP TCP | `admin` | `ListenStream=` TCP | Serves the same admin/proxy router on a separately activated TCP listener. |
| Admin HTTP UDS | `admin` | `ListenStream=` Unix path | Same admin/API router as the admin TCP surface, served over UDS instead of TCP. |
| Mesh app endpoint | `jsonl` | `ListenStream=` Unix path | Common protocol-neutral `mesh::server::MeshListener` endpoint. Current handlers accept line JSON, JSON-RPC/MCP-shaped calls, and text protocols; future encodings can reuse the same socket. |
| Trusted SSH UDS | `ssh-uds`, `trusted-ssh-uds` | `ListenStream=` Unix path | Trusted SSH transport over Unix-domain socket. |
| Trusted SSH VSOCK | `vsock`, `ssh-vsock`, `trusted-ssh-vsock` | `ListenStream=vsock:CID:PORT` | Trusted SSH transport over AF_VSOCK. Use `vsock::PORT` to omit CID and bind `VMADDR_CID_ANY`. |
| Trusted SSH stdio | disabled | stdin/stdout | Enabled by `SSH_MESH_TRUSTED_STDIO=1`; skips normal listeners. |

## HTTP Authentication

Each HTTP(S) listener has a mode, set under `http_auth` in `mesh.yaml` (or
`.json`/`.toml`). The default is `none`: nothing is checked, as before.

```yaml
http_auth:
  default: none          # none | apikey | login
  listeners:             # http (http/h2c), mesh (H2/mTLS), admin, https
    http: login
    admin: apikey
  exempt: ["/status"]    # more paths that skip authentication
  session_ttl_secs: 0  # no server-side expiry; positive values set an inactivity timeout
```

- `apikey`: a request needs a valid credential, otherwise 401 with
  `WWW-Authenticate` for Bearer and Basic.
- `login`: like `apikey`, and a browser navigation (GET or HEAD accepting
  `text/html`) is redirected to `/_m/login?next=...`. Other rejected requests
  receive 401 with only a Bearer challenge, so expired sessions do not trigger
  native browser password dialogs. Basic credentials are still accepted.
  The page exchanges an
  API key for the `mesh_session` cookie (`HttpOnly`, `SameSite=Strict`, and
  `Secure` on TLS listeners). `/_m/logout` clears it. After 10 failed logins
  in a minute, login answers 429 for all callers until the minute passes.
  Sessions default to no server-side expiry. Persistent cookies use a one-year
  retention window renewed on every cookie-authenticated request; browsers may
  still clear them. A positive `session_ttl_secs` sets a sliding inactivity timeout.
  The login page shows the server-specific key-generation command and verifies
  cookie acceptance before returning to the app. Invalid keys, blocked cookies,
  and rate limits produce visible errors. Its explicit `ssh-mesh` account name
  distinguishes the gateway credential from upstream application passwords.
- Built-in auth exclusions: `/.well-known/`, `/_m/login`, `/_m/logout`,
  `/_m/_ssh`, and `/_m/_ws/_ssh` (SSH authenticates itself). A trailing `/`
  matches a prefix; other entries match the exact path and descendants on a
  segment boundary. `http_auth.exempt` adds more entries using the same rules.
  The public transport listener serves both SSH entry points.
- The `http80` listener serves ACME challenges and static files without auth.
  HTTPS auth settings never install login or logout handlers on port 80.

### Authenticated HTTPS backends

The HTTPS web listener supports exact host mappings in `mesh.toml`:

```toml
[http_proxies]
"oc.example.org" = "127.0.0.1:49374"

[http_auth.listeners]
https = "login"
```

Upstreams are HTTP `host:port` authorities. Names are case-insensitive and match
the incoming authority/Host without its optional port. Unmatched names retain
the static web fallback. These mappings populate the node-owned router's static
table, shared with authenticated stream ingress and SSH direct-tcpip. Updating
the HTTP mapping source preserves other static sources and dynamic claims.
Its destination selection and caller policy check run before the existing
pooled HTTP reverse proxy forwards the request. Request paths, queries, methods
and streaming bodies are preserved; responses stream, including SSE, and HTTP/1.1 upgrades such as
WebSockets are bridged in both directions. The original Host is preserved and
`X-Forwarded-Host`/`X-Forwarded-Proto: https` are set. Gateway credentials
(verified gateway `Authorization`/`X-Api-Key` values and the `mesh_session`
cookie) are removed before forwarding. Application credentials and cookies
remain, allowing a gateway session and separate upstream authentication.

When HTTPS web authentication is enabled, only the gateway login/logout pages are exempt:
transport/metadata exclusions and `http_auth.exempt` cannot bypass backend
authentication. Browser navigations redirect to `/_m/login`; API requests get
401 without a valid key or session. Plain `http80` never serves the proxy and
continues serving ACME files publicly. Config changes require restarting the
ssh-mesh service, for example through mesh-init reload after updating its service
configuration. Obtain a login key with `meshkeys apikey ID --keydir SSH_BASEDIR`
as a user allowed to read that directory's `mesh_secret`.

`POST /_m/stream[/component/method]` and `CONNECT /_m/stream[...]` on HTTPS use
the existing `http_ingress::handle` and full shared stream router. The authority
selects the destination and the optional suffix supplies component/method
metadata. Request-body bytes flow to the target and response-body bytes flow
back; this is a byte-stream tunnel, distinct from browser HTTP reverse proxying.
Keep the request body open while receiving when the target protocol requires
full duplex; ending it closes the target's write half. These routes use the
same web authentication and per-route caller policy. Local registered components,
handler targets and mesh-init activation are available through stream routing.

**Credentials need no storage.** They are derived from one master secret,
`<SSH_BASEDIR>/mesh_secret`: 32 random bytes as 64 hex characters, mode 0600,
generated on first start next to the SSH host key. An existing file that is not
64 hex characters is an error and is never replaced, since a new secret would
invalidate every issued key. An API key is `ID:SECRET`; print one with:

```sh
meshkeys apikey alice@example.m
```

(`meshkeys` only reads the secret; the server creates it.) Send the key as
`Authorization: Bearer ID:SECRET`, as `X-Api-Key`, as a Basic user and password
(`ID` and `SECRET`), or type it at the login page. A session token (HS256 JWT,
with optional expiry configured by `session_ttl_secs`) is accepted as `Authorization: Bearer
<token>` or in the cookie, which are equivalent. A key does not expire, and one
key cannot be revoked on its own: replacing `mesh_secret` revokes all of them,
and all session tokens. Back the file up; it is the only secret. The SSH host
key is separate and unrelated to these credentials.

## Node & SSH Configuration (`proto/ssh-mesh.proto::MeshNodeConfig`)

| Variable | Default | Effect |
| --- | --- | --- |
| `SSH_BASEDIR` | `<ssh-mesh_home>/etc` | Base directory for host keys (`id_ecdsa`, `mesh_secret`), `authorized_keys`, `authorized_cas`, and default state. |
| `SSH_MESH_CONFIG` | `<ssh-mesh_home>/etc` | Directory for `mesh.toml` (or legacy `.yaml`/`.json`) and `users/<USER>/authorized_keys`. |
| `SFTP_ROOT` | `SSH_BASEDIR` | Root directory for built-in SFTP (overrides `sftp_root`). |
| `SSH_AUTHORIZED_KEYS` | unset | Additional newline-separated OpenSSH public keys (additive with `authorized_keys` and config). |
| `SSH_AUTHORIZED_CAS` | unset | Additional newline-separated SSH CA public keys (additive with `authorized_cas` and config). |
| `MESH_ACME_HOME` | `/home/acme` or `<app_home>/acme` | Read-only ACME home directory (overrides `acme_home`). |
| `SSH_MESH_HTTPS_CA` | `$SSH_BASEDIR/authorized_cas` | PEM CA bundle for HTTPS mTLS client verification (overrides `https_ca`). |
| `SSH_MESH_QUIC_PORT` | `0` (disabled) | Inbound QUIC/UDP port when not socket-activated (overrides `quic_port`). |
| `SSH_MESH_QMUX_PORT` | `0` (disabled) | Inbound `qmux://` TCP port when not socket-activated (overrides `qmux_port`). |
| `SSH_MESH_QMUX_SOCKET` | unset | Inbound `qmux://` UDS path when not socket-activated (overrides `qmux_socket`). |
| `SSH_MESH_QUIC_REQUIRE_AUTH` | `false` | Reject unauthenticated plaintext `ShortHeader` QUIC packets (overrides `quic_require_auth`). |
| `SSH_MESH_PEERS_DIR` | `<base_dir>/peers`, `<config_dir>/peers`, user dmesh dirs | Colon-separated peer search directories (overrides `peer_dirs`). |
| `SSH_MESH_DISCOVERY_SERVERS` | local `lmesh` socket | Comma-separated discovery server endpoints (overrides `discovery.servers`). |
| `SSH_MESH_DISCOVERY_DIR` | `<files.root_dir>/discovery` | Verified discovery observation directory (overrides `discovery.state_dir`; fallback: `DMESH_DISCOVERY_DIR`). |
| `SSH_MESH_FILES_DIR` | `<base_dir>/files` | Namespace-0 file store directory (overrides `files.root_dir`). |
| `SSH_CONFIG` | `$SSH_BASEDIR/config` | OpenSSH client config path for `sshc` (overrides `ssh_config`). |
| `SSH_MUX` | unset | ControlMaster mux socket directory for `sshc` (overrides `ssh_mux`). |
| `SSH_MESH_MESH_SERVICES` | unset | Comma-separated `catalog=target` external services served on HTTP (merges over `mesh_services`). |
| `MESH_HTTP_WEB_DIR` | unset | Dev static asset override directory for web-admin (overrides `web_dir`). |
| `SSH_MESH_TRUSTED_STDIO` | `false` | Serve trusted SSH over stdin/stdout (overrides `trusted_stdio`). |
| `EXEC_USER` | `1000` | UID used by foreground `ssh-mesh <cmd>` wrapper mode (overrides `exec_user`). |
| `MESH_INIT_SOCK` | `/run/mesh/mesh-init/mesh.sock` | `mesh-init` control socket used for terminal delegation and route activation. |

## Companion Binaries (`h2t`)

`h2t` uses bounded `mesh::logging` (`MESH_LOG_DIR`, `MESH_LOG_NAME`, `MESH_LOG_FILE_MAX_BYTES`, `MESH_LOG_MAX_TOTAL_BYTES`), `RUST_LOG` for filter verbosity, and `MESH_API_KEY` (legacy alias: `TUN_TOKEN`) for tunnel authentication.


# Generated Variables

Generated variables passed to activated services.

| Variable | Default | Effect |
| --- | --- | --- |
| `SSH_MESH_JUMP_HOST` | unset | Direct-tcpip jump host from a matched SSH route. |
| `SSH_MESH_JUMP_PORT` | unset | Direct-tcpip jump port from a matched SSH route. |
| `SSH_MESH_JUMP_ORIGINATOR_IP` | unset | Originator IP for a direct-tcpip jump activation. |
| `SSH_MESH_JUMP_ORIGINATOR_PORT` | unset | Originator port for a direct-tcpip jump activation. |
| `SSH_MESH_ROUTE_USER` | unset | Compatibility alias for activation context user. |
| `SSH_MESH_ROUTE_COMMAND` | unset | Compatibility alias for activation-triggering command. |
| `SSH_MESH_ROUTE_CERTIFICATE_USER` | unset | Certificate principal/user from SSH activation context, when present. |
| `SSH_MESH_ROUTE_PEER_KEY_SHA` | unset | Authenticated peer key fingerprint from SSH activation context, when present. |
| `SSH_MESH_ROUTE_CLIENT_ID` | unset | Caller connection ID from SSH activation context, when present. |

## Reloading HTTPS certificates

After issuance or renewal, use the local admin JSONL `certs_reload` command
(legacy alias `certs/reload` is also accepted; see [ssh-mesh.proto](../../proto/ssh-mesh.proto)). It rereads known certificate paths without scanning
any directory. For a new domain, supply `certificates` with the explicit full
set of certificate paths to serve. A failed reload preserves the active set;
existing connections stay open. There is no periodic certificate scan and no
process restart is needed. The HTTPS listener remains available for explicit
first-certificate installation even if no certificate was present at startup.

## Shared configuration and per-host web authentication

Without overrides, ssh-mesh and meshkeys use `/home/ssh-mesh/etc` when it is
readable by the caller (including supplementary-group access), otherwise
`$HOME/etc`. Logs prefer writable `/home/ssh-mesh/logs`, otherwise `$HOME/logs`.
`SSH_BASEDIR`, `SSH_MESH_CONFIG`, mesh app-home overrides, `MESH_LOG_NAME`,
and `MESH_LOG_DIR` still take precedence. `env.sh` preserves the real HOME and
normal XDG directories; only build toolchains and caches remain under `target/`.

The ACME client and gateway share one default: `MESH_ACME_HOME`, readable
`/home/acme`, or `<ssh-mesh home>/acme`. `--home`/`acme_home` override it.
Moving an ACME home preserves its account, certificates, and HTTP-01 web root.

Exact HTTPS host overrides use `http_auth.hosts`; host matching ignores DNS
case, a trailing dot, and the request port. They do not affect other listeners.
A public web host forwards `/_m/stream` to its own upstream instead of exposing
the internal stream RPC. Gateway cookies are removed even on public forwards;
application Authorization headers remain intact.

```toml
[http_proxies]
"oc.h.i.webinf.info" = "127.0.0.1:49374"
"admin.h.i.webinf.info" = "127.0.0.1:7080"

[http_auth]
session_ttl_secs = 0

[http_auth.listeners]
https = "login"
admin = "none" # listener bound exclusively to 127.0.0.1; HTTPS enforces login

[http_auth.hosts]
"oc.h.i.webinf.info" = "none" # backend authenticates its own users
"admin.h.i.webinf.info" = "login"
```

The admin listener must remain loopback-only when using this configuration.
Unknown HTTPS hosts inherit the listener's login requirement. Generate the
admin login key with `meshkeys apikey admin`; it is the full ID:SECRET value.
