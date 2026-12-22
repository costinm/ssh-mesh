# mesh CLI environment


| Variable | Default | Effect |
| --- | --- | --- |
| `MESH_DEST_FORMAT` | `auto` | Encoding override. `auto` uses FVal4 for a `.fval` seqpacket endpoint and JSON-RPC for other current RPC endpoints. Catalog presence does not select the transport or encoding. `fval`/`cbor` requires numeric tags; `mux` is a transport selector and is rejected here. |
| `MESH_SCHEMA_DIR` | `$HOME/var/schemas:/var/schemas` | Colon-separated schema cache root override. For logical service `S`, `mesh` resolves `<root>/S/<highest_version>/` (`api.cbor` preferred over `api.json`/`tools.json`). |
| `MESH_SERVICE_DIR` | unset | Common mesh service TOML file, or directory containing `<service>.toml`. A bare service name resolves its `[Mesh].Address` or standard mesh socket from this definition. |
| `MESH_SSH_COMMAND` | `/usr/bin/ssh` | Real OpenSSH binary used for an unresolved bare host. This avoids recursion when `mesh` is symlinked as `ssh`. |

`--rpc-format auto|fval|cbor|json-rpc|jsonl|text` overrides `MESH_DEST_FORMAT` for one call.

`--format json|raw|text|tsv` controls how RPC responses are printed: `json` (default) unwraps `result`/`data` and exits non-zero on RPC or `{ "success": false }` errors; `raw` prints the full reply envelope while still exiting non-zero on error; `text` and `tsv` render unwrapped responses for shell pipelines.

Use `local` as the host to invoke components on the current machine without repeating the service name:

```sh
mesh local help
mesh local mesh-init help
mesh local mesh-init stop example
mesh local mesh-init start demo -- --port 8080
mesh local discovery.nodes --active
```

When a schema is installed for the component, positional arguments bind to the schema's declared positional fields (or tag `1`, plus trailing `args` after `--`), boolean flags accept `--flag`, `--no-flag`, or `--flag true|false`, and `--gateway` (or `MESH_GATEWAY_SOCKET`) routes through the local `ssh-mesh` gateway UDS when no direct service socket exists.

Explicit UDS/TCP endpoints are RPC calls:

```sh
mesh unix:///run/mesh/example/mesh.sock example status
MESH_DEST_FORMAT=json-rpc mesh unix:///run/mesh/gateway.sock device listen
mesh https://gateway.example/rpc device status
```

An HTTP(S) address is the exact JSON-RPC endpoint. The HTTP stack negotiates
HTTP/1.1 or HTTP/2 normally; mesh-cli does not probe another encoding or replay
the request.

Configured local mesh endpoints under `/run/mesh` also have a namespace form:

```sh
mesh service1.example status
```

This resolves to `/run/mesh/example/service1.sock` and sends `example.status`.
The same rule applies to every runtime directory. Longer names such as
`service1.example.host.example` are reserved for remote
namespace routing and are not treated as local sockets.

`mesh FQDN help` is local discovery. It searches `MESH_SCHEMA_DIR` (if set),
otherwise `$HOME/var/schemas` then `/var/schemas`, resolving
`<root>/FQDN/<highest_version>/` (`api.cbor` preferred, or `api.json`/`tools.json`).
On cache miss, `mesh-schema get` consults `<root>/config.toml` to import from
passive package directories, discovery servers, or mapped Git repositories. `mesh`
does not connect to, activate, or query the service for `help`. `mesh FQDN help COMMAND`
prints the complete static descriptor for one command.

`mesh` is intentionally not an interactive text gateway. Use an explicit
command for typed tagged-CBOR RPC; use `dmesh-cli` for UART/device interaction
or a dedicated JSON/text gateway tool for manual debugging.

`mux:///path` or `-S /path` selects the native ControlMaster client. A bare
host retains normal SSH command and forwarding syntax.
