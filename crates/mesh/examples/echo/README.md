# Minimal echo service

This example is a small native-fval (`fval2`) service that still uses the shared
mesh features. Its application request and response encode directly with
`fval::wire` and contain no Serde or JSON code:

- socket activation through `MeshListener`;
- framing and request correlation through `serve_cbor_session`;
- named component/method dispatch with the request field tag declared by the
  handler and documented in [`proto/echo.proto`](../../../../proto/echo.proto);
- `mesh.initialize`, lifecycle, and trace methods installed by
  `ServiceRegistry`;
- the standard reloadable trace subscriber through `local_trace::init`.

The application-specific code is the `fval` request/response definition and
the `echo.echo` method check.

For the corresponding Serde and newline-delimited JSON-RPC implementation,
see [`echo_json`](../echo_json).

Build and install it with:

```sh
source env.sh
cargo build --release -p mesh --example echo
install -Dm755 target/x86_64-unknown-linux-musl/release/examples/echo \
  /home/echo/bin/mesh-echo
```

Install [`echo.toml`](echo.toml) as `echo.toml` in mesh-init's configuration
directory and start or reload mesh-init. The omitted `Service.Type` is
intentional: the process is not started at boot. The otherwise empty `[Socket]`
uses the standard `/run/mesh/echo/mesh.sock`; mesh-init binds it, starts the
worker on the first connection, and passes the listener using `LISTEN_FDS`
beginning at fd 3. It finds `mesh-echo` through the service PATH, which begins with
`/home/echo/bin` and `/home/echo/.nix-profile/bin`, and runs it with
`/home/echo` as HOME and its default working directory.

`schema.fval` is the canonical external discovery artifact for `mesh-cli`,
`mesh-mcp`, and gateways (generated `tools.json` files are no longer checked in
or packaged). Callers may still place an optional local `tools.json` file in a
resource directory as a fallback or override:

```sh
source env.sh
fval-gen --proto proto/echo.proto \
  --out-schema-dir crates/mesh/examples/echo \
  --out-schema-stem echo
```
