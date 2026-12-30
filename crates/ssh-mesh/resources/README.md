# ssh-mesh resources

`../../proto/ssh-mesh.proto` is the canonical contract for `ssh-mesh` and is
compiled to `schema.fval` for packaging, discovery, and MCP catalog extraction.
`mesh-mcp` extracts methods annotated with
`option (fval.method_options) = "{\"mcp\":true}";` from `schema.fval`.

Generated `tools.json` catalogs are no longer checked in or packaged
(`mesh.tools` is retired). Optional local `tools.json` files placed in a
resource directory may still be used by `mesh-mcp` or `ServiceRegistry` as a
file-based fallback or higher-priority overlay. Component catalogs for
`mesh-init` live beside those crates.
