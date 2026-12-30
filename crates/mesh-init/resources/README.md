# mesh-init resources

`../../proto/mesh-init.proto` is the canonical contract for `mesh-init` and is
compiled to `schema.fval` for packaging, discovery, and MCP catalog extraction.
`mesh-mcp` extracts methods and fields annotated with `@mcp:` doc comments from `schema.fval`.

Generated `tools.json` catalogs are no longer checked in or packaged
(`mesh.tools` is retired). Optional local `tools.json` files placed in a
resource directory may still be used by `mesh-mcp` or `ServiceRegistry` as a
file-based fallback or higher-priority overlay.
