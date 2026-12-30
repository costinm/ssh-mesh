# mesh-mcp

Optional Model Context Protocol adapter for mesh services.

Workers expose their ordinary mesh API described in `.proto` and compiled to
`schema.fval`. They do not need this crate or MCP-specific request types. A
gateway such as `ssh-mesh` or `mesh-init` opts into `mesh-mcp`, loads
`schema.fval` (filtering to methods annotated with
`option (fval.method_options) = "{\"mcp\":true}";` when present), and
translates MCP initialization, discovery, resources, and tool calls to the
worker's normal handlers or forwards them to another node. Optional local
`tools.json` files may still be used as a file-based fallback or override.
