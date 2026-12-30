# MCP server

An MCP plugin for [Falco](https://github.com/rb81/falco): discover and call
tools on a remote MCP server over Streamable HTTP. It installs from Falco's
official plugin store (Settings > Plugins); it also ships inside the Falco
binary as a bundled plugin.

## Settings

- `server_url` — the server's Streamable HTTP endpoint.
- `api_key` — optional key, stored encrypted and never shown again.
- `mcp_headers` — custom headers the server requires.

## Known limits

- Tool calls go to the configured server, which sees their arguments.
  Connect only to servers you trust; each tool's risk class is shown before
  it runs.

## Tests

The behavior tests live in `tests/` and run through the repository's
`tests/run.sh` against a pinned falco checkout: the plugin runs in Falco's
real plugin runtime against a fake Streamable HTTP server, checking the
modern protocol, content bounding, the legacy session fallback and the
error mapping.
