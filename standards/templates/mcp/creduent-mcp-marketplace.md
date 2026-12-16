# Creduent MCP Marketplace Verification Integration Guide

This template defines how MCP marketplaces (Official MCP Registry `server.json`, Smithery, Glama, PulseMCP, and IDE extensions) verify publisher identity and tool-schema integrity using Creduent.

---

## 1. `server.json` / `mcp.json` Extension Block (`x-creduent`)

Publishers attach an `x-creduent` metadata block to their MCP server listing:

```json
{
  "name": "io.github.acme/invoice-mcp",
  "version": "1.0.0",
  "x-creduent": {
    "agent_id": "creduent://acme.com/invoice-mcp",
    "domain": "acme.com",
    "well_known_url": "https://acme.com/.well-known/creduent.json",
    "badge_url": "https://creduent.idevsec.com/badge/acme.com/invoice-mcp.svg",
    "resolver_url": "https://creduent.idevsec.com/resolver?uri=creduent://acme.com/invoice-mcp",
    "tool_schema_hash": "sha256:..."
  }
}
```

---

## 2. Marketplace Verification Gate

Before displaying a **Verified Publisher** badge or allowing one-click install:

1. Fetch `https://<domain>/.well-known/creduent.json` (and `_creduent.<domain>` DNS TXT).
2. Verify the Ed25519 JCS signature (`verify()`).
3. Verify `manifest.agent_id === x-creduent.agent_id` and domain ownership.
4. If `observed_tools` are inspected at ingest time, verify `verify_tool_schema_pin(manifest, observed_tools)` to block tool-poisoning / rug-pull mutations.
5. Embed `badge_url` (`https://creduent.idevsec.com/badge/<namespace>/<agent>.svg`) directly in the marketplace UI.
