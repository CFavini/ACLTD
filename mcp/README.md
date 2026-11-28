# ACLTD reference MCP server

**Reference only, not production.** An MCP server over the reference adapter,
following [docs/MCP_ALIGNMENT.md](../docs/MCP_ALIGNMENT.md):

- Resources: read-only recovery state (status, checkpoint metadata, pinned facts, gaps).
- Prompts: safe resume and incident review.
- Tools: validate, checkpoint and restore, each only after a human approves a
  declared plan through MCP elicitation. `external_action_allowed` stays 0.

```bash
cd mcp
python -m acltd_mcp --ledger L --state-dir D --witness-db W --mission-id M --key-file K
```

This directory is not a Python package (no `__init__.py`), so it never shadows
the `mcp` SDK. Full description, approval flow and trust assumptions:
[docs/REFERENCE_ADAPTER.md](../docs/REFERENCE_ADAPTER.md).
