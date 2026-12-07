# HELP-74 external scope mapping

The existing Auth-signed Student scope-decision path checks exact default-scope permissions `mcp.help.read` and `mcp.help.search` for the corresponding OAuth scopes. Migration 019 registers definitions only; no role or principal receives them automatically. The source change is not runtime authorization. Auth request ceiling and MCP catalog flags remain default-off. No Mentor scope or write capability is added. NOT_RUN.
