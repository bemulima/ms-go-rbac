# Disposable public MCP grant fixture

The standard owner CLI exposes four explicit disposable operator operations:
inspect-mcp-grant, grant-mcp-scope, remove-mcp-scope, restore-mcp-scope, all in
the rbac domain and all with --input=-. HTTP administrative mutations remain
closed. No arbitrary role, scope, permission, or subject assignment is accepted.

The exact existing student role and mcp.courses.read permission (empty
resource kind) must already be registered in the owner's catalog. The sole
mutable relation is their canonical default-resource role_permission. A
serializable transaction locks the named fixture, checks the exact role and
permission IDs and expected current boolean, mutates at most one relation,
reads back the new state, and commits. No catalog creation or default grants
are inferred. Never run on a canonical/shared RBAC database.

Require DEVCLI_MODE=disposable, matching DEVCLI_NAMESPACE (1..32 lowercase
alphanumeric/hyphen), private DEVCLI_TARGET_FILE, numeric loopback HTTPS
DEVCLI_GATEWAY_URL and DEVCLI_MCP_RBAC_DB_FILE. The latter is a private regular
JSON: schema verification-owner-db.v1, namespace, owner ms-go-rbac, host
127.0.0.1, port, database verification_<namespace with underscores>_rbac,
user <database>_operator, password. The actual DB identity and elevated role
attributes are checked. The supervisor must prove the isolated topology and
least privileges and hold the exclusive disposable runtime lease. No
migration or automatic credential discovery is performed.

Inspect accepts only {"scope":"courses:read"}. The receipt contains scope,
role_id, permission_id, before and present. Grant/remove require those exact
IDs, scope and expected_present (from the last observation); restore also
requires original_present (from the initial inspection). Preserve initial
receipt privately before mutation. After a lost response inspect the exact
owner and reconcile deliberately, never assume a failed command made no
change. Restore may remove or regrant depending on the initial state.

Four focused tests passed on extracted Go source (three usecase tests, one
DB admission test). Live PostgreSQL transaction, signed RBAC readback,
full CLI/owner compilation, required repository checks and independent
review remain NOT_RUN.
