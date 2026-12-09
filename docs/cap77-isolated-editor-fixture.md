# CAP-77 isolated Help editor fixture (source candidate)

Migration 021 defines help.capability.manage and intentionally assigns no role.
The Help access projection reads role_permission, so the task-local command
below adds exactly this editorial permission to the Admin role in a disposable
RBAC database **only if the selected existing synthetic Admin is the sole
Admin principal**. It cannot change a principal role, issue Auth credentials,
grant arbitrary permissions, target a canonical lw_rbac DB, or be reached over
HTTP/NATS. It does not change the existing operator-bootstrap command.

Prerequisites: local operator approval, one fresh disposable PostgreSQL/NATS
project; RBAC DB named lw_help_test_<run_id>_rbac (same run_id as Verification);
migration 021 applied explicitly; exact non-superuser owner credential over
loopback; a real Auth-registered synthetic Admin already provisioned using an
authorized RBAC owner path, and separate Student identities. Verify the Auth
subject before invocation using the normal Auth verify endpoint. No actual
canonical role grant is approved here. The database name/env guards are
misconfiguration protection, not remote authentication; the operator must
attest isolation and protect credentials.

```sh
# DB_DSN is supplied privately; never print it.
APP_ENV=local-operator RBAC_CAP77_FIXTURE=enabled \
RBAC_CAP77_FIXTURE_APPROVAL=DISPOSABLE_ONLY HELP74_ISOLATED_RUN=<run_id> \
go run ./cmd/ms-rbac-cap77-fixture \
  --run-id <run_id> --database lw_help_test_<run_id>_rbac \
  --database-user <non-superuser-owner> --principal-id <verified-admin-uuid> \
  --operator <local-operator>
```

Record JSON stdout (role, permission, selected subject, DB, operator and
inserted flag). A repeat with the same current binding returns inserted=false;
wrong subject, additional Admin, noncanonical role binding, foreign permission
assignments or mismatched database identity fail closed. No durable new audit
table is added; retain stdout and RBAC owner readback in local evidence. This
is a role-level grant in a disposable DB, not a single-principal ACL; do not
create additional Admins during the fixture. Verify Admin has exactly the new
permission and Students do not using actual Help access. Migration 021 down
refuses assigned permissions; preserve the disposable evidence or tear down
only by the approved test lifecycle. Canonical permissions are unchanged.
If the separately authorized synthetic Admin cannot be provisioned, report
BLOCKED; this command must not be used to manufacture an Admin.

Source tests: go test ./cmd/ms-rbac-cap77-fixture; live fixture acceptance
requires separate owner-approved execution. All new code and tests NOT_RUN.

## Optional real-owner integration test

On a separately approved fresh fixture (not a previously granted editor),
provide RBAC_CAP77_FIXTURE_TEST_DSN privately, RBAC_CAP77_FIXTURE_TEST_APPROVAL=DISPOSABLE_ONLY,
HELP74_ISOLATED_RUN, RBAC_CAP77_FIXTURE_TEST_USER,
RBAC_CAP77_FIXTURE_TEST_ADMIN and RBAC_CAP77_FIXTURE_TEST_STUDENT. The last two
are distinct already verified Auth identities provisioned by existing owner
paths. Then run:

```sh
go test ./cmd/ms-rbac-cap77-fixture -run '^TestCAP77FixtureSQLGrantAndReadback$' -count=1 -v
```

This invokes the actual operator command and reads the real RBAC owner
projection before/after, rejects a Student subject, asserts exactly one new
Admin permission and unchanged Student permissions, and checks idempotent
repeat. The test deliberately retains the disposable grant. Without opt-in it
skips; that is not real DB acceptance.
