# Native v19 task runtime activation

The native human approval and workload task service launchers accept the
optional integer `schema_version: 19` in their private operator configuration.
Omitting the field selects v18. Other service launchers do not accept this
configuration field. No public request may select the accounting version.

Before enabling the task listeners, the operator must fence existing writers,
migrate an isolated database using the explicit v19 migration path, and verify
the exact reviewed ledger and relation inventory. Configure the distinct
intent, execution, attempt and dispatch roles with
`profile.configure(execute=True, schema_version=19)` and explicitly provision
CONNECT through the database operator. Run `NativeDeployment(...,
schema_version=19).verify_owner(owner)` separately using the trusted owner
connection. The launcher retains only runtime credentials, requires verified
PostgreSQL TLS and independently checks the matching privilege inventory on
startup and subsequent readiness probes. The native API consistently selects
v19 accounting for consent and dispatch; v18 remains the default.

The v19 grant, owner and runtime paths reject offline holds and recovery
fences. Owner checks also reject quarantined history. A recovered v19 target
is not authorized for runtime grants by this change. Its later activation
requires a separate reviewed recovery promotion contract. Other native
service configurations remain v18; do not migrate a shared database under
running v18 listeners. Operator provisioning of models and execution budgets
supports explicit schema_version=19 on a non-recovered target.

The required PostgreSQL TLS rehearsal uses the disposable v19 database
after the preceding recovery tests. It configures actual restricted role
grants, verifies owner and runtime startup checks, exercises the human/workload
ASGI task lifecycle and validates the persisted provider token usage. It checks
legacy v18 refusal, grant removal causing a latched readiness failure and
offline recovery hold rejection. CONNECT is revoked at the end. The HTTP
test uses a trusted synthetic local provider and workload peer adapter, not
a production endpoint or deployed external identity provider.

No production listener has been started and no live database was migrated.
Model-level reporting, remaining native service compatibility and recovery
promotion remain separate work. Provider-reported usage is not a billing
reconciliation.
