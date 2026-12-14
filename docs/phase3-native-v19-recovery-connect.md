# Native v19 recovered runtime connection activation

This second promotion stage requires a trusted ActivationPolicy binding the
original signed PromotionPolicy, prepared approval digest and distinct new
challenge. The same two independently trusted Ed25519 keys must sign the
activation-specific canonical payload within the bounded authorization window.
Preparation signatures cannot authorize CONNECT. The operator must still
independently verify external recovery evidence and fence old hosts.

The explicit offline operation activate_runtime_connections verifies the
authenticated post-release manifest, prepared receipt, exact TLS endpoint,
owner-only CONNECT, absence of other sessions, historical fences and reviewed
object grants. It commits the exact direct CONNECT grants and owner-controlled
activation receipt together, with a separate postcommit verification.
Unknown outcomes require external fencing and investigation, not retries.

The activation namespace exposes only a fixed boolean SECURITY DEFINER
function to the approved roles. Receipt tables remain owner-only. Runtime
callers cannot choose session identity; the function binds the requested
profile and configured digest to session_user and the database, prepared
receipt and release receipt. Owner preflight checks the durable receipt,
sidecar inventory and ACL, historical scope restrictions and exact direct
CONNECT inventory. Actual runtime transactions verify the exact function and
historical guard definitions, ALWAYS trigger inventory and session identity.
Normal v18/v19 startup continues to reject unauthorized recovered targets.

For an explicitly promoted target, private listener configuration must
specify schema_version 19 and recovery_activation equal to the returned
activation digest. The digest is an identifier, not a secret. The fixed
listener role inventory remains unchanged. The operator must independently
run owner preflight before starting any listener. Readiness failures latch
closed until controlled restart. No historical project is reopened. Fresh
scopes require separate authorized provisioning; raw database roles are
trusted service credentials, not end-user access boundaries.

The required disposable TLS rehearsal exercises separate signatures,
rollback after CONNECT grant, repeated activation refusal, exact role
connections, fresh context publication and read, historical project
authorization and trigger denial, and readiness failure after removing
function EXECUTE. Fixture CONNECT is revoked afterward. No actual
production service is started or provider invoked.

Promotion-aware backup/re-quarantine and complete fresh-project task,
knowledge, administration and browser acceptance remain pending. Existing
archive format still rejects prepared/promoted databases rather than
silently omitting the promotion receipt. Owner-only provisioning methods
that explicitly reject recovered v19 remain separately gated. Do not use
this change as production disaster-recovery acceptance; externally
coordinate old-host fencing, secure credential rotation and operational
recovery evidence.
