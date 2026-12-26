# Native isolated coding actions (partial)

`PostgresCodingActions` connects the existing offline, digest-pinned Docker
coding runtime to the native version-16 PostgreSQL action journal. No migration
or change to connector handlers is required. Use the existing verified
ExternalActionRuntimeRole, not the database owner. This is a **trusted Python
composition interface**, not a new HTTP listener or a general-purpose command
endpoint.

Configure separate review and execution compositions with an identical
operator-approved inventory of tenant/project scopes and immutable images:

```python
from platform_core.postgres_coding_actions import PostgresCodingActions

images = {("tenant", "project"): approved_image_digest}
review = PostgresCodingActions(review_database, images)
worker = PostgresCodingActions(worker_database, images, execution_enabled=True)
```

The example assumes separately provisioned, verified runtime database
connections and authenticated principals. Keep review hosts without Docker
socket access. The execution host needs the existing trusted local Docker
engine and a separately acquired immutable image. The constructor and review
path do not access Docker. The image, fixed Docker binary, network policy,
timeout ceiling and source hashes of the adapter, runtime and worker helper
are included in the handler's configuration digest. The review preview
displays the exact payload, destination/image, digest and assigned worker.
Both processes must use identical installed sources. Missing or changed
source/configuration prevents a new claim or result commit; obtain a new
approval after controlled replacement. These hashes are not signed
provenance, image signatures, dependency attestation or protection against
compromised host processes.

Use the native action lifecycle: submit kind `coding.run`, preview as the
independent human reviewer, decide against the exact approval binding, and
run only as the assigned separate service principal. Review-only composition
cannot claim or execute. Only explicitly configured project bindings can
submit; connector actions cannot be read or managed through this service.
Existing policy, DLP, document labels, bounded canonical JSON, transaction
audit, approval expiry, single-use claim, terminal trust and reconciliation
checks apply. No model output triggers execution automatically.

The exact payload is `files`, `argv`, `stdin`, `timeout_seconds`. Native
coding jobs are limited to 15 seconds of command/runtime work, within the
existing 30-second callback / 60-second claim ceiling; slow startup or
cleanup can still exhaust these limits. Request and result canonical JSON
each have the journal's 64 KiB limit. Larger output, runtime failure,
cancellation, late authorization loss, or uncertain cleanup leaves the
claim unresolved for authorized expiry quarantine; no automatic replay.
Results, including generated files and nonzero exit codes, are untrusted
data, not automatically applied patches or published artifacts. The runtime
never pulls images or falls back to host execution. No paid APIs, connector
credentials or network are exposed to the coding container.

## Verification and outstanding gates

```sh
PYTHONPATH=.:tests python -m unittest test_postgres_coding_actions test_postgres_approved_actions
```

The native regression suite uses the SQL-shaped fixture, a mocked runtime
and real native lifecycle code. It tests independent review, separation of
worker mode, request shape, cross-kind isolation, DLP, drift, revocation,
output cap and unknown recovery. The existing opt-in Docker acceptance suite
adds a native approval-to-real-container scenario using the SQL fixture,
including generated-file output, no preapproval execution, single claim and
cleanup. The hosted Docker gate must pass before claiming real container
acceptance for this integration. The fixture is not a real PostgreSQL
concurrency or grants test. Native authenticated transport, supervised
separate service deployment, signed tool/agent admission, dedicated worker
hosts, distributed scheduling/recovery and live identity acceptance remain
outstanding. No production service is activated.
