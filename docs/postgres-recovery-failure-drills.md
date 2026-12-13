# PostgreSQL disaster-recovery failure drills

These tests exercise the v2 fence-aware archive and held recovery release
without touching any production system. The real database drill is part of
the existing disposable, pinned PostgreSQL CI container. It creates only
fixed CI database names and uses the existing native archive clients.

## Automated failure matrix

| Injection | Required outcome |
| --- | --- |
| Wrong key, modified ciphertext, truncated archive | No hold installation or archive client invocation |
| Dump failure or changed source manifest | No encrypted archive publication |
| Failed hold installation | No restore invocation |
| Restore client commits but reports failure | Durable offline hold remains; no success result or retry |
| ACL reconciliation or post-restore verification fails | No success result; no automatic release |
| Disabled historical guard trigger | Release rejected before changing restored data |
| Unexpected nonowner schema grant | Release rejected before changing restored data |
| Failure after DROP SCHEMA hold, before transaction commit | Hold, receipt, project fences, policies and membership changes roll back |
| Retrying release after a consumed audit sequence value | Original fence manifest mismatch; release refused |

The fast archive tests use actual encryption/authentication and temporary
private files with mocked database/client boundaries. The native drill
uses two new disposable targets: `uai_ci_interrupted_restore` and
`uai_ci_failed_release`. It performs real pg_restore and transaction
rollback; the reported interruption and precommit exception are injected.
It verifies no runtime CONNECT grant, the hold's continued existence,
runtime grant rejection, preservation of the original release receipt and
project data, and continued protection of the original historical scope.

The existing successful native recovery roundtrip is retained as a control.
No new workflow or test skip condition is introduced.

## Operator failure response

1. Stop and keep the affected target isolated. Preserve the encrypted archive
   and the independent external evidence.
2. Record whether the failure happened before the restore client ran, after
   an unknown archive outcome, before release commit, or after release commit
   during verification. Never infer success from the absence of an exception
   in a separate tool or from a prior release receipt.
3. Inspect the durable hold, database connection privileges, schema and ACLs,
   release receipt, historical scope inventory, triggers and sequence state
   with trusted offline operator access.
4. Do not remove the hold, reset the audit sequence, re-enable historical
   work, or automatically retry. If the target cannot be authenticated,
   preserve it for investigation and restore the original authenticated
   archive into a new independently isolated target.
5. Require a new independent review of actual host fencing, external effect
   reconciliation and identity/credential rotation before any new-scope
   provisioning.

A rollback does not undo PostgreSQL sequence consumption. The native test
explicitly verifies this distinction and verifies that retrying against the
original manifest fails. A postcommit verification failure may mean a release
already committed; maintain external isolation and inspect offline. The
tests do not model a machine power loss or a true production network outage.

## Remaining operational acceptance

Record real drill duration, recovery point, environment, source/archive
identity, external effect evidence, reviewer and disposition. These tests
do not establish a production RTO/RPO or demonstrate live host fencing,
real credential rotation, restore-site capacity, operator availability,
cross-region retention or actual production failover. Conduct independent
end-to-end operational exercises before claiming those capabilities.
