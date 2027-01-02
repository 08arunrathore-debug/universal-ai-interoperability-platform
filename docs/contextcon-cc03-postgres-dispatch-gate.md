# CC.03t: native PostgreSQL pre-dispatch authorization

The PostgreSQL journal previously issued a durable worker claim but did not
provide the exact reviewed bytes needed by a future gateway. The opt-in
`PostgresMekoDispatchGate` closes that native authorization gap without
installing a gateway, issuing a claim, or making a network request.

- Construct only with a trusted, dispatch-enabled native journal and, for
  deletion, the deletion service using that exact journal instance.
- `prepare_export(principal, operation, claim)` checks the assigned service
  principal, exact active claim, exclusive datapack reservation, absence of
  other fenced operations and current independent export review. Within one
  read-only native transaction it reconstructs the approved public promotion
  envelope and checks operation, content, promotion and payload digests.
- `recheck_export(principal, claim, candidate)` repeats all checks and compares
  the complete immutable candidate, including bytes, with a fresh snapshot.
  The future gateway must do this immediately before each outbound effect;
  no caller/model-provided payload can substitute for those bytes.
- `prepare_delete` checks the exact active deletion claim, independent
  deletion review, current authority pins, explicit unheld retention revision,
  exclusive datapack reservation and exact provider document identity.
  `recheck_delete` repeats all checks against the complete candidate.
- No raw claim is persisted, no provider document or payload is included in
  candidate representations, and no new HTTP/MCP route, write transaction,
  migration, grant or provider request is introduced. Trusted gateway code
  must not log, serialize or expose these in-process objects.

A candidate is not a transferable or single-use authorization token. A positive
recheck proves native state at the transaction snapshot, not that no revocation
can race a subsequent remote side effect. The future gateway still needs
external worker fencing, dispatch idempotency, independent provider receipt
provenance, pinned installed-provider semantic verification, and a policy for
ambiguous outcomes. The current local SQLite gateway is not silently wired to
the PostgreSQL journal. No actual provider, production or two-agent acceptance
is claimed. New SQL-shaped tests cover scope/claim mismatch, altered candidates,
lost reservation, review revocation, grant reissue and retention changes;
the existing disposable TLS PostgreSQL CI rehearsal also exercises the gate
with its restricted journal role and synthetic receipts.
