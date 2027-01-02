# CC.03v — Native PostgreSQL Meko write gateway (candidate)

The optional trusted worker gateway connects CC.03t/u authorization and
durable intent reservations to the existing bounded MCP transport. It requires
explicit approval, a scoped write-contract pin (including the trusted
conversation), a server-side token, an approved isolated datapack and a literal
loopback endpoint/upload prefix. Nothing is mounted by default. Existing SQLite
gateway behavior is retained; only the wire helpers are shared.

## Dispatch and recovery sequence

1. An authorized worker acquires the existing independently reviewed claim.
2. The native gateway reserves exactly one effect in PostgreSQL. A denial
   or duplicate reservation stops before any MCP handshake.
3. The pinned session verifies the complete tool inventory. Immediately before
   upload initialization (which includes a bounded payload prefix), the signed
   upload POST, every bounded status poll, or deletion, the gateway rechecks the
   exact native candidate, current claim, grant, review, retention and datapack.
   The POST uses a separate client, no bearer, redirects or environment proxy.
4. The gateway accepts only the candidate response shape matching pack,
   document/key and payload digest (explicit positive deletion for delete).
   Dedupe ownership, mismatched identity, malformed responses and missing
   positive evidence are denied. No automatic mutation retries or remote
   reconciliation are implemented.
5. Even a positive wire observation moves the claim to uncertainty. It is
   returned only to the trusted worker, not activated as a mapping or accepted
   as a deletion tombstone. Independent outcome/fence evidence and existing
   human-approved recovery/reconciliation remain mandatory. A cancelled or
   failed attempt is also fenced. If the state transition cannot commit, the
   original claim and durable reservation continue blocking redispatch; the
   caller must inspect and recover, never retry. No transaction spans I/O.

The gateway deliberately does not persist signed URLs, raw tokens, provider
keys, payloads or responses. If a process crashes before returning the
observation, an independent observer must locate the exact outcome; otherwise
the operation stays blocked.

## Verification and limits

Offline HTTP fixtures run the actual MCP SDK with the native SQL-shaped
journal; they check success/uncertainty, wrong principal/claim, replay,
schema drift, revocation between upload preparation and POST, timeout,
status identity, deletion hold, failed fence write, cancellation and explicit
configuration. The dedicated TLS PostgreSQL CI rehearsal also exercises a
mock-transport deletion followed by independent reviewed reconciliation.
No live provider access, externally enforced fencing, actual provider
semantic acceptance, production grants, supported deployment or live
two-agent evidence is claimed. A live provider contract and independently
verified outcome/fence service remain required before deployment.
