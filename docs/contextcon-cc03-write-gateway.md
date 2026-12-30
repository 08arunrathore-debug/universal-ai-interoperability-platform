# CC.03b — Candidate Meko MCP write gateway

This increment connects the CC.03a journal to the MCP SDK over literal loopback.
It does not enable writes in any application route or coding agent. No paid
service, external endpoint, or private knowledge export is introduced.

## Trusted composition

Supply `MekoSync(..., gateway_factory=lambda sync: MekoWriteGateway(sync, ...))`
using a dedicated public synthetic datapack, owner-only journal, existing
trusted native export/deletion/recovery approval callbacks, and these explicit
operator settings:

- `contract_approved=True` only after inspecting and verifying the installed
  Meko release's tool and response contract; default false.
- `token`: server-side bearer only; never log or store in the journal.
- `upload_prefix`: literal path prefix on the same loopback origin as MCP
  (e.g. `/upload/` for the fixture, not a default real Meko path).
- `conversation_id`: dedicated operator-pinned conversation.
- `timeout` 1–30 seconds, `polls` 1–5. No transport retries.

The existing scope flags must explicitly permit dispatch. The gateway binds the
conversation and upload destination prefix to the same journal. Never use a
general-purpose datapack or an untrusted caller's configuration. A separate HTTP
client sends the raw bytes without the MCP bearer, cookies, proxy or redirects.
Native payload and review are checked before even sending the upload tool's
3072-byte prefix and again immediately before the signed POST; deletion review
and holds are checked after tool discovery before deletion. These checks are
not an atomic distributed transaction with the provider.

## Flow

```mermaid
flowchart TD
  A[Native approved public promotion] --> B[Reviewed durable export claim]
  B --> C[MCP upload preparation]
  C --> D[Persist opaque key and digest]
  D --> E[Recheck review and send bounded local POST]
  E --> F[Poll scoped indexing receipt]
  F --> G[Recheck native promotion and activate mapping]
  F --> H[Uncertain: read-only reconciliation]
  G --> I[Quarantine]
  I --> J[Independent deletion review and hold check]
  J --> K[Scoped deletion acknowledgement]
  K --> L[Durable positive receipt or uncertain]
```

## Contract and limitations

The official [Meko MCP tool reference](https://docs.mekodata.ai/reference/mcp-server/)
describes upload preparation, presigned POST, document status and document deletion.
The tests exercise those tool names and arguments over the actual Python MCP SDK
against a local HTTP fixture, not the installed Meko server. The **candidate
receipt contract** requires upload response `document_key`, `datapack_id`,
`upload_url`, no ownership-ambiguous `already_uploaded`; status must attest
`document_key`, `datapack_id`, raw SHA-256 hex `content_hash`, `status`
and `document_id` when completed; deletion must positively attest exact
`datapack_id`, `document_id`, and boolean `deleted: true`. These additional
identity fields, names, digest encoding and same-origin upload destination are
not established as supported by a real installed release. An incompatible
provider fails closed; do not weaken the contract or allow cloud presigned URLs
to make a demo pass. Use verified provider evidence or a reviewed local adapter
if actual schemas differ.

The journal stores only opaque provider identifiers, payload hash and dispatch/
ack metadata; it never stores content, signed URLs or bearer. A missing or
ambiguous key, timeout, duplicate ownership, unknown status, failed receipt,
changed document identity or missing deletion acknowledgement never triggers a
blind retry. Reconciliation polls existing owned upload keys only if dispatch
was recorded; deletion reconciliation uses a durable positive acknowledgement,
not an undocumented "not found" response. If acknowledgement was lost before
it was persisted, authoritative operator reconciliation is still required.
Existing journal collision handling and native live retrieval gates remain.

## Reproduce

```sh
python -m unittest discover -s tests -p 'test_meko*.py' -v
python -m unittest discover -s tests -p test_contextcon_preflight.py -v
```

Fixtures cover SDK initialization/discovery, signed POST bytes and token
separation, restart and timeout reconciliation, digest/pack/identity mismatch,
unsafe URL and redirects, dedupe denial, approval withdrawal before prefix and
POST, retention/hold denial before delete, durable deletion acknowledgement,
missing deletion receipt and scope binding. No production provider interaction.

**Still open:** inspect and pin a real local Meko release, verify isolated
datapack authentication and response shapes, wire durable authoritative
review/audit and retention/hold decisions, execute live upload/restart/retrieval/
revocation/deletion acceptance, then demonstrate two real coding agents.
CC.03 remains partial. Do not claim eligibility, live synchronization, or
competition readiness based on fixture results.
