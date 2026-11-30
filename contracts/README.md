# Phase 0 message contracts

These JSON Schema 2020-12 documents define the initial wire shapes proposed in the [reference architecture](../docs/unified_ai_platform_architecture.md#24-universal-context-and-agent-communication-layer). They are a starting point, not a deployed protocol or a security boundary. Consumers should validate formats as well as schema constraints, and reject unknown fields. A first context revision uses `previous_version: null`; later revisions reference an earlier version. Services must enforce revision ordering and concurrency separately.

Tenant, project, user and agent identities, provenance, classifications, capabilities, status, budgets and grant references must be assigned or checked by trusted services. A valid packet does not authenticate its sender or authorize access. Never put bearer tokens or credentials into these contracts. The service must independently verify grants, ownership, revocation, content hashes, lifecycle transitions and applicable policy. Classification, visibility and trust vocabularies remain open pending a policy decision; unrecognized values must not imply access.

Install the development dependencies with `python3 -m pip install -r requirements-dev.txt`, then run `python3 -m unittest discover -s tests`. The format extras are required for date-time validation.
