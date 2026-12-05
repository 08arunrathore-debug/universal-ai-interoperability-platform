# Phase 3 signed descriptor provenance

Install `requirements-provenance.txt` to enable Ed25519 verification. Enforcement is an explicit trusted composition option: supply `provenance=registry` to `AgentRegistry`, and wrap action handlers with `AttestedHandler`. A registry without this option retains existing behavior. The default demo/enterprise entry points do not automatically require signed descriptors.

`ProvenanceRegistry(store, trusted_keys)` accepts a bounded map of operator-approved key IDs to raw 32-byte Ed25519 public keys. Private signing keys are never accepted by the registry or stored in SQLite. Keep signing keys outside the application worker; establish trusted public keys through a separate operator-controlled process.

Admission takes a JSON-compatible envelope with exactly `statement` and base64 `signature`. Sign `canonical(statement)` with Ed25519. A statement has these exact fields:

```json
{
  "schema": "uaip.provenance.v1",
  "tenant_id": "tenant", "project_id": "project", "kind": "agent",
  "subject_id": "planner", "key_id": "release-key",
  "descriptor_hash": "<64 lowercase hexadecimal characters>",
  "artifact_digest": "<64 lowercase hexadecimal characters>",
  "source": "https://example.org/releases/immutable-source-reference",
  "issued_at": 1796428800, "expires_at": 1796515200
}
```

Replace example timestamps and placeholders with actual release metadata. Validity is at most 30 days and is checked both at admission and use. The source and artifact digest are signed signer assertions; the verifier does not fetch the source or independently establish that an artifact was built from it.

Use `agent_descriptor(entry, target)` and `descriptor_hash(descriptor)` to construct an agent statement. The descriptor binds sorted capabilities, model name, pinned model digest and maximum tokens. Agent resolution checks the current descriptor, signature, scope, expiry and live key revocation at task admission, approval, claim and completion. Revocation during inference discards the late task result.

For a tool, construct `tool_descriptor(handler, configuration)` and sign its hash with `kind="tool"`. Wrap it as `AttestedHandler(registry, tenant, project, subject, handler, configuration_reader)`. The reader is a trusted callable returning current non-secret routing/options; include all security-relevant configuration in it. Each validation and execution rehashes the Python module and reads current configuration. Credentials must be excluded. Bind this wrapper into `ApprovedActions` as the usual project-bound handler. The wrapper preserves broker `execute_authorized` context.

Trusted `registry.admit(envelope)` writes signed statements and a metadata audit atomically. Identical admission is idempotent; a replacement must have a newer signed issue time. `registry.revoke_key(key_id)` permanently revokes that key ID and audits affected descriptors. Use a new key ID when rotating. No public admission/signing/key-revocation endpoint is provided.

Local tests cover signatures and tampering, unknown keys, wrong tenant, expiry at use, changed model/configuration, renewal rollback, atomic audit failure, approved action execution and revocation during inference.

P3.09 remains partial. This does not establish a complete dependency/import graph, protect an already compromised Python process, provide transparency logs/SLSA attestations, or revoke an irreversible remote effect after it starts. Operators must correctly bind live configuration and enable the registry in each worker. External provenance issuers, production key management and independent acceptance remain outstanding.
