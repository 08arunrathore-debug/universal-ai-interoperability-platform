# Application activity verification

Register through the existing API or dashboard, then have the registered host
call the MCP tool application_check_in. For stdio pass application_id; for
Streamable HTTP pass project_id and application_id, with a valid access token
having base MCP scope and application.connect. The server fixes the transport
and principal; callers cannot supply an actor or timestamp.

The check-in writes activity metadata and a transactional application.check_in
audit event. The registering principal must have current project membership
(viewer or writer), satisfy project policy, and match the enabled registration
and transport. No tokens, IP addresses or user-agent strings are stored.
One observation row is retained per application; audit events accumulate.
Use ordinary request limits and retention before deployment.
Disable/re-enable clears the observation but retains audit records.

## Inventory response

Register, list and status API responses add last_seen_at (UTC or null),
evidence_type (trusted_local_principal or authenticated_mcp_principal, or null),
and connection_state:

- unverified: no current observation
- recent_activity: observed within the past five minutes at response time
- stale: older observation or timestamp in the future
- disabled: inventory disabled
- local_access_denied: observed owner lost membership, is suspended, or is denied by current project policy

Refresh the dashboard to recompute freshness. No background poll or network probe
is performed. A past HTTP observation does not prove that a token or its mapping
remains active or that the client is online. Future check-ins require fresh
authorization. Stdio trusts local startup configuration. Any holder of the same
authorized principal's credentials can check in for its matching registration.
Client kind remains self-declared, not cryptographic host attestation. This does
not confer access or meet the independent AI product acceptance criterion.

Tests cover owner and tenant isolation, transport mismatch, scope denial,
observation expiry and clock rollback, revocation, disable/reset, audit rollback,
and SDK calls over stdio and in-process HTTP. Deployment limitations remain.
