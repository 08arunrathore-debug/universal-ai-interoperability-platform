# Initial GitHub and n8n connectors

Connector handlers run through [payload-bound approved actions](phase2-approved-actions.md). Bind each instance to one explicit `(tenant_id, project_id, kind)` tuple. Destinations, repositories and credentials come only from trusted startup configuration, never model output or HTTP payloads. Tokens remain in worker memory; they are not stored in action rows or audit events. No connector inherits proxy settings, follows redirects or automatically retries a request. Responses are bounded to 1 MiB, individual calls to 20 seconds, and the action to 90 seconds. Any failed/ambiguous effect becomes unknown for operator investigation before any new submission.

## GitHub

`GitHubConnector("owner/repository", token)` implements these approved payloads:

```json
{"operation":"create_issue","title":"Reviewed title","body":"Reviewed content"}
```

```json
{"operation":"create_draft_pr","title":"Reviewed title","body":"Reviewed content","head":"existing-feature-branch","base":"main"}
```

The handler uses the documented [issue](https://docs.github.com/en/rest/issues/issues#create-an-issue) and [pull-request](https://docs.github.com/en/rest/pulls/pulls#create-a-pull-request) REST endpoints, with API version 2026-03-10. Supply a least-privilege installation/fine-grained token for that repository. A PR is always draft with maintainer changes disabled. The connector does not push branches, execute repository code, approve or merge PRs. Head/base are branch names; approval does not freeze external branch contents, so a reviewer must verify the actual head commit before publishing/merging. Returned URLs are derived from the configured repository and response number rather than arbitrary remote URLs.

A real approved-action connector call created draft PR #34 in this repository on 2026-12-04. The operator explicitly supplied the development credential in memory for the already-authorized PR task; the isolated proof database was removed. The normal review/CI/merge flow then handled the PR. This proves the real GitHub endpoint and draft-PR path, not a deployed product credential service. Development credentials are not automatically provisioned as product credentials. Fixtures verify exact destinations, payloads, credential headers, draft policy, bounded failures and no credential persistence.

## Outbound n8n

`N8nConnector("https://n8n.example/webhook/fixed-production-path", token)` accepts:

```json
{"event_id":"business-event-123","data":{"message":"Reviewed workflow input"}}
```

Configure a published [n8n Webhook node](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.webhook/) for POST with Header Auth matching `Authorization: Bearer <token>`. Use its production `/webhook/` URL; test URLs are intentionally excluded. Literal loopback HTTP is allowed for development.

The workflow must durably deduplicate `event_id`/`Idempotency-Key`, perform its own internal approval rules for downstream effects, and return `{"accepted":true,"event_id":"business-event-123"}` only after durable acceptance. A response acknowledges acceptance, not completion of all downstream business effects. The platform does not infer remote success from arbitrary HTTP 200 output. A lost acknowledgement leaves the action unknown; inspect n8n execution history before sending another action.

## Inbound n8n

`create_n8n_inbound_app(tasks, service_principal, project_id=..., agent_id=..., capabilities=[...], signing_key=...)` exposes `POST /n8n/events`. The operator binds a dedicated current project writer and local agent. Use a distinct random 32–128-byte signing key per binding; keep it in private operator/n8n credential storage and restart/reconfigure for rotation. Serve behind HTTPS and canonical Host controls.

Body:

```json
{"event_id":"business-event-123","objective":"Prepare a support response"}
```

Headers:

- `X-UAIP-Timestamp`: current Unix seconds as 10 ASCII digits, within five minutes.
- `X-UAIP-Signature`: lowercase hex HMAC-SHA256 over `timestamp + "." + exact_raw_body`, using the binding's key.

Sign the exact bytes sent by n8n's HTTP Request node. The endpoint verifies authentication before parsing JSON, rejects duplicate fields and bodies over 64 KiB, and fixes identity/project/agent/capabilities from trusted configuration. It cannot accept credentials, tenant IDs, destinations or arbitrary capabilities in the body. Current membership and model/agent enablement are checked during task submission. Replayed identical event IDs return the same durable task; changed content returns 409. Accepted tasks still require approval and are not automatically executed. Revoking the service principal's membership denies subsequent submissions.

## Verification

Seven fixture integration tests cover signed inbound requests, replay/idempotency, expiry, key mismatch, current revocation, approved GitHub effects, outbound n8n acknowledgement, fixed destinations, redirect rejection and unknown/no-retry outcomes. A combined business workflow exercises signed inbound event → approved planner task → reviewed issue payload → approved GitHub fixture effect with durable audits. Model/GitHub/n8n responses in this scenario are explicitly test doubles. Real n8n deployment, worker credential rotation, downstream deduplication and live product integration remain unverified under the owner's no-subscription/key waiver.

## Disposable round-trip acceptance

See the [n8n round-trip harness](phase2-n8n-acceptance.md) for a generated local workflow, private test credentials and one-shot durable exchange verification. Fixture coverage is not a live n8n result.
