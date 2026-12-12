# Disposable n8n round-trip acceptance (P2.13)

This operator-run harness prepares a private synthetic hub and a generated n8n
workflow. It tests the existing approved outbound connector and signed inbound
task endpoint together. It never executes a model task or connects to a cloud
workflow, and does not require paid credentials. Use an isolated, patched
self-hosted n8n instance on the same trusted Linux host, not an existing
business automation instance. Node versions in the template: Webhook 2.3
(n8n 3.5+), Code 2, Crypto 2 (credential-backed), HTTP Request 4.5,
Respond to Webhook 1.5. Actual import/runtime compatibility remains unverified.

## Prepare and configure

Create a canonical mode-0700 parent you own. In the locked Python environment:

```sh
python -m platform_core.n8n_acceptance prepare --directory /PRIVATE/n8n-test
python -m platform_core.n8n_acceptance serve --directory /PRIVATE/n8n-test
```

Use distinct loopback ports if needed: pass --hub-port and --n8n-port to
prepare. The hub listens on 127.0.0.1 only. Use an isolated same-host n8n
instance with matching port (default 5678); a container's loopback is not
the host's loopback. Configure n8n to bind locally and disable outbound
network other than the private hub; never expose this disposable profile.

The workspace contains a mode-0600 database, private.json and workflow.json.
Import workflow.json into n8n. It contains no secrets and is initially
inactive. Privately create and assign two credentials:

- Receive approved event (Webhook): Header Auth with name Authorization and
  value Bearer followed by a space and the header_token from private.json.
- Sign exact bytes (Crypto v2): Hmac Secret equal to the hmac_secret text
  from private.json (literal ASCII hex characters, **not decoded hex bytes**).

Do not paste secrets into workflow node parameters or GitHub. Do not export
decrypted credentials. Inspect the imported graph, confirm credentials are
required and no retries, redirects or other destinations are enabled; publish
only this synthetic workflow. Use the production webhook URL (not test URL).

The workflow validates a small event shape, creates a single raw JSON string,
signs timestamp + "." + raw with HMAC-SHA256, and posts that same raw string
to the fixed hub endpoint. The hub transaction is the durable deduplication
boundary. Acknowledgement is returned only for an approval-gated task;
this does not authorize unrelated business effects or demonstrate deduplication
of arbitrary n8n nodes. The workflow is intentionally not a general production
integration.

## One-shot acceptance

From another terminal run:

```sh
python -m platform_core.n8n_acceptance probe --directory /PRIVATE/n8n-test
```

The probe creates explicitly approved **synthetic** actions in the private DB
and verifies an initial successful delivery, identical event replay, rejection
of changed content and a different event with invalid Header Auth. It revokes
the bound service principal and verifies another event cannot create a task.
Only one task may remain, in approval with no result. Ambiguous negative
delivery outcomes are recorded as unknown, never automatically retried. Any
failure requires a fresh workspace; don't re-enable the revoked identity or
retry the same run. The probe does not claim the reason for a remote failure:
operator must separately inspect n8n status/execution evidence (expect hub
202 twice, 409 conflict, webhook authentication 401/403, hub 403 after revocation).

A passing result establishes persisted round-trip evidence, not n8n product
identity, real production deployment or exact remote rejection reasons.
Record actual installed n8n version, node versions, sanitized outcomes and
local probe report. Stop the workflow and hub; remove test credentials and
delete only the disposable workspace. The generated credentials are temporary
synthetic secrets and must not be reused in production.

The automated suite uses a test double for n8n's HTTP transport and the real
hub task/approval code. It does not run the imported graph in n8n. Production
credential rotation, TLS, rate limits, deployment isolation, live workflow
execution and arbitrary downstream effect deduplication remain outstanding.

References: [Webhook](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.webhook/),
[Crypto](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.crypto/),
[HTTP Request](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.httprequest/),
[Respond to Webhook](https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-base.respondtowebhook/).
