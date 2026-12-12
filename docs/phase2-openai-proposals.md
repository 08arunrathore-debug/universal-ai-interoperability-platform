# Approved OpenAI coding-proposal worker (P2.10 supporting path)

The new worker provides an opt-in, credential-brokered OpenAI Responses API
path for approved text/code proposals. It does not run Codex CLI or app-server,
does not start a model turn in a ChatGPT/Codex account, and does not grant the
existing network-disabled CLI sandbox cloud access. It is a trusted in-process
HTTP adapter rather than an independently authenticated provider workload.

## Trusted operator wiring

Configure an available Responses-compatible coding model **explicitly**; use a
pinned model ID where supported. The response must return that same ID; aliases
that resolve to a different ID fail closed. No default model, paid fallback,
credential discovery or automatic provider requests are configured. A separate
API credential and API billing may be required; a ChatGPT subscription is not
used as an API credential.

```python
from platform_core.approved_actions import ApprovedActions
from platform_core.openai_proposal_worker import ACTION_KIND, ProposalTarget, proposal_handler

# store and broker are existing trusted operator-configured objects.
# One-time operator provisioning; this reference is not a secret:
broker.provision("tenant", "project", "coding-provider", ACTION_KIND,
                 "vault", "uaip/project/openai")
target = ProposalTarget(operator_selected_model_id, max_output_tokens=512)
handler = proposal_handler(broker, "coding-provider", target)
actions = ApprovedActions(store, {("tenant", "project", ACTION_KIND): handler})
# Pass actions to the existing API factory using its actions= parameter.
```

Submit an action with kind openai.coding.proposal and exactly model,
max_output_tokens, objective, context. The model ID and output ceiling are
included in the approved payload and checked against the trusted target before
submission and before execution. The objective is bounded at 8 KiB, context
at 16 KiB and output tokens at 128–4096 (further restricted by operator target).
There is no tools/endpoint/API key input. Inspect the payload before approving:
its objective and context will be sent to OpenAI when the action runs.

The existing lifecycle requires approval before the broker can acquire
credentials, rechecks membership and binding revision, atomically claims the
action and persists only a bounded untrusted proposal, response identifier and
token usage. The key is delivered to a trusted HTTP adapter, not to a model or
shell. Egress is fixed to https://api.openai.com/v1/responses, verified TLS and
validated DNS/IP, no proxies or redirects, no retries, 65-second total deadline,
1 MiB response cap. The request sets store=false (not a guarantee of zero
provider retention), tools=[], tool_choice=none and stream=false. Reject failed,
incomplete, unexpected non-text or mismatched model responses and invalid usage.
Reasoning items are not persisted. Output is checked for recognized secrets and
the actual credential. Cancellation or uncertain remote outcome is unknown,
never automatically retried. Local cancellation does not promise remote
cancellation or prevent charges.

The output limit and returned usage are per-call controls, not a monetary
reservation or cumulative spend ceiling. Configure provider account/project
limits and separate budget enforcement before paid use. Host administrators
remain trusted; this egress guard does not replace a host firewall.

## Verification boundary

Fixture tests exercise the real approval/broker lifecycle with a simulated HTTP
provider, payload and project binding, exact request policy, output validation,
secret exclusion, rotation, cancellation and duplicate-run rejection.
No paid provider calls or installed CLI were used. Actual Codex CLI
authentication, controlled worker deployment/egress, durable paid budget
integration and live provider validation remain open.

Official documentation:
[Responses create](https://developers.openai.com/api/reference/resources/responses/methods/create),
[available models](https://developers.openai.com/api/docs/models/all).
