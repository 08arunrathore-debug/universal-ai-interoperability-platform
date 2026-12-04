# Phase 2: initial local model gateway

This is the first Phase 2 slice, not a completed delegation/workflow engine.
[ModelRegistry and ModelGateway](../platform_core/model_gateway.py) implement
project-scoped local model deployment selection and bounded text generation.
Only trusted operators provision model IDs, explicit Ollama model tags, pinned
SHA-256 digests and output-token limits. Model IDs cannot be repointed; create a
new deployment ID to change a target. Operators can disable deployments. Clients
cannot submit a provider, endpoint, credential, arbitrary parameter or tool call.

## Run without API keys

```sh
.venv/bin/python -m pip install -r requirements-gateway.txt
.venv/bin/python scripts/demo_model_gateway.py
```

An operator-managed Ollama instance must already contain `llama3.2:latest` (or
pass `--model NAME:TAG`). The script does not download a model. It creates private
temporary project data, pins the installed model digest, invokes real LiteLLM,
checks revocation and removes the temporary data. On 2026-12-03, LiteLLM 1.112.1
and the installed local llama3.2 model returned `READY` and the revocation check
passed. This establishes a local inference smoke test, not coding-agent behavior,
model quality or paid-provider compatibility.

The worker uses the official [LiteLLM Ollama adapter](https://docs.litellm.ai/docs/providers/ollama)
and enables [LiteLLM offline mode](https://docs.litellm.ai/docs/proxy/outbound_requests)
before importing the SDK. No provider API keys are needed. The optional SDK is
pinned separately; the communication hub and deterministic tests do not require it.

## Authenticated API

Construct `ModelRegistry(store)`, provision a `LocalModelTarget` with a trusted
operator, then pass `gateway=ModelGateway(registry)` to `create_app`.

- `GET /v1/projects/{project}/models`: requires `model.read` and current membership; paginated inventory.
- `POST /v1/projects/{project}/models/{model_id}/completions`: requires `model.generate` and current writer membership.

The completion body accepts only `messages` (user/assistant text) and a strict
integer `max_tokens`. It permits at most 32 messages, 32 KiB per message and 64 KiB
in total. Deployment limits cap output at 4096 tokens or a lower configured value.
The authenticated identity is never selected by a model ID. Membership and the
active deployment are checked before invocation and again before a result is
returned. A success audit event is committed after that final check. Prompts and
responses are not stored in this audit event. Secret checks inspect both input
and output, but are not comprehensive DLP.

## Worker boundary and limits

Each invocation starts a fresh Python worker with isolated Python startup and an
explicit small environment. It does not inherit cloud API keys, proxy settings
or user-configured LiteLLM callback settings. Routing is fixed to local Ollama;
model digests are checked before and after generation. The worker returns text
only and never executes generated instructions or tool calls. Output is bounded,
the parent imposes a 90-second deadline and reaps a cancelled worker. A gateway instance permits one active generation by default (operator-configurable from one to four) and rejects additional calls as busy; this is not a distributed rate limit. Deterministic
process tests verify credential isolation, output bounds and cancellation cleanup.

This is **not an OS sandbox**: the worker runs under the same OS account and can
access that account's files. A Python audit hook rejects ordinary non-loopback
socket connections, but does not constrain malicious native code or all system
calls. The local Ollama operator and installed dependency code remain trusted.
Run this optional SDK in a dedicated service environment; it is not a secure coding
runtime or an Internet-facing gateway deployment. Model service work already
started can finish after caller revocation or worker cancellation.

Usage is provider-reported metadata, not a verified bill. Responses explicitly
say `billing_status: not_accounted` and `trust_level: untrusted`. Cost reservations,
paid-provider credentials, durable task state, approvals, retries, idempotency,
Temporal, LangGraph, A2A, execution adapters and workflow dashboards are not part
of this slice. They remain separate Phase 2 tasks.

## Agent capability registry

[AgentRegistry](../platform_core/agent_registry.py) adds immutable project-scoped
agent descriptors. A trusted operator binds an agent ID to an existing enabled
model deployment and a nonempty capability subset of `text.generate`, `plan` and
`review`. These capabilities describe local text-generation roles, not authority
to execute commands, edit files, send messages or create PRs. New descriptors
require new IDs; operators can disable an agent independently of its model.

The API exposes a paginated `GET /v1/projects/{project}/agents` when a gateway is
configured. It requires `agent.read` and current project membership. No HTTP API
can provision, repoint or enable agents. Resolution checks current membership,
agent enablement, the requested capability subset and active model deployment
within the same database transaction. Tenant/project keys scope every lookup.

An agent ID is a descriptor, **not an authenticated workload identity**. Task
execution must still preserve the requesting principal and recheck permissions;
this registry does not attest provider software or authorize autonomous actions.
