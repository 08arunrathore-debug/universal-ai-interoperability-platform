# Approved Claude coding-proposal worker (P2.11 supporting path)

This opt-in adapter uses the Claude Messages API, version 2026-10-21,
at https://api.anthropic.com/v1/messages. It is a text-only API path, not
Claude Code CLI, Agent SDK, or a subscription session. The existing isolated
CLI sandbox remains credential-free and network-disabled.

Trusted operator configuration:

```python
from platform_core.approved_actions import ApprovedActions
from platform_core.claude_proposal_worker import ACTION_KIND, ProposalTarget, proposal_handler

# Existing private broker and store; provision once, using a reference, not a key.
broker.provision("tenant", "project", "claude-provider", ACTION_KIND,
                 "vault", "uaip/project/anthropic")
target = ProposalTarget(operator_selected_model_id, max_output_tokens=512)
handler = proposal_handler(broker, "claude-provider", target)
actions = ApprovedActions(store, {("tenant", "project", ACTION_KIND): handler})
```

Use a workspace-scoped API credential and an explicitly selected Messages-
compatible model; no default, alias substitution, automatic fallback, paid
request or CLI authentication is configured. The approved payload includes
exactly model, max_output_tokens, objective and context. These are checked
against the shared target policy (8 KiB objective, 16 KiB context, 128–4096
output tokens, operator ceiling). The operator must review the context before
approval: it will be sent to the provider.

The broker checks current authorization and binding revision, then supplies
a credential to trusted HTTP code. The request includes one user message,
system instructions, the approved token limit, stream=false, and no tools,
MCP servers, attachments or caching directives. TLS/DNS-pinned exact egress,
no inherited proxies, no redirects/retries, a 65-second deadline and a 1 MiB
response limit constrain the HTTP call. Only a completed assistant message
with end_turn and exact model ID is accepted. Thinking blocks are discarded;
unexpected content, server tool usage and refusals fail closed. Token usage
includes uncached input, cache creation, cache read and output; these categories
do not establish a dollar cost or cumulative spending ceiling. The response
ID, untrusted text and usage can be stored; raw response, credentials and
reasoning traces cannot. Local cancellation may not stop remote billing.

Fixture tests exercise approvals, project binding, rotation, cancellation,
response limits, malformed/duplicate JSON, credential leakage, and stop
conditions. No actual Claude API key, provider request or Claude Code process
was used. Independent provider workload isolation, real CLI authentication,
live provider compatibility, and aggregate paid budget controls remain open.
Provider retention/account terms must be verified before sending real data.

References: [Messages API](https://platform.claude.com/docs/en/api/messages/create),
[API versions](https://platform.claude.com/docs/en/api/versioning),
[API authentication](https://platform.claude.com/docs/en/api/overview).
