# Initial Codex and Claude execution adapters

`CodexExecutionAdapter` and `ClaudeExecutionAdapter` implement bounded **proposal-only** command construction, isolated invocation and result normalization. Their worker interface can be registered as project-bound handlers in the [approved action lifecycle](phase2-approved-actions.md). Payloads contain exactly `objective` (8 KiB maximum) and `context` (16 KiB maximum). Provider output remains untrusted and does not authorize a coding run or connector effect.

The Codex adapter follows the official [non-interactive execution documentation](https://learn.chatgpt.com/docs/non-interactive-mode): `codex exec` with read-only sandbox, ephemeral operation and JSONL output. It accepts completed agent messages only after a completed turn and rejects error/failed/incomplete streams. Token usage is projected from input/output counts.

The Claude adapter follows the official [programmatic execution](https://code.claude.com/docs/en/headless) and [CLI reference](https://code.claude.com/docs/en/cli-reference). It uses print/JSON output, bare mode, disabled built-in/MCP tools, empty user/project setting sources, an explicit empty MCP configuration, one turn and no session persistence. Only a successful non-error result is accepted.

Both adapters require an `IsolatedCodingRuntime` instance and an explicitly installed CLI under its read-only `/usr` mount. Context travels over bounded standard input rather than command arguments. No repository configuration, host home, provider session files or inherited credentials are mounted. There is no host subprocess fallback. Provider diagnostics are sanitized; an action failure remains unknown rather than automatically retrying a possible remote inference.

## Verification and operational boundary

Three fixture tests verify exact command policies, normalized usage/results, untrusted output tagging, failures, configuration rejection and no retry/fallback. These do **not** establish live provider compatibility. Neither `codex` nor `claude` is currently available on this environment's executable path.

The current runtime is network-disabled and receives no provider credentials. Therefore these adapters cannot currently perform cloud inference even if a CLI is installed. An authenticated isolated provider-worker deployment, bounded credential delivery, controlled provider egress and paid-call budget integration remain outstanding implementation work. The owner's missing keys/subscriptions justify deferring live verification, but do not turn these missing worker capabilities into a completed integration. Local Ollama text agents and approved Bubblewrap coding actions remain the working key-free path.

## Approved API proposal alternative

The [OpenAI coding-proposal worker](phase2-openai-proposals.md) adds a separate text-only Responses API path through the approval and credential broker. It does not change the CLI sandbox or establish live CLI/provider acceptance.

The [Claude coding-proposal worker](phase2-claude-proposals.md) likewise uses the Messages API, a shared proposal target policy and brokered credentials. Neither API alternative establishes authenticated CLI execution.
