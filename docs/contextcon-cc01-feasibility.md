# CC.01 — ContextCon eligibility and runtime feasibility evidence

Reviewed 2026-12-29 against main `6c4f562afb0b36693098522463a82406e7168d23`. **Partial: documentary feasibility and reproducible CLI inventory complete; live technical feasibility and organizer/participant eligibility remain open.** This record is not a competition registration, an acceptance result, or a production certification. CC.02 offline adapter work may proceed against documented contracts, but enabling provider egress and real datapack acceptance require the gates below.

## Competition and project eligibility

| Gate | Evidence / disposition |
|---|---|
| Schedule | [Official event](https://www.hackerearth.com/lp/challenges/contextcon) confirms 17 January 2027 09:30 PST / 23:00 IST; internal target 15 January. |
| Track | Challenge 01 requires two different coding agents sharing Meko context, applied learning across tools, development lifecycle and comparative evidence. Use the original roadmap's higher acceptance targets. |
| Participants | Public FAQ permits global participation aged 18+, individual or up to four people, free entry. Actual team, age, registration status, portal terms and prize/rights requirements are not verified; participant must confirm. |
| Public code and license | Repo is public and [LICENSE](../LICENSE) is PolyForm Noncommercial 1.0.0, not a permissive open-source license. The event says public **or** open-source code with setup instructions; explicitly confirm this license and pre-existing project/new milestone are accepted under actual portal terms. Do not change the license, make legal eligibility claims or expose historical secrets. |
| Local versus cloud | Organizer describes Meko and YugabyteDB; local Meko uses different infrastructure (see below). Confirm that local-only execution satisfies judging and submission requirements; otherwise use a verified free hosted datapack with synthetic approved data only. |
| Submission | Public setup instructions and an accessible recorded walkthrough under five minutes required; architecture and metrics are project requirements. No submission until organizer/participant gates pass. |

Organizer clarification to request via the [published support contact](https://www.hackerearth.com/lp/challenges/contextcon) (support@hackerearth.com) or the official community: 
1. Can a maintained public project begun before the event enter Track 1 with a separately identified new Meko integration, original baseline commit and dated competition commits?
2. Is a public PolyForm Noncommercial 1.0.0 repository acceptable, or is a particular license required? Are any separate IP/prize terms mandatory?
3. Does local Meko (rather than hosted YugabyteDB-backed Meko) qualify? Is there a mandatory trace or Postgres feature?
4. Confirm the official deadline and required submission fields.

Not sent; require an actual organizer response or authoritative portal rule and participant confirmation. Keep responses privately if they contain personal information; record only the relevant redacted decision/official source in the repo.

## No-cost technical decision

Prefer isolated local Meko and local model inference through Ollama; it is a candidate, not a verified eligible deployment. In a demo use two independently configured clients (Codex and OpenCode), each with its own native project principal. Review:
- [Meko local CLI](https://docs.mekodata.ai/reference/meko/): Apache-2.0 local deployment, local port 7777 and version command, SQLite details, local MCP path; do not assume local is YugabyteDB, and do not expose the unauthenticated local UI. The platform [v1.0.7 release](https://docs.mekodata.ai/whats-new/meko/v1.0.7/) is not the local binary version. Separate [installer releases](https://docs.mekodata.ai/whats-new/installer/) must not be mistaken for local binary pins either. The actual local binary release/checksum must be obtained and tested on a supported machine before lock-in. Do not pipe an unreviewed installer into the shell; verify artifact provenance and checksum where published, install in a disposable environment.
- [OpenCode MCP](https://opencode.ai/docs/mcp-servers) and [models](https://opencode.ai/docs/models/): local Ollama discovery and project-level MCP config documented. Pin candidate [OpenCode 2.7.0](https://github.com/anomalyco/opencode/releases/tag/v2.7.0) and [Ollama 0.40.26](https://github.com/ollama/ollama/releases/tag/v0.40.26); not verified installed here. Test model/tool-call capability, license, digest, memory capacity and no cloud fallback before model selection.
- [Codex CLI reference](https://developers.openai.com/codex/cli/reference); locally observed `codex-cli 0.172.0-alpha.2` with `exec --help` listing `--oss` and `--local-provider ollama`. This is version/flag evidence, not a model turn or an MCP call. Existing [provider compatibility record](provider-compatibility.md) distinguishes host smoke tests from live inference. Do not use subscription/API credentials as a hidden fallback. Model and binary version changes require repeatable evidence.
- [Hosted Meko MCP reference](https://docs.mekodata.ai/reference/mcp-server/): documents free service meters (10,000 memory additions, 1,000 each memory/knowledge/context searches); check current account availability, quotas and billing terms before egress. Meko's free entry does not establish free model usage. Stop on quota, never upgrade automatically. Local-only baseline remains possible if competition access fails.

### Contract choices to carry into CC.02/03
- Pin a trusted project/datapack mapping outside model inputs. No user-supplied provider URL, datapack or credential. Local process private to a disposable synthetic project, with an OS-enforced loopback/private network; the version inventory is **not** that sandbox. For hosted access, independently approve destination, data and retention and use scoped credentials server-side, no auto-capture hooks or global client configuration.
- Meko documentation lists `memory_add` without inherent deduplication, `memory_search` for personal memories, and promoted memories retrievable through knowledge search. `context_search` can include other users' conversations and partial source failure. Do not use broad recall as an authorization boundary or equate an empty result to successful revocation. Restrict searches to the approved corpus; validate source type, provider ID and immutable local revision before disclosure. No obsolete tool-level scope parameter; enforce native policy rather than assuming tool arguments authorize.
- Native project authorization, DLP, independent approval, isolated namespaces and immutable promotion remain authoritative. Permit explicit redacted decisions only, suppress on failed grant refresh, stale revision, provider partial failure, ambiguous results or unknown deletion state. Track bounded idempotent export locally; no provider write retry without reconciliation. Never include credentials or hidden reasoning in traces.
- Threats: misrouted datapack, impersonated principal, shared local token, prompt injection, overbroad conversation recall, duplicate write after timeout, stale result after revocation, provider storage/retention uncertainty, inadvertent cloud billing. Countermeasures are native grant/approval checks, isolated data and network boundary, explicit allowlist, bounded budgets, audit, quarantine and fail-closed behavior. No live provider configuration is introduced by this PR.

## Reproducible version preflight

Run from a clean clone in a trusted shell with only trusted binaries on PATH:

```sh
python scripts/contextcon_preflight.py
# When the actual local Meko version is selected, supply its exact version (without v):
python scripts/contextcon_preflight.py --meko-version <verified-version>
python -m unittest discover -s tests -p test_contextcon_preflight.py -v
```

The placeholder must be replaced, not copied literally. The script inventories four CLI versions with a temporary home, minimal child environment, loopback Ollama setting and ten-second timeout; output contains only parsed version/status rather than raw tool output. It never installs tools, starts inference, reads credentials, makes direct HTTP requests, registers accounts or modifies platform configuration. Version commands themselves are external executable code; run them from a trusted PATH on a network-restricted machine if strict egress control is needed. An unpinned tool, missing executable, timeout, ambiguous or mismatched version returns nonzero; exit zero is **only** a version match, not evidence of connectivity, isolation, model capability, cost, or competition eligibility. If a local release has a different version output format, update parser and tests with its documented output before pinning.

Observed execution, Linux x86_64 / Python 3.12.16 (no paid calls, no provider credential used):

| Tool | Candidate pin | Observed | Status |
|---|---|---|---|
| Meko local | Unselected | Not on PATH | Missing; obtain actual binary and pin |
| Codex | 0.172.0-alpha.2 | 0.172.0-alpha.2 | Version match; local provider flags observed |
| OpenCode | 2.7.0 | Not on PATH | Missing |
| Ollama | 0.40.26 | Not on PATH | Missing |

Preflight exit 1 as expected; six offline unit tests passed, including missing binaries, unpinned/mismatched versions, invalid pin, timeout, nonzero exit, malicious/unrecognized output, isolated environment and no false acceptance. The environment has restricted network access; do not install unavailable binaries by bypassing network policy. The earlier host smoke evidence is not new shared-memory proof.

## Live feasibility gate (not yet run)

On a supported disposable machine, acquire pinned releases and record verified hashes, supported model digest, local-only configuration and resource budget; run the inventory with exact pins. Start verified Meko and local model separately without exposing UI or provider keys; check actual tool schemas through the scoped adapter, store one synthetic decision after approval, restart, retrieve through a second distinct client and verify denial and revocation. Record redacted trace, effective endpoint and counts, test results, explicit zero-paid-service evidence, and actual storage backend. CC.02 requires scope-safe provider integration; CC.04 requires real model-backed two-agent coding lifecycle. No claim of full CC.01 acceptance until missing local/hosted technical evidence, organizer rule and participant eligibility are established. Continue offline work without changing security or the original project roadmap.
