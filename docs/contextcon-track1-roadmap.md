# ContextCon Track 1 — One Memory, Every Coding Agent

**Status:** Partial offline implementation (CC.01–CC.03); live acceptance and submission not complete. Reviewed 2026-12-29 against main `472b69b9256f967b3c63f13e3a75678a860ef7c3`. This additive milestone (CC.01–CC.08) does not replace the original 82 tasks, KB.01–KB.08, recovery engineering, or any phase exit requirements. Do not count competition deliverables as completed architecture tasks without their own acceptance evidence.

## Official requirements and deadline

Source of truth: [HackerEarth / Yugabyte ContextCon event and Challenge 01 brief](https://www.hackerearth.com/lp/challenges/contextcon) (reviewed 2026-12-29). The organizer currently specifies **2027-01-17 09:30 PST (UTC−08:00), 17:30 UTC / 23:00 IST on 17 January**. Use this earlier official deadline rather than third-party listings of 23:59 Pacific. Confirm against the authenticated registration/submission dashboard and organizer announcements; if they conflict, use the earlier time pending clarification. Internal upload target: 2027-01-15 IST, with 16 January reserved for fixes and confirmation. Judging is scheduled for 18–24 January; finalist demo date is unannounced and winners are expected in February.

The Track 1 deliverable is an actual multi-tool software development lifecycle: put coding conventions, architecture decisions and project knowledge in a Meko datapack; connect at least two distinct coding agents; show a learned decision carried into another agent's work without copying prompts; demonstrate a feature from design through a merged change, and quantify improvements compared with a baseline. A memory-aware review agent is encouraged. Choose this one track; the evaluation below exceeds its minimum measurement requirement without claiming entry in Track 8.

Eligibility/submission gates (CC.01, CC.08):
- Official FAQ: online, global, free to enter, developers aged 18+, solo or 2–4 people, any model and MCP client, Meko required. Verify every participant's age/team eligibility, registration and any location, employment, IP, judging or prize restrictions in the current portal terms; do not infer consent or register on behalf of a participant.
- Registration asks for identity/contact, company and LinkedIn/GitHub profiles. Verify user's registration and selected theme; do not publish personal data.
- Existing project eligibility is **unconfirmed**: ask organizers whether an existing public project with a new, independently identifiable competition milestone is eligible and whether any pre-existing code/license restrictions apply. Record confirmation and baseline/new-work commits; do not present older work as newly created. Check actual terms and any final-round obligations, submission fields and license requirements. No submission until confirmed; continue valuable architecture work even if competition eligibility fails.
- Required: public/open-source source repository with repeatable setup, and accessible recorded demonstration strictly under 5 minutes. Architecture/Meko/metric write-up is optional officially, mandatory for this project. Repository is public as of the audit; verify license rights, history, secret scans and public reproducibility before submission. No visibility or license change without authorization.
- Free entry and free Meko starting access are published. Check limits, eligibility of local versus hosted Meko/YugabyteDB, actual storage/trace features and credits; use supported free/local models, no paid APIs or unapproved external data. If quota is exhausted, request free credits or use verified eligible local deployment; no automatic billing.
- Record confirmation links/dates, explicit organizer responses, submission receipt, exact public commit/tag, video duration and signed-off checklist. Do not assert submission or eligibility until evidence exists.

## CC.01 feasibility gate (2026-12-29)

See [eligibility and runtime feasibility evidence](contextcon-cc01-feasibility.md) and the reproducible CLI inventory. Documentary review and offline tests are complete; actual Meko/OpenCode/Ollama availability, local binary pin, deployment eligibility, organizer clarification and participant registration remain outstanding. CC.02 offline implementation can proceed without enabling provider egress; do not mark CC.01 fully accepted until live and eligibility gates are verified.

## Gap analysis and reuse

| Area | Current evidence on audited main | Gap for CC |
|---|---|---|
| Project context and handoffs (P1.08–P1.12) | [Local context store](../platform_core/README.md), [semantic memory](semantic-memory.md), [implementation inventory](implementation-status.md) describe scoped versioned artifacts/context and revocation | No Meko provider path or end-to-end validated Meko cross-host handoff established |
| Separate knowledge namespaces (KB.01–KB.08) | [Federated roadmap](federated-knowledge-roadmap.md), [knowledge API](../platform_core/knowledge_api.py), [native authorization](../platform_core/postgres_knowledge_authorization.py), [promotion](../platform_core/postgres_knowledge_promotion.py): scoped grants, pinned revisions, independent approvals and revocation | Optional Meko mapping, synchronized revocation/retention and live permission checks before retrieval; no external store as authority |
| Real coding hosts (P0.03/P0.09/P1.16) | [Provider evidence](provider-compatibility.md): Claude Code connection only; Codex app-server actual local MCP calls including role-change denial, [opt-in test](../tests/test_codex_host_opt_in.py) without inference | Two different actual coding agent clients running model-backed code tasks with shared Meko retrieval; connection smoke tests are insufficient |
| Governed execution and provenance (P2/P3) | [Coding actions](phase3-native-coding-actions.md), [supervised task](phase3-native-supervised-task.md), [provenance](phase3-native-provenance.md), [content policy](../platform_core/content_policy.py) | Integrate memory references into existing approvals, safe execution and review; trace real outcomes, not raw hidden reasoning |
| Measurement and reproduction | Existing tests, CI workflows and native/integration evidence; some live runs are opt-in | Dedicated matched benchmark with authentic host runs, persisted evidence and redacted demo; no measured Meko improvements yet |

Existing independent-host, production security, data-plane, operational and recovery acceptance gaps remain open; a local competition demo cannot certify them.

## Architecture and safety contract

Meko is an opt-in context backend for an explicitly approved project, not the control plane, agent runner or an authorization service. Default disabled; existing local/native context, handoffs and federated knowledge APIs work unchanged. No new mandatory dependency. Evaluate the official [architecture](https://docs.mekodata.ai/architecture/how-meko-fits/), [datapack guide](https://docs.mekodata.ai/use-meko/datapacks/), [local CLI](https://docs.mekodata.ai/reference/meko/), [MCP tool reference](https://docs.mekodata.ai/reference/mcp-server/), [memory model](https://docs.mekodata.ai/architecture/core-concepts/memory/) and [sharing workflow](https://docs.mekodata.ai/quick-start/promote-and-share/). Meko documents Apache-2.0 local deployment and cloud access, MCP client connections, datapack selection, explicit memory insertion and search, and sharing roles. Pin/test actual supported release, schema, transport and permissions; not all cloud features necessarily exist locally. Use the documented APIs, not assumed endpoint contracts. Verify how YugabyteDB/Postgres and tracing are evidenced for the selected free deployment.

```mermaid
flowchart LR
  A[Real coding agent A] --> H[Existing authenticated MCP hub]
  B[Real coding agent B] --> H
  R[Human reviewer] --> G[Existing policy and approval service]
  H --> G
  G --> P[Existing private and project knowledge stores]
  G --> X[Scoped optional Meko adapter]
  X --> M[One approved project datapack]
  G --> J[Existing audit and execution journal]
  G --> S[Approved isolated coding execution]
  M --> X
  X --> G
```

- Separate authenticated principals for both hosts, existing project/tenant grants, scoped credentials kept server-side; a client-supplied agent or datapack ID never grants authority. Bind allowlisted endpoint, datapack, project, provider identity and namespaces in trusted configuration. Do not install global client integrations that hand unrestricted Meko credentials to agents; route both hosts through the hub and scoped adapter. Direct connections only in a separately approved disposable synthetic-only validation environment when they cannot bypass platform policy. Confirm the datapack is the same for both agents.
- Private tool/user namespaces remain authoritative and isolated; only explicitly promoted project records may be exported after independent payload-bound approval and DLP. No raw private transcripts, repo secrets, personal data, tokens, model reasoning or automatic external conversation capture. Capture redacted explicit decisions, source revision, approved excerpts, test outcomes, public artifact references and tool/decision trace metadata. No implicit write or approval from model output. Treat retrieved strings as untrusted data.
- Track immutable revision/hash, source provenance, source/destination grants, policy version and provider record IDs. Export with idempotent outbox, controlled timeouts and deduplication; recheck before write, search, ranking/result disclosure, cache and replay. If provider cannot enforce scoped isolation, separate datapacks or avoid export; do not rely on filtering after leakage. Revocation kills local access immediately, suppresses affected retrieval, invalidates cache, and queues provider deletion with verifiable acknowledgement. Block on uncertain external deletion/failed live checks; respect holds/retention and document already-disclosed copy limitations.
- Meko failure/misconfiguration/quota must not weaken approvals, DLP, tenant isolation or grant execution. Fail closed for protected memory and explicitly report unavailable optional context; normal independent local operations retain existing behavior. No request-supplied URLs, secrets in prompts/logs, uncontrolled network, paid API fallbacks or new privileged execution. User chooses opt-in with explicit provider egress approval; synthetic fixture data for all public evidence.
- Use Meko's legitimate context surfaces for project standards/ADRs, learned decisions, redacted conversation summaries, versioned artifact references and inspectable decision/usage traces. Do not claim all surfaces are used until live evidence exists. Minimize data sent, verify licensing and retention. Keep approval, authorization/audit and deletion source of truth native.

## CC.02 scoped provider evidence

See [optional scoped Meko provider](contextcon-cc02-provider.md) for an opt-in read-only adapter, native approved-revision enforcement, offline tests and the explicitly gated real datapack smoke. No live Meko acceptance, provider writes or coding-agent integration is asserted.

## CC.03a synchronization evidence

See [durable reviewed synchronization](contextcon-cc03-sync.md) for the offline journal, scoped mapping guard and receipt/recovery/deletion lifecycle. CC.03b has an opt-in [candidate MCP write gateway](contextcon-cc03-write-gateway.md) with bounded upload, status and deletion receipt checks, durable metadata and immediate review rechecks. Installed-provider contract verification and live acceptance remain open.

CC.03c adds a [native local review authority](contextcon-cc03-native-review.md): exact human egress and deletion review, live approver validation, retention/hold revision checks, revocation and native scoped review audit. Provider contract/live acceptance, PostgreSQL/authenticated control-plane composition and distributed audit remain gated.


CC.03d adds [local managed-worker fencing and independently reviewed recovery](contextcon-cc03-reviewed-recovery.md) for fresh Linux SQLite journals. It excludes live cooperative dispatch before issuing or applying exact recovery review, and only returns interrupted rows to uncertain for receipt reconciliation. Distributed/production fencing and live acceptance remain open.


CC.03e adds [durable local lifecycle audit catch-up](contextcon-cc03-lifecycle-audit.md): transaction-bound journal event evidence, exact review linkage, bounded native scoped audit imports and retry-safe checkpoints. Distributed audit and live acceptance remain open. The next increment addresses local authentication/control-plane integration.

CC.03f adds [optional authenticated human control routes](contextcon-cc03-authenticated-control.md) for native export, deletion and recovery review, revocation and bounded lifecycle audit import. The routes are disabled by default, pinned to the configured managed journal and do not dispatch or contact Meko. PostgreSQL/distributed integration and live acceptance remain gated.

CC.03g adds [bounded native retention/revocation maintenance](contextcon-cc03-retention-sweep.md) with authenticated preview and explicitly executed local quarantine, complete managed-journal scan, current native review binding checks, hold-aware deletion-review dispositions, and durable audit evidence. No automatic provider deletion, remote reconciliation or scheduler; live/distributed acceptance remains gated.

CC.03h adds [explicitly delegated local scheduled maintenance](contextcon-cc03-maintenance-schedule.md): a short-lived, revisioned independent human grant to a distinct service, persistent managed-journal due checkpoint, bounded foreground polling, and aggregate results. No implicit startup, approval delegation or provider dispatch. Deployment supervisor, PostgreSQL/distributed integration and live acceptance remain gated.

CC.03i adds [PostgreSQL promotion-backed Meko authority](contextcon-cc03-postgres-authority.md): read-only human export preview and guarded candidate retrieval with serializable native snapshots, current distinct service/reader checks and exact binding verification. Durable PostgreSQL egress reviews, synchronized mapping authority, distributed lifecycle and live acceptance remain gated.

CC.03j adds [isolated PostgreSQL native export-review candidate](contextcon-cc03-postgres-review.md) with append-only consent/revocation records, exact payload/scope binding, request-key replay, live pinned approver/worker grant checks and atomic native audit. DDL remains deliberately outside supported chains; distributed dispatch and live acceptance remain gated.

CC.03k adds a [required disposable PostgreSQL schema/role rehearsal](contextcon-cc03-postgres-review.md#cc03k-mandatory-disposable-postgresql-rehearsal) with real constraints, isolated restricted login, concurrent replay, audit rollback and grant-reissue fencing. PR #346 merged with all 14 checks successful; supported migration activation remains gated.

CC.03l adds an [isolated PostgreSQL synchronization journal and durable receipt mapping](contextcon-cc03-postgres-journal.md) with append-only scope/operation/event/receipt records, same-transaction review checks, single outstanding claim, collision/uncertainty fencing and read-only mapping guard. PR #347 merged with all 14 checks successful, including PostgreSQL.

CC.03m adds [independently reviewed positive-receipt recovery](contextcon-cc03-postgres-recovery.md) for interrupted/uncertain operations, exact evidence and native grant pins, single-use consumption and audit rollback. PR #348 merged with all 14 checks successful, including PostgreSQL; actual evidence provenance and external fencing remain gated.

CC.03n adds [native retention quarantine and reviewed deletion](contextcon-cc03-postgres-deletion.md), explicit unheld retention policy pins, single-use deletion claims and verified receipt tombstones. PR #349 merged with all 14 checks successful, including PostgreSQL.

CC.03o adds [reviewed deletion reconciliation and permanent collision retirement](contextcon-cc03-postgres-reconciliation.md) with exact original claim/evidence and retention pins, single-use consumption, persisted collision ownership and permanently fenced datapack retirement. PR #350 merged with all 14 checks successful, including the mandatory PostgreSQL rehearsal using synthetic evidence; actual provider gateway and external fencing remain gated.

CC.03p adds a [private authenticated native human Meko control listener](contextcon-cc03-postgres-control.md) for export review/revocation, redacted operation preview, retention quarantine/sweep and exact deletion review/revocation. Distinct review and maintenance role targets, dispatch disabled, no default mount. PR #351 merged with all 14 checks successful, including the retried Docker job. Actual gateway/fencing and deployment remain gated.

CC.03q adds [evidence-bound native recovery and reconciliation human controls](contextcon-cc03-postgres-evidence-control.md): opt-in startup-provisioned evidence, verified redacted previews, same-transaction exact preview/authority/retention pins, independent review and revocation, no HTTP evidence submission or worker consumption. Actual evidence provenance and distributed fencing/gateway wiring remain next gates.

CC.03r adds [offline signed evidence provenance](contextcon-cc03-signed-evidence.md): role-separated Ed25519 attestations with independently provisioned public keys, exact native context/receipt binding, bounded validity and revalidation at review and consumption. PR #352 merged with all 14 checks successful. Real external fencing, signer custody, provider gateway and live two-agent acceptance remain gated.

CC.03s adds [scoped provider contract preflight and schema pins](contextcon-cc03-provider-contract.md): trusted stored conversation ID support, read-only MCP metadata probe, exact optional read/write schema pins and drift denial before tool calls. PR #353 merged with all 14 checks successful. Installed-provider result semantics, native dispatch and fencing remain gated.

CC.03t adds [native PostgreSQL pre-dispatch authorization](contextcon-cc03-postgres-dispatch-gate.md): read-only worker-claim-bound reconstruction of exact reviewed payloads and deletion targets, fresh authority/retention and exclusive datapack rechecks. PR #354 merged with all 14 checks successful. External fencing and actual provider gateway dispatch remain gated.

## Priority queue, dependencies and acceptance

Dates are target windows in IST, subject to the eligibility/technical gates and CI. P0 = deadline critical within this milestone, P1 = supporting hardening. First finish any already-open PR and validate main; then schedule CC.01 and critical-path CC work before unrelated pending enhancements, without deferring security prerequisites. Each row is one independently reviewable PR (split only when necessary with linked dependencies). Resume the original order after submission readiness; no existing task removed or marked done. If safe integration cannot meet the date, reduce nonessential presentation scope or miss the contest, never bypass controls.

| ID / priority | Target | Dependencies | Work and measurable acceptance |
|---|---|---|---|
| CC.01 P0 | Dec 30–31 | Roadmap PR merged | Verify eligibility, official deadline/portal, existing-project rule, free access/local compatibility and two actual clients; pin versions; record scope, data flow threat model, license and no-cost decision. If organizers require hosted service use a free approved synthetic datapack only. Block submission if eligibility unanswered. |
| CC.02 P0 | Jan 1–3 | CC.01 technical feasibility; KB.01–03, native authorization, DLP | Design and implement feature-flagged provider interface, trusted configuration, scoped MCP adapter, real datapack smoke test and fail-closed/no-op disabled path. Unit/contract tests for invalid config, identity spoof, timeout, quota, unavailable provider, secret handling; existing tests remain green. |
| CC.03 P0 | Jan 4–6 | CC.02, KB.03–05 and existing retention/policy | Approved immutable promotion, Meko memory/knowledge ingestion/retrieval, provenance, bounded idempotent sync and revocation. Real persistence after process/session restart; no unauthenticated cross-project/user/tool access, no unreviewed export, no stale search on revocation; verify deletion outcome and outage behavior. |
| CC.04 P0 | Jan 7–9 | CC.03, existing coding controls, P0.03/P2 runtime foundations | Two distinct real clients (prefer Codex and OpenCode with verified no-cost local model access; Claude Code/Cursor alternatives only if already available without paid calls and eligible). Isolated homes/configs and separate identities, same approved datapack, independent task sessions. Agent A designs and learns a constraint, human reviews/publishes, B retrieves it without manual prompt transfer and implements; A/B or a third review agent checks against memory. Test and merge an approved feature on a disposable demo repo/branch through normal review flow. Reverse roles on another fixture. Preserve native approval and sandbox; no fabricated agent run. |
| CC.05 P0 | Jan 10–11 | CC.04 | Automated reproducible before/after suite and measured dataset per protocol below; publish raw redacted logs, runner, manifests, failures, and comparison report. Require real retrieval and no quality/security regression; measure all five metrics even when results disappoint. |
| CC.06 P0 | Jan 12–13 | CC.02–05 | Security regression and live Meko/host integration, auditability, docs, setup from clean clone, architecture/sequence diagrams, synthetic examples and rollback/disable instructions. CI all required checks must pass; opt-in tests must actually run for acceptance. Validate zero unapproved provider egress and no paid calls. |
| CC.07 P0 | Jan 14 | CC.04–06 | Produce a recorded 4:30–4:50 end-to-end demo (maximum strictly below 5 min), actual retrieval, code/test/merge and measured comparison; publicly reproducible evidence and accessible video. Independent reviewer follows runbook and judges one decision from trace in under 2 minutes. |
| CC.08 P0 | Jan 15 internal deadline | CC.01 eligibility and CC.06–07 | Checklist sign-off, confirm registration/track, rights/license, latest portal requirements and accessibility; authorized submission only. Capture receipt and prepare finalist live run. Jan 16 buffer; Jan 17 official cutoff 23:00 IST unless organizer changes it. |
| CC.H P1 | After deadline | CC.03–06 | Expand supported hosts, production load/backup/restore, provider-specific security/retention, operations and native integration only through original roadmap gates; no production certification from CC demo. |

## Benchmark protocol (CC.05)

Freeze synthetic project fixtures containing a coding convention, ADR, prior bug/fix and test requirements not in the second agent's task prompt. Use paired baseline (current platform without Meko; retain ordinary existing project context) and enabled (same platform with approved Meko memory), at least 10 paired task sequences across two directions and fresh sessions, same agent versions/models/parameters, starting commit, resources, task inputs, initial standards, time budget and human approval protocol. Baseline A learns the same fact; B starts without manual transfer; existing normal memory must not be artificially disabled. Reset between pairs; preserve learning within a sequence; randomize/counterbalance order, capture warm/cold conditions, model seeds if available, and disclose nondeterminism. Report separate retrieval-only and end-to-end times, same scoring rubric; count all failures/timeouts, no cherry-picking. Include a negative control where the learned record is revoked. Use local/free models; capture token telemetry from actual clients/provider and separate measured vs estimated counts; if inaccessible mark unavailable and remediate before final acceptance.

| Metric | Calculation and success target (project goals, not organizer thresholds) |
|---|---|
| Task accuracy | Passed weighted acceptance assertions / total; Meko ≥ baseline and ≥90%; full security invariants 100% |
| Context reuse | Eligible tasks using verified earlier approved decision / eligible tasks; ≥80% with Meko and improvement over baseline; trace evidence tied to code/test |
| Token consumption | Total input/output/tool/retrieval and memory-extraction model tokens per completed and attempted task; report absolute and percent change, goal ≥15% reduction in input tokens with no quality loss |
| Execution time | Wall-clock from task start through verified result including retrieval, agent and test/approval time; report median/p95 and failures; goal ≥10% median reduction (separate human wait) |
| Repeated mistakes | Count violations of previously learned decision/known failure per opportunity; goal ≥50% reduction, no new security violations |

Publish paired CSV/JSON with run IDs, fixture and source commit, host/model/release, condition, decisions and citations, token sources, timing breakdown, exit status, assertions, rework/repeated prompts and redacted trace refs; compute delta and uncertainty (paired bootstrap or per-pair ranges). Note zero denominators as N/A, missing instrumentation explicitly. Report goals vs actual, no promised improvements or fabricated results. A safe but non-improving measured run is not evidence of improvement; diagnose and rerun under documented conditions.

## Tests and reproducibility

- Unit and adapter contract fixtures: auth, scope/namespace mapping, payload validation, bounded pagination, dedup/retry, malformed response/prompt injection, outage/flag rollback; no secret content in logs.
- Integration: real pinned Meko datapack and restart; two real distinct agents with separate principals and actual inference/code work; cross-agent retrieval and source metadata, denial for unauthorized private namespaces/tenant/project, forged IDs, credential expiry, DLP, promotion approval and revocation races, cache invalidation, deletion/hold, provider failure, no preapproval execution or agent self-approval.
- Keep existing unit/integration/security/dependency CI gates unchanged; add offline tests by default and clearly opt-in actual Meko/agent integration with recorded executed/skipped counts, no skipped or mocked acceptance claim. Publish reproducible pinned install, local/free model config, scoped auth, examples, sample synthetic standards/ADR/fixture, runner and benchmark report, architecture and sequence diagrams, security trade-offs, recovery and cleanup. A clean clone run with no paid service is a gate.
- Workflow: confirmed merge and green main → fresh branch → one bounded deliverable → targeted and full applicable checks → PR with evidence and no unrelated changes → verify all required GitHub checks/review → fix verified failures and retest → merge only when allowed; repeat. No direct main pushes, bypassed checks, or automatic privileged model execution.

## Judging alignment and demo

The official scoring rubric is 30% Meko use, 25% usefulness, 20% implementation, 15% novelty, 10% presentation. Address the Meko breadth with the approved datapack, learning, knowledge, memory, redacted conversations, artifact references, decision evidence and verified infrastructure capabilities; avoid unsafe broad data collection solely to score points. Show the practical reduction in repeated engineering work (metrics), functioning real clients and clean CI, governed portable memory as differentiation, and concise reproducible documentation. Map each rubric category to timestamps, commit paths and evidence in the final submission packet.

Suggested recording (4:45, actual timing verified before submission):
- 0:00–0:30: problem, synthetic project and matched baseline.
- 0:30–1:15: agent A designs feature, learns a prior failure/ADR or convention; independent approval, Meko record with provenance.
- 1:15–2:15: fresh agent B on same datapack retrieves the decision without copied instructions, writes code, tests.
- 2:15–3:05: review uses shared standards; show normal approved merge in demo repo, fresh-session retrieval and persistent record.
- 3:05–3:45: show private/unauthorized retrieval denied, trace, revocation and no bypass of human approval.
- 3:45–4:30: actual before/after metrics with all five dimensions, quality/no-cost notes; link reproducible source.
- 4:30–4:45: clear value and limitations, verified submission assets.

Do not substitute a prerecorded fake interaction for real runs. Preserve actual trace/test logs, reproducible setup and honest evidence of limitations.

CC.03u adds [durable native PostgreSQL dispatch intents](contextcon-cc03-postgres-dispatch-intents.md): fresh native authorization and one append-only effect reservation per operation and kind, committed before returning the target; restart/concurrent replay denial, redacted evidence and no automatic retry. External fencing, actual provider gateway and deployment remain gated.

CC.03v adds [native PostgreSQL Meko write gateway composition](contextcon-cc03-postgres-write-gateway.md): explicit pinned loopback MCP transport, durable intent reservation, fresh authorization at every effect, bounded positive wire observations and mandatory independently reviewed recovery/reconciliation even on a positive response. Live provider semantics, external fencing, supported deployment and two-agent acceptance remain gated.

CC.03w adds [native durable wire checkpoints](contextcon-cc03-postgres-wire-checkpoints.md): ordered append-only intent-bound preparation, POST/deletion starts and redacted positive observations, with independently authorized read-only progress inspection after interruption. Actual independent provider observation, externally enforced fencing, supported deployment and two-agent acceptance remain gated.
