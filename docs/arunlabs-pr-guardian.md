# ArunLabs PR Guardian

## Temporary suspension

The automated Guardian reviewer, PR comments and merge controller are paused.
The full workflow, including the Bandit and Radon setup changes, is retained
as an inactive template at `.github/review/arunlabs-pr-guardian.workflow.yml`.
GitHub Actions does not run this file from that location. Reinstallation must
be independently reviewed and must re-verify branch rules and credentials.
Normal Python, dependency and live integration CI remains active, including
the real Ruff, Bandit and Radon smoke tests. No existing CI gates are removed.
If an administrator previously required the Guardian status in a ruleset,
that individual requirement must be removed or replaced before the pause;
all other required checks and review rules should remain in force.

## What is installed (when reactivated)

When reactivated, the trusted-main Actions workflow `ArunLabs PR Guardian` reacts to completion of
the three existing PR CI workflows and can also be dispatched manually for
one PR. It checks the latest exact-head workflow/job inventory (14 jobs), rejects
skipped or failed required jobs, and reports a single updated PR comment.
The local checksum-pinned Ollama release and digest-pinned llama3.2 model
are the same reviewed runtime/model used by existing integration CI. No
paid inference key or external AI review service is required.

The reviewer reads bounded GitHub diff and source text at exact commit IDs,
never executes the PR's code with a privileged token, syntax-checks changed
Python via AST, checks for accompanying tests, and applies
`.github/review/guardian-policy.md` to business logic, correctness, security,
performance, maintainability, tests and architecture. The model must supply
structured, patch-grounded evidence; incomplete reviews, uncertain categories,
medium/high/critical findings, missing diffs and model failures block automatic
merge. Reports include severity, file, diff location and suggested correction.
The deterministic review additionally compares AST findings against the base
commit and checks added patch lines for recognizable credential formats. It
is a bounded review, not whole-repository proof, a full static analyzer,
coverage measurement or a substitute for human review.
The small local model may miss defects or over-report concerns.

## Enable safe automatic merging (owner configuration)

Do not turn on automatic merge until the workflow is merged into main,
an observed manual review run succeeds, and the following settings are
verified. The repository already permits merge commits and native auto-merge;
the controller uses the regular GitHub merge API with an exact head SHA,
not an admin override. It requires all of the following:

1. Under Settings > Rules > Rulesets, create an active branch ruleset targeting
   main (or safely extend the existing one). Require a pull request, require
   branches to be up to date before merging, require all status contexts
   below and prohibit force pushes and deletion. Do not grant bypass to the
   Guardian identity. Select the expected GitHub Actions source when the
   UI supports it. Preserve any stronger existing rules. Require independent
   human review for security-sensitive changes according to repository policy.
   Do not enable the merge controller on an unprotected branch.
2. Under Settings > Environments, create `guardian-merge`. Restrict
   deployment branches to the protected main branch only (not PR or arbitrary
   branches). Store `GUARDIAN_MERGE_TOKEN` as an **environment secret**, not a
   repository-wide secret. Use a dedicated non-bypass bot identity and a
   repository-scoped fine-grained token with Contents write, Pull requests
   read, Actions read, Checks read, Commit statuses read and Metadata read.
   Choose a short expiry and rotate it. Never place the token in code,
   workflow output or chat. A GitHub App is preferable long-term; installation
   tokens are short-lived and need a separate minting integration, not a
   static stored installation token. Do not use an admin token or the default
   Actions token for merge: push CI must run after a merge.
3. Automatic merge is enabled by default for all eligible PRs; no per-PR
   label or opt-in is required. Set `GUARDIAN_AUTOMERGE=false` to pause
   unattended merges. Missing credentials and unverified rules always block.
4. For an eligible PR whose CI has already completed, dispatch the Guardian
   workflow from main with its PR number if no fresh review exists.
   No merge on fork/draft PRs.
   Security, workflow, dependency, recovery, authorization and other
   sensitive changes always require manual review and merge.

Required status contexts (use the exact check labels observed on GitHub;
if job names differ, update the trusted policy in a manually reviewed PR):

- test (3.11)
- test (3.12)
- test (3.13)
- test (3.14)
- orchestration (3.11)
- orchestration (3.14)
- postgres-integration
- docker-runtime-integration
- audit
- bubblewrap-integration
- temporal-server-integration
- codex-host-integration
- vault-integration
- ollama-injection-integration
- ArunLabs PR Guardian / review

The merge job re-reads the PR, checks current head and base, exact CI jobs,
additional check runs/statuses, active strict ruleset and mergeability.
It refuses missing credentials, stale checks, missing rules or merge
conflicts. GitHub must enforce the rules atomically at merge time; do not
give the merge identity bypass rights. The non-default token permits
existing main push CI to run. Inspect the main push workflow after initial
activation. A failed post-merge check requires human remediation, not an
automatic revert.

## First rollout and limitations

Start in review-only mode (the default). Run a small documentation/test PR
and inspect the generated comment and review context before adding the
required review rule. A failed or oversized automated review needs a
reviewed correction or a separately governed human exception; never
disable security checks to make a PR green. The review status is bound to
head and base. When main advances, rerun the Guardian for a fresh review
after updating the PR and passing CI. Manual dispatch is also the fallback
when GitHub does not associate a workflow_run with a PR. A merge request
will not start merely because a label was added after CI finished.

All model calls are local to an ephemeral hosted runner. Patches outside the complete bounded inventory, binary changes, unavailable
source, missing models and ungrounded output are conservatively rejected. AI output never becomes executable instructions.
The current rollout includes pinned Ruff checks. Dedicated Bandit and Radon checks are also integrated; mypy, Gitleaks
and coverage gates are not yet installed. Add reviewed pinned tools and baseline policies in a
separate PR before extending auto-merge to higher-risk code. GitHub settings,
model quality, environment permissions, workflow trigger association and
post-merge behavior must be verified in the actual repository before
enabling unattended merges. No secret is generated or provisioned by this PR.

References: GitHub secure-use reference, workflow-run and GITHUB_TOKEN
documentation, branch rules REST API, environment deployment protection.

## Deterministic quality rules

The Guardian now runs a standard-library-only, non-executing analysis on
bounded source snapshots from the exact base/head and complete PR patches.
Reports distinguish deterministic rules from AI suggestions.

| Rule | Severity | Check |
|---|---|---|
| SEC001 | Critical | Added recognizable credential/private-key pattern |
| SEC002 | High | Dynamic eval/exec |
| SEC003 | High | Subprocess calls enabling shell=True |
| SEC004 | High | Recognized HTTP client calls explicitly disabling TLS verification |
| SEC005 | High | Unsafe pickle/dill deserialization |
| TEST001 | High | New recognized test skips or expected-failure mechanisms |
| REL001 | Medium | Bare exception handler |
| QUAL001 | Low | Functions exceeding 15 branch constructs or 100 lines |

Python syntax, bounded AST size and base comparison failures stop review.
A multiset comparison of structural fingerprints avoids repeating unchanged
preexisting findings despite line shifts and detects additional occurrences.
Critical, high and medium findings block unattended merge; structural
complexity suggestions are advisory. Credential patterns are never printed
as evidence. Suspected credentials in added lines block model review, and
recognized patterns elsewhere in the review context also prevent sending
that context to the local model. PR comment text and PR metadata passed to
the model are redacted on a best-effort pattern basis.

The checks are conservative heuristics, not complete data-flow analysis.
Alias resolution is approximate, intentional integration skips and
synthetic credentials can require manual review, and branch counts are not
cyclomatic complexity or measured runtime performance. Ruff adds a dedicated lint, security and complexity rule inventory.
Coverage baselines, full secret scanning and dependency vulnerability
analysis remain separate checks. Existing required CI is unchanged.
Nine deterministic-analysis and gate integration regressions are included.


## Review diagnostics and lifecycle

The Guardian distinguishes waiting for required CI, review running, review
passed, changes required, and review passed with independent manual merge
required. The check status remains pending until review actually finishes.
The Actions job summary includes the same report as the PR comment.

Failures use stable sanitized diagnostic codes, including MODEL_UNAVAILABLE,
MODEL_TIMEOUT, MODEL_HTTP, MODEL_RESPONSE, MODEL_TRUNCATED, MODEL_INCOMPLETE,
REVIEW_JSON, REVIEW_SCHEMA, REVIEW_EVIDENCE, CONTEXT_SECRET, PATCH_SCOPE,
PATCH_INCOMPLETE, SOURCE_UNAVAILABLE, STATIC_ANALYSIS, MODEL_SETUP and
INTERNAL_REVIEW. File-scoped failures identify the affected file. Raw provider
errors, model output and response bodies are not logged or copied into comments.
Completed findings from other files remain visible if one file cannot be
reviewed. A failure or incomplete result still prevents unattended merging.

The local model is requested to return JSON constrained by the review schema.
The Guardian independently validates every category and finding against the
patch; constrained output is not a substitute for evidence validation.
A successful workflow run is not proof that every review passed: inspect the
commit status, PR comment and Actions job summary. No automatic merge policy
has been relaxed.


## Bounded chunked reviews

Complete unified diffs up to 96,000 UTF-8 bytes per file and 192,000 bytes
across the PR are supported, subject to the existing 16-file limit and an
overall maximum of 24 review chunks. Each chunk is at most 6,000 bytes,
preserves every original diff line and its old/new coordinates, and
carries its index and total. Hunk counts and GitHub's added/removed line
inventory are checked before any approval. A single oversized line,
truncated patch, malformed hunk or exceeded chunk budget requires manual
review. Deterministic checks still analyze whole bounded source snapshots
(maximum 65,536 bytes); chunking is not a bypass for those limits.

The pinned model uses a 16,384-token context with a conservative 12,000-byte
combined policy/prompt bound. Each request is limited to 180 seconds and
the job to 90 minutes. A failed, truncated, uncertain or unreviewed chunk
prevents unattended merging. Successfully validated findings from other
chunks are retained with global line locations; failures identify the
chunk. Chunking cannot prove cross-file or cross-chunk business correctness.

## Automatic merge configuration (current)

PR comments enumerate required CI, the review result, automatic merge state,
sensitive paths, mergeability, current base, extra
checks, required main rules, independent review, the protected environment,
no-bypass attestation and credential verification state. Configuration
blockers do not masquerade as AI findings. The review job cannot see the
merge secret and reports its credential state as unverified. The protected
merge job rechecks the full inventory with its actual credential immediately
before using the exact-head merge API.

Repository administrator setup (do not share any token in a PR or chat):

1. Create a dedicated GitHub account with repository Write access only.
   It must not be the repository owner or have Admin/Maintain or ruleset
   bypass privileges. Create a short-lived fine-grained PAT for only this
   repository: Contents write, Actions read, Pull requests read, Checks read,
   Commit statuses read, Metadata read. GitHub must actually grant the
   Contents write permission; a read-only audit cannot prove it.
2. Create environment `guardian-merge` with a custom deployment branch
   policy consisting of exactly one branch pattern, `main` (no tag rules
   or wildcards). Put the PAT in its environment secret
   `GUARDIAN_MERGE_TOKEN`, not a repository-wide secret.
3. In an active main ruleset require a PR, block force pushes and deletion,
   require all 14 existing CI job contexts and
   `ArunLabs PR Guardian / review`, require the branch to be up to date,
   and choose GitHub Actions as the expected check source where supported.
   Do not grant the bot or its role a bypass. Dismiss stale reviews on push.
   Require at least one independent approving review globally, or enable
   required CODEOWNERS review to permit ordinary PRs to merge unattended.
   In the latter case add a real independent reviewer with Write access,
   distinct from the merge bot, and append the following exact final block
   to `.github/CODEOWNERS` (replace the placeholder with their GitHub login;
   do not commit a placeholder as an owner):

   ```text
   /.github/ @INDEPENDENT_REVIEWER
   /scripts/ @INDEPENDENT_REVIEWER
   /tests/test_pr_guardian* @INDEPENDENT_REVIEWER
   /docs/arunlabs-pr-guardian.md @INDEPENDENT_REVIEWER
   ```

   GitHub must recognize the reviewer as an eligible code owner. The
   reviewer cannot approve their own PR. Guardian-related paths always
   require manual merge independently of these repository rules.
4. Set repository Actions variable `GUARDIAN_MERGE_ACTOR` to the dedicated
   bot login, and `GUARDIAN_REVIEWER` to the independent reviewer login
   when using the CODEOWNERS option. After inspecting actual bypass actors
   and expected check sources, set `GUARDIAN_RULES_VERIFIED=true` as an
   administrator attestation (not API proof of bypass settings).
5. After the workflow lands on main, manually run ArunLabs PR Guardian
   from main with mode `audit-configuration` and an open PR number.
   Inspect the **Protected merge configuration and eligibility** Actions
   summary. This mode is read-only and never merges. It checks credential
   presence, identity, repository permissions evidence, required endpoint
   read access, main-only environment policy, active rules and PR gates.
   Resolve every configuration failure; PR-specific blockers can be
   expected for a sensitive or unreviewed PR.
6. Automatic merge is enabled by default for all eligible ordinary PRs.
   No label or per-PR opt-in is required. Use `GUARDIAN_AUTOMERGE=false`
   to pause; leave it unset or set it to `true` to enable it. Rerun
   Guardian in review mode if CI already finished. The merge job repeats
   all checks, including actual protected credential
   access, and GitHub atomically enforces branch rules when merging.

The repository administrator must configure credentials, rulesets and
reviewer identity through GitHub. The workflow does not create credentials,
change rulesets or grant itself permissions. A read-only audit verifies
observable settings but does not prove write scope, bypass exclusion or
actual review quality. The first approved merge and main push CI must be
observed before considering unattended merge operational.


## Dedicated Ruff analysis

Guardian pins Ruff 0.17.7 to the published Linux x86-64 wheel SHA-256
in `.github/review/ruff-requirements.txt`. Installation is binary-only,
hash-checked and dependency-free in a disposable runner virtual environment.
The pinned release is an explicit tool choice, not a claim that it is
vulnerability-free. Its version and hash require reviewed changes.

The analyzer reads the same exact bounded base and head Python source
snapshots as the existing AST scanner. It invokes Ruff with source on
standard input, a fixed file name, isolated configuration, no cache,
no automatic fixes, no inherited token or proxy environment, a 15-second
timeout, and explicit rule selection. It ignores inline noqa suppressions.
It never executes PR code or trusts PR-supplied lint configuration.
The selected rules are:

- High: F821, F823, S102, S301, S307, S501, S602, S506.
- Medium: F811, B006, B008, S608.
- Low: F401, F841, B018, C901.

High and medium new findings block unattended merging; low findings
are advisory. Diagnostic identities are hashed from rule, message and
source line, with multiset subtraction of the base inventory to tolerate
line shifts without hiding duplicate newly added findings. This conservative
comparison is not semantic equivalence; some edited preexisting lines
may be reported as new. Reports contain only trusted rule explanations,
severity, path and location, not raw tool output or source snippets.

A missing executable, version mismatch, timeout, malformed response,
inconsistent exit code or exceeded analysis budget fails closed with
LINTER_UNAVAILABLE. The Guardian workflow installs and smoke-tests Ruff
before performing the review. The existing Python 3.13 CI job also runs
the real executable smoke test, covering a clean source, new defect,
preexisting shifted defect, and an attempted noqa suppression. Unit
tests separately exercise failure handling, isolation and baseline logic.
No new CI job name is introduced and the 14-job required inventory remains
unchanged. Ruff includes selected Bandit-derived security checks and a
McCabe complexity rule; dedicated Bandit/Radon tools are described below. Coverage analysis
remains a separate planned check.


## Structured changed-line evidence

Each review chunk now supplies compact numbered diff rows. Only nonblank
added and deleted rows receive identifiers such as L1 and L2; context
lines and hunk headers are not valid finding anchors. The response schema
restricts evidence to identifiers from that exact chunk, and independent
validation resolves the chosen identifier to the original old/new line
coordinate. No copied source snippet is necessary. Fabricated references,
malformed responses and uncertain review categories remain blocking.
A valid identifier anchors a finding but does not establish its semantic
correctness; a diagnostic definition, test fixture or documented example
must not be treated as evidence of a runtime failure. The policy explicitly
requires the model to distinguish these cases.

The previous PR review reported REVIEW_EVIDENCE across multiple chunks
and mistook the LINTER_UNAVAILABLE message definition for an actual error.
The Python 3.13 CI run instead verified installation and execution of the
pinned Ruff binary. Regression tests verify the new evidence protocol;
live model reliability requires confirmation after this trusted policy
change lands on main. No merge gate is bypassed.


## Dedicated Bandit and Radon analysis

Bandit 1.9.4 and Radon 6.0.1 are pinned to published wheel hashes, alongside
their complete explicitly pinned dependency inventory. Shared dependency
hashes are taken from the reviewed audit lock. Installation is binary-only,
hash-checked, dependency resolution disabled, and followed by pip check.
Sources for the newly pinned wheel checksums:

- https://pypi.org/project/bandit/1.9.4/#files
- https://pypi.org/project/radon/6.0.1/#files
- https://pypi.org/project/stevedore/5.6.0/#files
- https://pypi.org/project/mando/0.7.1/#files

The Guardian validates executable identity and analyzes bounded source
snapshots in a disposable directory, using a fixed filename, explicit
arguments and a minimal environment without GitHub tokens or repository
configuration. Each invocation has a 20-second timeout and bounded output
validation. PR code is parsed, not imported or executed.

Bandit selects B102, B110, B112, B301, B307, B324, B501, B506, B602 and
B608, covering dynamic execution, swallowed exceptions, risky
deserialization, weak hashing, TLS verification, YAML, shell and SQL
construction risks. Inline nosec suppression is ignored. Medium/high
severity findings with medium/high confidence block automatic approval;
low-confidence findings are advisory. Radon reports newly introduced
function or method cyclomatic complexity above 10 as advisory. Class
aggregate scores and nested closure coverage are not equivalent to full
function coverage. These tools do not prove business correctness.

Findings use hashed multiset comparison against the exact base snapshot.
Unchanged baseline issues shifted by edits are not reported again;
duplicate additions and worsened complexity are reported. Raw source
and raw analyzer messages are not included in findings. Malformed,
missing, unsuccessful or oversized inventories block with
METRICS_UNAVAILABLE. Tests cover real binary installation, clean and
unsafe fixtures, complexity, suppression and baseline regression.
The existing Python 3.13 CI job runs the real smoke test; no required
job names or merge prerequisites are removed. The trusted Guardian
workflow also installs and verifies both analyzers before AI review.
Coverage regression analysis and broader cross-file business review
remain pending.
