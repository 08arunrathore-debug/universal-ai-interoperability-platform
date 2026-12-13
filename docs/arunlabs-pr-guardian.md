# ArunLabs PR Guardian

## What is installed

The trusted-main Actions workflow `ArunLabs PR Guardian` reacts to completion of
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
3. Under Settings > Secrets and variables > Actions > Variables, set
   `GUARDIAN_AUTOMERGE` to `true` only after the rules and credential are
   configured and the review smoke test passes.
4. Add the `guardian-automerge` label to a specific eligible PR to authorize
   unattended merge. Without the label, the merge controller refuses to merge.
   For a newly labeled PR whose CI has already completed, dispatch the
   Guardian workflow from main with its PR number. No merge on fork/draft PRs.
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

All model calls are local to an ephemeral hosted runner. Large patches,
binary changes, unavailable source, missing models and ungrounded output
are conservatively rejected. AI output never becomes executable instructions.
The current rollout does not install Ruff, Bandit, Radon, mypy, Gitleaks,
or coverage gates. Add reviewed pinned tools and baseline policies in a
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
cyclomatic complexity or measured runtime performance. External linters,
coverage baselines, full secret scanning and dependency vulnerability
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
