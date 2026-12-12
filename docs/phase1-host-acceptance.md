# Independent AI host acceptance (P0.09, P0.10, P1.16)

The [host acceptance harness](../platform_core/host_acceptance.py) prepares a
disposable local test workspace and verifies persisted cross-host exchange
evidence. It does not start AI products or certify independent host identity.
The SDK integration regression validates the harness only.

## Setup

On a trusted Linux machine with the locked Python environment and three
independently installed AI products, choose a **new** directory inside a trusted
private parent. Example host assignments are Codex (A), Claude Code (B), and
Cursor (C); D is an isolated-tenant negative control, which may use any host.
Registration labels are declarations, not attestation. Use synthetic data only.

```sh
python -m platform_core.host_acceptance prepare --directory /PRIVATE/host-test
```

The directory (0700) contains a private database and JSON files (0600). Each
host-X.json contains a stdio server configuration and application ID.
Adapt only the MCP configuration to the actual client's supported syntax,
preserving its tenant, project, user and Python path. Start each host with its
own config and call application_check_in with its own application ID. Record
product name/version and actual tool results independently. Do not give hosts
access to the operator plan or other clients' configurations. The same-user
local OS is trusted; the harness is not a sandbox. Never use real project data.

## Exchange sequence

Open operator-plan.json privately. Define TAG as acceptance- followed by run_id.
Do not pass the original/revised content, resource IDs or expected receipt to B
or C; they must discover resources through their own MCP tools.

1. A: context_publish summary TAG, content original; record returned ID and hash.
2. B: context_search query TAG, then context_get the discovered revision.
   Create handoff_create with summary TAG, instructions "Synthetic test only.",
   context_refs containing the discovered context_id and version 1.
   Use artifact_publish with title TAG and content_base64 equal to the base64
   encoding of the original content actually retrieved. Do not copy it from A.
3. A: append revision using context_publish, same summary TAG and context_id,
   expected_version 1, content revised from the operator plan.
4. C: discover the handoff and artifact via handoff_list and artifact_list,
   retrieve both, then retrieve the pinned context and latest revision.
   Verify decoded artifact equals pinned context. Publish a receipt through
   context_publish with summary TAG-receipt and content consisting of the
   pinned context hash, latest context hash, and artifact hash in that order,
   separated by exactly one newline (no trailing newline).
5. D: context_search TAG returns no results. For a deliberate negative test
   only, give D the actual context ID and version from A; context_get must fail.
   Record both results. D must not create data.
6. While C is connected, downgrade its membership to viewer, verify a publish
   is denied and pinned read still works, then revoke membership and verify
   a further read fails. Record actual tool results, not a verbal assertion.

Trusted operator commands for step 6:

```sh
python -m platform_core.identity_cli set-role --db /PRIVATE/host-test/acceptance.sqlite --tenant shared --project acceptance --user c --from-role writer --role viewer
python -m platform_core.identity_cli revoke-membership --db /PRIVATE/host-test/acceptance.sqlite --tenant shared --project acceptance --user c
```

## Evidence review

Stop hosts and run:

```sh
python -m platform_core.host_acceptance review --directory /PRIVATE/host-test
```

The review reads only the private plan and SQLite snapshot. It checks both
publisher revisions and hashes, the pinned handoff, derived artifact, reader
receipt, absence of unexpected context writes and cross-tenant data, final
membership grants, principal-bound check-ins and matching mutation audit
records. It returns exit 0 for database evidence passing, 1 for incomplete
evidence, 2 for invalid workspace. No payloads or credentials are printed.

A passing database review **does not prove** distinct AI products performed
the calls, independent discovery, reads, or denied operations; trusted
operators can manipulate SQLite and all clients share a trusted OS. The report
always labels independent_host_acceptance unverified. Separately retain a
sanitized operator record with run date, each actual product/version, transport,
check-in, observed results of steps 1–6, and database review output. Do not
record tokens or unrelated data. Review real-product results before changing
roadmap acceptance status. A live remote OAuth/TLS check is still separate.

The test suite exercises this workflow with four actual SDK stdio subprocesses,
including denial tests; it does not use AI products. Clean up by stopping hosts
and deleting only the dedicated disposable workspace after reviewing evidence.
