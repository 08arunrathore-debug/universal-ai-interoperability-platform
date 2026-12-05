# Phase 3 dependency audit and source attestations

The dependency-audit workflow installs the reviewed universal/hash-locked base/dev and optional workload, gateway and orchestration set into a fresh Python environment, then runs pinned `pip-audit` with strict collection and the full test suite. Known vulnerabilities fail the job; no advisory IDs are ignored. A CycloneDX dependency SBOM/report is retained even when the audit fails. All referenced GitHub actions are pinned to full upstream commit IDs.

The main-branch source-bundle workflow first runs that audit, builds a deterministic gzip/tar from the committed Git tree and generates a release manifest containing the commit and SHA-256. Before upload, `gh attestation verify` checks the signed bundle against the expected repository, signer workflow, source commit/main ref and hosted runner. The bundle excludes untracked files, dirty edits and Git metadata. Committed files still require secret review. The workflow uses GitHub OIDC and the upstream build-provenance attestation action, with signing permissions limited to the main-branch release job. PR jobs receive no signing permission. No signing private key or AI credential is required.

Download the bundle from the successful **Attested source bundle** workflow run, then verify its GitHub attestation before use:

```sh
gh attestation verify uaip-source.tar.gz \
  --repo 08arunrathore-debug/universal-ai-interoperability-platform
```

Check the verified source repository, commit and workflow identity against the intended reviewed release. Compare the manifest digest locally; a standalone checksum is not proof of authenticity. The manifest itself is not separately attested: the signed subject is the source archive. Treat any failed/missing audit or attestation as a release failure.

Local bundle tests verify byte-for-byte reproducibility, committed-source selection, runtime-file exclusion and refusal to overwrite an existing artifact. The audit tool is installed in an isolated temporary environment; it does not modify the project runtime environment.

The [main-branch audit and attestation run](https://github.com/08arunrathore-debug/universal-ai-interoperability-platform/actions/runs/47469830914) completed successfully for commit `13614505`. The isolated local audit also reported no known vulnerabilities after upgrading pip to 26.2. P3.10 remains partial. This delivers an attested source artifact, not a packaged production application/container. Authoring requirement files remain ranged, but CI installs the reviewed hash locks with source builds disabled and checks their freshness. Advisory databases change, and Python dependency scanning does not inspect OS/container packages or prove absence of vulnerabilities. Production image scanning, deployment admission policy and independent acceptance remain outstanding. See [lock regeneration](../dependency-locks/README.md) and the [local acceptance scope](phase3-local-acceptance.md).

Upstream mechanisms: [pip-audit](https://github.com/pypa/pip-audit), [GitHub build provenance action](https://github.com/actions/attest-build-provenance), [GitHub artifact attestation verification](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations/using-artifact-attestations-to-establish-provenance-for-builds).
