# Reviewed Python dependency locks

These universal hash locks resolve Python 3.11 and newer. CI exercises the supported Linux Python 3.11–3.14 matrix; universal resolution is not evidence that every operating system/architecture is operationally supported.

- `dev.txt`: base/dev requirements, including optional provenance/tracing used by tests.
- `orchestration.txt`: base/dev plus the framework integration dependencies.
- `audit.txt`: base/dev plus gateway/framework/workload dependencies and pinned audit/bootstrap tools.

CI uses `pip install --require-hashes --only-binary=:all:` so package versions and accepted artifact bytes are explicit, and source distributions cannot trigger uncontrolled build dependency resolution. Pip 26.2 is bootstrapped separately before installation. The bootstrap itself and GitHub setup actions remain part of the build trust boundary.

To regenerate, install the generator version recorded in `manifest.json`, then run:

```sh
python scripts/refresh_dependency_locks.py --uv /absolute/path/to/uv
python scripts/check_dependency_locks.py
```

The generator uses an isolated environment/cache, explicit PyPI index, Python 3.11 lower bound, universal markers and package hashes. It uses the invoking installed interpreter for metadata, disables interpreter downloads and disallows source builds. It publishes output only after every resolution succeeds. Regeneration is an explicit operator action; there is no automatic dependency upgrade schedule. Review the version/hash diff, run all relevant tests and the strict vulnerability audit, then create a PR. Install/update in a fresh virtual environment; do not silently replace a running deployment's dependencies.

The manifest detects changed declared requirement inputs, generator source and lock-file bytes. It is a freshness check, not an independent signature or proof a dependency is safe. Source attestations bind the reviewed committed lock files to a workflow artifact. The advisory scan must continue to run because a locked version can acquire new vulnerability findings later. No advisories are ignored.
