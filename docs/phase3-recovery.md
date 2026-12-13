# Phase 3 encrypted backup and recovery

Install `requirements-provenance.txt` for the cryptography dependency. Trusted operators can create AES-256-GCM authenticated encrypted SQLite snapshots and restore them into a new private file. The live source is opened read-only, SQLite's backup API includes committed WAL state, and integrity/foreign-key checks run before publication. Snapshot size is bounded to 512 MiB and copying has a finite deadline. Fresh random nonces are generated for every backup.

Create and separately protect a random 32-byte key file in an owned private directory (mode 0700), with the key file mode 0600. Never place that key beside off-host backup copies. Example commands:

```sh
.venv/bin/python -m platform_core.recovery backup \
  --source /private/hub.sqlite --output /private/snapshot.enc --key-file /private/recovery.key
.venv/bin/python -m platform_core.recovery restore \
  --source /private/snapshot.enc --output /private/recovered.sqlite --key-file /private/recovery.key
```

Both inputs must be private owned regular files with one link; symlink paths are rejected. The destination must not exist and its parent must be private. Publication refuses replacement atomically. Wrong keys, tampered/truncated ciphertext or failed database checks produce no restored database. Temporary plaintext snapshots are mode 0600 inside a mode-0700 temporary directory and are removed after use. Filesystem deletion is not secure erasure.

Restore always quarantines recovered state: remove memberships/tenant administrators and signed provenance admissions; disable identity aliases, workload certificates, credential bindings, agents and model deployments; cancel nonterminal tasks; mark accepted external actions unknown (pending approvals cancelled); clear pending task outbox deliveries and SIEM claims; conservatively mark held task costs unknown. A recovery audit is recorded per project. Existing content is preserved. No automatic reactivation or retry occurs.

Recovery drill:

1. Isolate/stop old application and worker instances; fence old hosts and rotate compromised credentials upstream.
2. Copy an encrypted snapshot and its separately recovered key into a new private recovery host/directory.
3. Restore to a new path. Keep serving/worker processes stopped.
4. Reconcile current IdP/directory status, suspensions, signing-key revocations, Vault versions, policies and upstream external effects against authoritative systems. Backup data may predate revocation or deletion.
5. Explicitly restore only approved identities, memberships, trusted descriptors and model/credential bindings. Reconcile unknown costs/actions; never replay an ambiguous effect blindly.
6. Validate content integrity and authorized read/write behavior, then cut over to the recovered database. Retain the old source as evidence until the incident owner approves disposal.

Local tests demonstrate WAL-source recovery, preserved content, access/workload quarantine, running-task fencing and accounting, encryption, wrong-key/tamper rejection and no overwrite. P3.15 remains partial: off-host copies, key escrow/rotation, scheduled backups, point-in-time recovery, object/Vault backups, measured RPO/RTO and production disaster drills remain outstanding. No backup schedule is installed automatically.

## PostgreSQL recovery and operational acceptance

The SQLite procedure above remains a separate local recovery path. For the
native PostgreSQL archive, quarantine, controlled new-scope release,
failure drills and signed operational evidence tooling, see the
[recovery engineering acceptance record](recovery-engineering-acceptance.md).
Do not apply the SQLite identity restoration procedure to a historical
PostgreSQL project protected by permanent replay fences. Production gates
remain open for both recovery paths.
