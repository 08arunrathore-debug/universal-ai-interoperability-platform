# Supervised recovery witness deployment

The operator-only service entry point is
`python -m platform_core.recovery_witness_service`. It runs the existing
mutual-TLS checkpoint transport against a separately administered witness.
The repository includes an illustrative Linux systemd unit at
`deploy/recovery-witness.service`. No host, account, certificate, firewall
or service is provisioned automatically.

## Independent host preparation

Provision a dedicated non-root service account and the reviewed,
dependency-locked Python environment on the witness host. Keep the witness
database and TLS files outside the platform and acceptance-ledger recovery
domains. Initialize the authoritative witness separately using the signed
baseline procedure. Do not create a replacement witness on startup.

The service account must own the config, database, leaf certificate, TLS
private key and client CA bundle. Use mode 0700 for their containing
directories and mode 0600 for all these files. No symlinks or hard links
are accepted. The leaf certificate and key must match; the certificate
must be currently valid. The TLS private key must be usable without an
interactive passphrase prompt. Protect the dedicated account and its files
through independent OS access controls. The checkpoint signing private
key is never installed on the witness host.

Provide a strictly parsed JSON config with exactly these fields. All
uppercase placeholder values below must be replaced by independently
approved values before use; this example is not a deployable config.

```json
{
  "version": 1,
  "bind": "127.0.0.1",
  "port": 8443,
  "witness_path": "/var/lib/uaip-witness/witness.sqlite",
  "ledger_id": "LEDGER_ID_HEX",
  "checkpoint_public_key": "RAW_ED25519_PUBLIC_KEY_HEX",
  "baseline_digest": "BASELINE_DIGEST_HEX",
  "minimum_digest": "INDEPENDENT_LATEST_MINIMUM_DIGEST_HEX",
  "certificate": "/var/lib/uaip-witness/server.pem",
  "key": "/var/lib/uaip-witness/server.key",
  "client_ca": "/var/lib/uaip-witness/client-ca.pem",
  "reader_pins": ["READER_CERTIFICATE_SHA256_HEX"],
  "publisher_pins": ["PUBLISHER_CERTIFICATE_SHA256_HEX"]
}
```

All digests and the public key are 64 lowercase hexadecimal characters.
The bind address must be an explicit loopback or RFC 1918 IPv4 address;
wildcard and public addresses are rejected. The port must be between
1024 and 65535. Set a private reachable address for an independent host.
Both lists must be explicit, disjoint and collectively nonempty; a
publisher may also perform read operations. Duplicate and unknown config
fields, duplicate pins, relative paths, nonprivate files, and config
larger than 32 KiB fail closed.

## Startup and lifecycle

Run as the dedicated service account:

```sh
python -m platform_core.recovery_witness_service check --config /var/lib/uaip-witness/service.json
python -m platform_core.recovery_witness_service serve --config /var/lib/uaip-witness/service.json
```

The check command verifies the existing witness identity and signed
history against the independently provisioned minimum digest, then
validates the TLS configuration. It does not bind a socket or mutate
the witness. The serve command repeats preflight before binding and
reports readiness only after successful binding and signal handler
installation. Failures produce a sanitized message and nonzero exit.
No private config, certificate material or database exception is logged.

SIGTERM and SIGINT request shutdown after the current request; the
service closes its listening socket on exit. Configure a supervisor
stop deadline because the transport's inactivity timeout is not an
absolute request deadline. The example systemd unit restricts privileges,
filesystem writes and address families, and intentionally does not restart
automatically after an uncertain failure. Review the paths, service user,
network rules and sandbox constraints before installation. Do not enable
the unit until the independent trust and deployment checks have passed.

## Restart and operational verification

Preserve the latest verified checkpoint fingerprint in independently
protected storage. On each startup, provision the current minimum pin
from that storage, never from the witness being restarted. This startup
minimum is a preflight check, not a new persisted witness floor. Each
remote client must still supply its own current independently retained
minimum pin on every request. Protect the authoritative witness against
rollback and prohibit competing service deployments.

Check the authenticated endpoint with the approved RemoteWitness client.
Verify allowed reader access, rejected reader publication, signed
publisher publication, checkpoint persistence after restart, and
reconciliation after an interrupted request. Never rely on an unanchored
local mutation. Do not generate a fresh challenge to work around an
unknown publication outcome.

Seven new regression tests use the existing real loopback mTLS fixture
and disposable files, including configuration validation, read-only
preflight, stale pin, certificate mismatch and expiry, sanitized CLI
failure, occupied address, and an actual child process that publishes,
receives SIGTERM, restarts and verifies persisted history.

The systemd unit is a deployment example, not a validated installation.
CI exercises local subprocess lifecycle, not a separately administered
production host, actual systemd enforcement, certificate revocation
distribution, firewall rules, rate limits, absolute request deadlines,
or independent external pin storage. Those must be independently verified
before production use. No activation permission is conferred.
