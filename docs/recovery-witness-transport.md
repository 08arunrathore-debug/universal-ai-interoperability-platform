# Remote recovery checkpoint witness

This operator-only transport connects a private acceptance ledger to the
authoritative witness on an independently administered host. The existing
witness retains its transactional CAS and full signed-chain checks. No
public internet service, automatic activation or distributed transaction
is provided.

## Provisioning

For the supervised service entry point and strict configuration, see
[recovery-witness-service.md](recovery-witness-service.md).

- Deploy the SQLite witness on independent storage, with the baseline,
  ledger identity and checkpoint signing key authenticated out of band.
- Use a dedicated private network and dedicated certificate authority.
  Provision distinct server, publisher and read-only client certificates.
  The server certificate must match the configured DNS name or IP address.
  Protect private keys and certificate files with operator-only permissions.
- Configure SHA-256 fingerprints of the exact DER leaf certificates.
  Mutual TLS validates the chain and client certificate allowlists restrict
  access further. Only publisher certificates may submit checkpoints;
  readers may retrieve the latest checkpoint and inspect publication status.
- Retain the latest independently observed minimum checkpoint fingerprint
  outside both hosts. A trusted operator must manage certificate renewal,
  revocation, key rotation, firewall rules and the independent minimum pin.

```python
from platform_core.recovery_witness_transport import (
    WitnessHTTPServer, server_context, client_context, RemoteWitness,
)

# Independently administered witness host; use a trusted private bind address.
context = server_context(certificate=server_cert_path, key=server_key_path,
                         client_ca=trusted_client_ca_path)
with WitnessHTTPServer(
    (private_bind_address, witness_port), witness=witness, context=context,
    reader_pins=approved_reader_fingerprints,
    publisher_pins=approved_publisher_fingerprints,
) as service:
    service.serve_forever()

# Operator host.
context = client_context(certificate=client_cert_path, key=client_key_path,
                         server_ca=trusted_server_ca_path)
remote = RemoteWitness(
    trusted_host, witness_port, context=context, server_pin=trusted_server_pin,
    ledger_id=trusted_ledger_id, public_key=trusted_checkpoint_public_key,
)
head = remote.latest(minimum_digest=independent_minimum_pin)
guarded = remote.open_guarded(ledger, minimum_digest=head.fingerprint())
# Perform one authorized mutation, independently review and sign the successor.
report = remote.publish_verified(
    ledger, signed_successor, minimum_digest=head.fingerprint(), consent=True,
)
# Retain the verified latest fingerprint independently before relying on results.
```

The protocol uses fixed POST endpoints for latest, publication and status,
TLS 1.2 or later, certificate hostname verification, explicit server leaf
pinning, strict length and media-type checks, canonical signed checkpoint
bytes (up to 7 MiB), and an explicit minimum fingerprint on every operation.
The witness verifies the minimum inside the same transaction as publication
or status. The client verifies the signature and ledger identity of every
returned checkpoint and the exact fingerprint of a publication result.
There are no redirects, environment proxy discovery or automatic retries.
Errors do not disclose underlying database exceptions or evidence.

## Unknown outcomes and deployment limits

Retain the signed proposal and independent minimum pin. If a request fails,
inspect `remote.publication_status(signed_successor, minimum_digest=pin)`;
do not assume that a transport failure means a write did not commit.
Recheck authoritative witness state and exact local ledger state before
relying on any result. Freeze competing writers until the successor is
published and independently pinned. The server authenticates access,
not external evidence truth; a signed proposal is still subject to CAS.

This intentionally small single-request-at-a-time service uses socket
timeouts (inactivity bounds, not an end-to-end request deadline). Deploy it
only on a restricted network with independently enforced connection limits,
rate limits, request deadlines, process supervision and storage monitoring.
It is not a hardened public gateway. A trusted TLS endpoint and current
minimum pin remain essential; neither TLS nor signatures prove freshness
if both witness and external pins are rolled back. The protocol does not
supply distributed consensus, cross-store atomicity or automated certificate
revocation distribution. Actual independent-host deployment, certificate
lifecycle and operational acceptance must be validated separately.

Seven regression tests exercise actual loopback TLS with ephemeral CA,
server and client certificates, permission separation, publication/status,
minimum-pin enforcement, invalid certificate trust, malformed requests
and an injected lost publication acknowledgement. No production credentials
or external network are required.
