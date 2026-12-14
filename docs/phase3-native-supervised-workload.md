# Supervised native workload listener (partial)

The native_workload_service module and illustrative deploy/native-workload.service
provide a separate opt-in loopback TLS 1.3 listener for native workload
knowledge, promotion review/read paths, ingestion and discovery. It is not
the human content, task, brokered action or outbox service. No service is
installed or started automatically.

Use the same private JSON format and operator provisioning procedure as
[the supervised human content listener](phase3-native-supervised-content.md),
with these required differences:

- Use a separate non-root uaip-workload user, mode-0700 directory, distinct
  credential files, audit/registry database and port (e.g. 8766).
- The roles object must contain exactly knowledge, promotion and ingest;
  each has a distinct preprovisioned PostgreSQL runtime role and password_file.
- Add client_ca, an absolute private file with the approved client trust
  anchors; it must be distinct from the other configured files.
- Map only reviewed OAuth service subjects to native service principals.
  Use a dedicated workload audience and independently reviewed certificate
  enrollment. No enrollment from requests or automatic token mapping.
- Initialize the private local audit/registry database and provision pins
  offline using the existing WorkloadRegistry administration mechanism.
  The launcher rejects a missing or empty certificate registry. Revocation
  stays a live registry operation. Owner preflight, native role grants,
  membership, namespaces and service principal attributes are separate.

The launcher reuses guarded verify-full connections and periodic readiness
from the existing deployment layer. The tested VerifiedH11Protocol
extracts authenticated client certificate metadata from the TLS channel;
proxy headers are disabled. Application routes require both a registered
certificate and matching OAuth identity. GET /readyz deliberately needs
a live enrolled certificate mapped to a configured principal, but does
not require OAuth or return diagnostic data. This permits private
certificate-authenticated probes without minting tokens. Neither spoofed
headers nor a CA-valid but unregistered certificate suffice. A failed
runtime check still latches requests closed. No automatic restart.

The required disposable PostgreSQL job exercises the actual launcher
over TLS 1.3 with real certificate-verified PostgreSQL connections,
mocked introspection, a scoped knowledge request, mismatched OAuth
principal, missing OAuth, missing and unregistered certificate,
certificate revocation and authenticated readiness. No paid service or
real external action is used. Semantic embedding and organization
service profiles, remaining execution listeners, production systemd,
host egress controls, real IdP and independent monitoring remain open.
