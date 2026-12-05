# Pinned workload identities and native mTLS

A dedicated workload listener now requires verified TLS 1.3 client certificates **and** OAuth access tokens mapped to the same local principal. Certificate identity comes from the native server TLS connection, never a client-supplied HTTP header or model field.

## Identity and request boundary

The trusted registry pins a SHA-256 leaf-certificate fingerprint and exactly one `spiffe://...` URI SAN to a tenant/local user. The CA chain and client-certificate purpose are verified by the TLS stack with strict X.509 verification. Every request checks certificate validity dates, current registry enablement and principal suspension, including requests on an existing keepalive connection. Common names and forwarded certificate headers cannot substitute for the pinned URI/fingerprint.

OAuth verification, exact issuer/subject mapping, token scopes, current membership and project policy remain separately required. A valid certificate with another principal's token is denied. Once a principal has a workload registration, bearer-only resource and remote-MCP listeners reject that principal, including after certificate disablement; this prevents downgrading to the ordinary OAuth listener. Current remote MCP/A2A adapters do not forward native verified certificate context and therefore cannot serve enrolled workload principals yet.

The listener uses a connection-local Uvicorn H11 adapter to attach a typed verified peer to the ASGI scope. Its protocol dependency is pinned to Uvicorn 0.55.0; unsupported versions fail configuration. There is no trust in proxy certificate headers and no insecure fallback when TLS metadata is absent. This is a pinned URI/certificate registry, not a full SPIFFE/SPIRE federation or SVID issuance implementation.

## Private operator setup

Install the tested server dependency:

```sh
.venv/bin/python -m pip install -r requirements-workloads.txt
```

Provision the existing OAuth identity mapping/membership first, then register the public client certificate and exact URI:

```sh
.venv/bin/python -m platform_core.workload_identity provision \
  --db /PRIVATE/hub.sqlite --certificate /PRIVATE/client.pem \
  --uri spiffe://company.example/workload/worker --tenant TENANT --user WORKER
```

The public certificate file uses the same private file/directory guards as operator configuration; the client private key is not read or registered by this command. Start the dedicated listener with the existing enterprise settings and server identity/client trust bundle:

```sh
.venv/bin/python -m platform_core.workload_server --config /PRIVATE/enterprise.json \
  --certificate /PRIVATE/server.pem --key /PRIVATE/server.key \
  --client-ca /PRIVATE/client-ca.pem --port 8766
```

The listener binds only to 127.0.0.1. External ingress must preserve end-to-end TLS with TCP passthrough; terminating TLS and forwarding certificate headers is intentionally unsupported. Server certificates must match the client's intended host. Server identity/trust files must be private regular files. Encrypted server keys are rejected without an interactive passphrase prompt; a production key-loading integration remains operator work. Forwarded headers and access logging are disabled.

Disable or explicitly re-enable a pin using its lowercase, colon-free SHA-256 fingerprint:

```sh
.venv/bin/python -m platform_core.workload_identity disable --db /PRIVATE/hub.sqlite --fingerprint FINGERPRINT
```

Rotation registers a new certificate and disables the old one. Deprovisioning disables all pins for that principal. Restoring suspension/identity/membership does not re-enable historical certificates. Private-key generation, CA operation, automatic certificate rotation, remote worker enrollment and hardware-backed key protection remain external/deployment work. SCIM/HMAC integration endpoints retain their separately configured administrative credentials; they are not universal mTLS workload channels.

## Verification

Real local tests generate a private CA and server/client certificates, perform HTTPS handshakes and confirm valid same-principal access, token-principal mismatch denial, missing-client-certificate rejection, keepalive revocation, header-spoof rejection and bearer-listener downgrade rejection. Registry tests reject expired/ambiguous/wrong-URI peers; remote-MCP tests reject enrolled workload tokens. The temporary certificates/listener are removed after testing. Tests do not establish production PKI/SPIRE operation, remote-worker mTLS or independent TLS/security certification.
