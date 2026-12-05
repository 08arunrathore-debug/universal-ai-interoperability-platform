# Phase 3 outbound destination controls

The default outbound transports for GitHub, n8n, Vault KV and OAuth introspection use `EgressTransport`. Each instance permits exactly one configured URL. It rejects destination/path/query changes, credentials in URLs, redirects (at the client), inherited proxies, and network retries.

DNS answers are validated together before connecting. A mixed answer containing a forbidden address fails closed. The connection uses the selected literal IP, with the original HTTP Host and TLS server name preserved; there is no second hostname lookup between validation and connection. Link-local/cloud metadata, multicast, unspecified and IPv4-embedded IPv6 destinations are denied. Public global addresses are permitted by default. Providing `allowed_networks` replaces that default with explicit canonical CIDRs, including private networks for internal services. This configuration is operator-owned and never read from action payloads or token claims.

Configure private n8n/Vault services through their constructor's `allowed_networks` argument. Enterprise SSO accepts an optional `introspection_networks` JSON list, for example `["10.20.0.0/24"]`. Use the smallest actual service network. TLS verification remains required. Explicit HTTP development endpoints must use a literal loopback IP; hostname-based HTTP loopback introspection is no longer supported by the default transport.

Injected transports remain a trusted composition/testing interface; providing one replaces the default network boundary. They must not be exposed as request options. Local Ollama inference remains separately restricted to literal loopback. Container coding jobs have no network.

Validation includes denied metadata/mixed DNS and embedded IPv6 answers, exact URL enforcement, IP pinning, explicit private network scopes, original Host/SNI, a real HTTPS server with an operator CA, rejection of a wrong TLS hostname, and ignored proxy environment variables. Fixture connector and credential tests exercise approved workflows through injected transports.

P3.08 remains partial: these are application controls for the listed HTTP clients. A compromised process, third-party SDK or operator-injected transport can bypass them. Production deployment still needs host/network firewall default-deny rules and a separately managed egress gateway. No such external infrastructure is claimed here.
