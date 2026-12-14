# Supervised native MCP Streamable HTTP (partial)

Two explicit private launchers, native-mcp-human.service and
native-mcp-worker.service, use the existing native MCP server, verified
PostgreSQL connection factories and periodic readiness. No service is
installed or enabled automatically. Use separate non-root accounts,
private directories, OAuth clients and exact resource audiences.
Follow the independent owner preflight and existing private service
configuration procedure.

Both configurations require context, document, knowledge, promotion,
semantic and organization runtime profiles. The worker additionally
requires ingest and a distinct client CA and preprovisioned certificate
registry. Roles are distinct and must match the actual runtime grants.
The audience is exactly https://127.0.0.1:<port>/mcp and required OAuth
scope is mcp; individual tools retain their own scopes and native
authorization. The only additional JSON field is embedding:

```json
{"model":"nomic-embed-text:latest","digest":"<actual pinned SHA-256 digest>"}
```

Use the actual locally provisioned model tag/digest, not the example
placeholder. The adapter uses fixed loopback Ollama, no model downloads
or paid fallback. Startup validates configuration but does not prove
model availability. Semantic and organization tool calls retain their
existing authorization, revision and local model safeguards. Private
ingestion and promotion requests are worker-only. Human independent
promotion decisions remain on their existing review surface.

TLS 1.3, no forwarded headers, exact Host allowlist, no browser Origin,
single stateless HTTP listener and mandatory original MCP lifespan.
The readiness guard now supports the exact Starlette app as well as
FastAPI and preserves the original lifespan; health checks cannot
bypass the canonical host/origin boundary. Workload probes additionally
need a registered mapped certificate. Application routes still require
matching OAuth and certificate and scoped tool calls. No automated
restart or deployment.

Required disposable PostgreSQL CI exercises real MCP SDK sessions over
verified TLS and mTLS, guarded database TLS, context version exchange,
private derived ingestion, human/workload tool separation and revoked
certificate denial. Existing semantic, organization and native MCP
tests remain required. Mocked introspection and tool inventory do not
prove live local embedding through this launcher, external identity
provider acceptance, independently hosted AI products, production
systemd, cross-host networking or browser deployment. No paid services.
