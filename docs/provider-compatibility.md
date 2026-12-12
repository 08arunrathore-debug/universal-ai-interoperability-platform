# Provider compatibility evidence

Reviewed against provider documentation on **2026-11-30**. The table below is a
documentation assessment; the single connection smoke test is described separately.
Client versions, account entitlements, organizational policies,
commercial terms, and data handling terms still need verification for the
intended deployment.

On **2026-12-01**, Claude Code 2.1.332 reported the local stdio server as connected via `claude mcp list`, using a temporary isolated home, configuration and database. No provider credentials or inference were used. This smoke test did not exercise tool calls or cross-application sharing, and does not establish remote OAuth compatibility.

On **2026-12-01**, Codex app-server 0.171.0-alpha.13.2 discovered tools and invoked `project_list`, `context_publish` and `context_get` over local stdio. After a trusted administrator changed its membership to viewer, a write was denied while the host remained connected. The [opt-in integration test](../tests/test_codex_host_opt_in.py) uses a temporary home and database, does not pass user credentials in its environment, configures a loopback model URL, and starts no model turn. It is not an OS-level network or filesystem sandbox. Its experimental app-server API and the installed binary are version-specific. This does not demonstrate exchange with a second application or remote authentication.

Run the Codex test on a machine with an installed Codex binary using `CODEX_MCP_HOST_BINARY=/absolute/path/to/codex .venv/bin/python -m unittest discover -s tests -p test_codex_host_opt_in.py -v`. It is skipped by default and is not included in the CI host matrix.

| Surface | Documented MCP connectivity and authentication | Programmatic execution and limits |
| --- | --- | --- |
| ChatGPT | A production remote MCP server should use a stable HTTPS endpoint and Streamable HTTP. Private data and actions require MCP authorization; the documented flow includes resource and authorization-server discovery, authorization code with PKCE, and token audience and scope checks. Client identification can use CIMD, dynamic registration, or a predefined client. ChatGPT does not support machine-to-machine OAuth grants or customer-provided API keys for this connection. [Server](https://developers.openai.com/plugins/concepts/mcp-server), [authentication](https://developers.openai.com/plugins/build/auth) | MCP provides tools to a user-driven host; it does not itself grant the platform control over arbitrary existing ChatGPT conversations. The separately authenticated [Responses API](https://developers.openai.com/api/docs/guides/tools-connectors-mcp) supports remote MCP and accepts an access token per API request. |
| Claude Code | Supports remote HTTP and SSE and local stdio, with OAuth and custom authentication headers documented for remote servers. [Claude Code MCP](https://code.claude.com/docs/en/mcp) | The [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) runs the Claude Code agent in an application-operated process. Anthropic documents API authentication for third-party SDK products and restricts use of claude.ai login without prior approval. |
| Cursor IDE | Documents local command-based servers and remote HTTP or SSE servers, custom headers, and OAuth with dynamic registration or configured client credentials. [Cursor MCP](https://cursor.com/docs/mcp) | The separate [Cloud Agents API](https://cursor.com/docs/cloud-agent/api/endpoints) can launch and manage agents using API credentials; its v1 API is documented as public beta. It is not an interface for taking over an existing IDE conversation. |
| Cursor Cloud Agents | Supports custom HTTP and stdio MCP servers, with per-user OAuth. SSE and `mcp-remote` are not supported. HTTP calls are proxied; stdio servers run in the agent VM and expose their configuration to that environment. [Cloud Agent capabilities](https://cursor.com/docs/cloud-agent/capabilities) | Cloud execution depends on the account, repository access, configured environment, and API availability. |
| Codex | MCP connectivity and authentication need validation against the exact client and server configuration selected for deployment. | [Codex integration options](https://developers.openai.com/blog/codex-as-a-platform) include `codex exec`, the SDK, and app-server for different programmatic workflows. These are separate execution surfaces, not access to arbitrary existing conversations. |

## Validation still required

The [three-host acceptance harness](phase1-host-acceptance.md) now provides an isolated operator-run workflow and database evidence review. Its automated tests use SDK subprocesses only; no new independent AI product result is claimed.

1. Deploy the intended MCP endpoint with its real identity provider and test
   discovery, connection, tool listing, and read/write calls from at least two
   independent applications. Record client versions, transport, authentication
   flow, and results without storing credentials.
2. Exercise separate users and tenants, including a denied cross-tenant read and
   write, expired or wrong-audience tokens, and revoked access. Confirm shared
   context and artifacts persist across clients only where authorized.
3. Test each additional host and programmatic execution surface separately.
   Record limitations and any differences between desktop and cloud clients.
4. Verify licensing, deployment eligibility, privacy and retention terms, and
   data residency for each actual provider account before using real data.

These checks are necessary to demonstrate the Phase 0 exit criterion; the
documentation above alone does not satisfy it.
