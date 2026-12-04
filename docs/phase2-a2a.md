# A2A text-task adapter

The optional `create_a2a_app` factory exposes a fixed operator-configured project and local agent through a deliberately versioned **A2A 0.3.0** JSON-RPC profile. It follows the [published 0.3.0 specification](https://a2a-protocol.org/v0.3.0/specification/); it does not claim compatibility with the newer 1.0 protocol.

Configure the existing authenticated resource application, then pass it to the factory with `project_id`, `agent_id`, a capability subset and canonical `public_url` ending in `/a2a`. Serve this app at that origin behind the operator's HTTPS/Host controls. Literal loopback HTTP is accepted for local testing. The configured URL is advertised and never fetched. The adapter cannot route to caller-selected upstream URLs, tenants, agents or projects.

- `GET /.well-known/agent-card.json` advertises the explicitly configured identity, text skills, Bearer security and disabled streaming/push capabilities. Public discovery is an intentional operator publication, not authentication of the advertised agent.
- `POST /a2a`, `message/send`: accepts a new user message with text parts and a `messageId`. The latter is the project/requester-scoped idempotency key. Submission creates a task awaiting approval and returns `input-required`; it never automatically executes or approves work.
- `tasks/get`: returns current state/revision and completed text artifacts. Artifact text is untrusted.
- `tasks/cancel`: checks current task access, then uses its revision to cancel through the resource API. Concurrent changes produce a protocol error.

Use the hub's authenticated task decision/run endpoints or execution dashboard for approval and execution. Required scopes remain `task.submit`, `task.read` and `task.cancel` respectively, intersected with current local membership. Calls are forwarded in-process through the resource API with the original Bearer token, which is introspected and mapped again. Authentication/scope failures retain HTTP 401/403 challenges; authorization and missing resources are concealed uniformly. Tasks belonging to a different configured agent are not exposed through polling/cancellation.

The 64 KiB request cap, duplicate-field rejection, strict message shapes, bounded task objectives, fixed capability subset and disabled file/URL parts limit the accepted input. Batch requests, notifications, task continuation, streaming, arbitrary configuration, push callbacks and authenticated extended cards are not implemented. Unsupported operations return JSON-RPC/A2A errors rather than implying execution succeeded.

Tests exercise discovery, API-backed submission/idempotency, approval enforcement, fixture completion and artifact projection, cancellation, revoked membership, invalid credentials, unsupported file inputs, duplicate JSON and oversized requests. Independent A2A clients and full official conformance remain unverified.
