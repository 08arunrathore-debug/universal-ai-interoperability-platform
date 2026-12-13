# Native end-to-end interoperability acceptance (partial)

Required disposable PostgreSQL CI exercises a single fresh project through
the actual native services and transport interfaces, using distinct
requester, reviewer and service worker identities. No direct store writes
are used for the workflow itself: only trusted operator setup provisions
project membership, namespaces, deployment, budget and connector binding.

1. Two real independent MCP stdio subprocesses publish/discover context,
   pin a handoff and append a new revision.
2. The human HTTP API reads the handoff and submits its exact context refs
   as a task. Independent human decision, admission, worker claim and fresh
   dispatch consent are required. Local fixture inference sees the pinned
   original, not the latest revision.
3. The workload knowledge API imports the durable task result into the
   application-private namespace. A separate human reviews and approves
   promotion. The publisher's MCP session can read the approved shared
   reference, not the private source. No automatic sharing.
4. The publisher submits a deliberately separate external action request
   using the retrieved promoted summary. A human independently approves
   the exact connector payload, and the worker executes once through the
   native credential broker and mock fixed GitHub destination. Neither
   model output nor promotion alone authorizes external effects.
5. The workload delivery API consumes all six task lifecycle events into
   a separate durable metadata-only inbox, with exact task correlation,
   terminal acknowledgement and no additional deliveries. External actions
   do not yet emit task outbox events.
6. Promotion revocation and certificate disable deny further corresponding
   reads/delivery. A cross-audience access token is rejected.

The combined scenario uses real PostgreSQL and SDK subprocesses, HTTP ASGI
transports with mocked introspection and trusted peer metadata, a deterministic
local model fixture, in-memory credential provider and mock connector. It
does not exercise real business effects, independent AI model reasoning or
production deployment. Actual network TLS, Codex host, Ollama, Vault and
competing-worker lease expiry are separate existing required integration
gates. No additional paid inference or provider subscriptions are required.
CI results, not the presence of tests, establish acceptance. Full external
product, live combined deployment and production security remain open.
