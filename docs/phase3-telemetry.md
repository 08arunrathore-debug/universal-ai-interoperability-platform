# Phase 3 OpenTelemetry tracing

Tracing is disabled by default. Install `requirements-telemetry.txt`, then explicitly configure an operator-owned OpenTelemetry `SpanExporter` at trusted process startup:

```python
from platform_core.telemetry import configure, shutdown
provider = configure(exporter)  # bounded batch processor by default
# Serve requests / run approved work using the normal application components.
provider.force_flush()
shutdown()
```

The SDK provider is owned by this module and does not replace a host application's global provider. No exporter, endpoint, credentials or resource attributes are auto-discovered from environment variables. The resource contains fixed service name/namespace only. Exporter configuration and shutdown/flush are the host's responsibility. A custom exporter may have its own behavior; review it separately.

Fixed spans cover HTTP requests, task runs, model completion, approved actions, connector calls, Vault reads and OAuth introspection/exchange. Server/client/internal span kinds are set explicitly. Standard W3C traceparent can link requests to upstream traces and approved outbound HTTP calls. Incoming duplicate/invalid trace parents are ignored. Baggage/tracestate and incoming arbitrary attributes are not propagated. Trace IDs are correlation data, never authentication or authorization.

Only fixed operation names, request method, response status and a returned/failed/cancelled outcome are recorded. A returned function may still represent a business failure; the outcome is not a success metric. Paths, query strings, URLs, headers, credentials, tenant/user/resource IDs, objectives, model output and exception text/stack traces are excluded. Automatic third-party HTTP/SDK instrumentation is not enabled.

In-memory exporter tests verify real ASGI-to-connector trace propagation, parent/child trace IDs, absent baggage, ignored environment resource data, and no exception/cancellation payloads or sensitive attributes. No remote collector is required for these tests.

P3.13 remains partial: external collector/exporter delivery, durable cross-process task/outbox trace context, distributed workers, production sampling/retention and operational dashboards require deployment validation. The batch queue is bounded and may drop spans under overload. Telemetry must not substitute for durable audit events.
