# Native external-action review console

The supervised **human** action listener serves `https://127.0.0.1:<configured-port>/action-review`. The worker listener does not mount the console. The existing native OAuth introspection and PostgreSQL project authorization remain authoritative; no runtime role, migration, external endpoint or credential permission is added.

## Review workflow

1. Enter a human action-service token and the known project/action IDs. Inspect the native, DLP-checked canonical payload, fixed destination, configuration digest, intent binding, status, result and any reconciliation finding. Results and findings are untrusted; a reconciliation finding is not provider-verified.
2. For a pending action, enter the assigned service worker ID and request the exact native preview. The service rechecks the independent reviewer, requester, worker, project membership, DLP, handler configuration and current credential descriptor. Preview does not fetch credential material.
3. Choose approve or reject and explicitly confirm the displayed assignment and binding. A changed selection invalidates consent. Native decision persistence revalidates the binding and current authority and rejects a duplicate decision. An approval lasts 600 seconds from decision time; it does not execute the action.
4. Inspect again for current status. A failed or interrupted decision is never automatically retried. Execution remains exclusively on the separate certificate-bound worker endpoint; recovery and reconciliation are outside this console.

The browser uses only same-origin requests, explicit bearer authorization, literal text rendering, strict CSP and no-store responses. The loopback Host is exact; cross-site requests and mutation requests without the exact HTTPS Origin are denied. Tokens are held only in memory and cleared on disconnect/page hide; changing review inputs clears stale selections. The browser cannot request credential material or arbitrary destinations.

## Evidence and limits

- SQL-shaped native broker tests cover exact binding, wrong worker, independent reviewer, insufficient scopes, cross-project denial, explicit consent, repeat decision, rejection, header boundary and provider non-use.
- The existing supervised TLS/PostgreSQL/Vault integration fixture uses real Chromium when required by CI to inspect the pending action, preview and confirm the exact assignment; it then executes once using the distinct mTLS worker and mocked connector. The fixture still tests the direct API with browser mode disabled.
- This slice is ID-based rather than an action inventory. It does not add submission, execution, recovery, reconciliation, live third-party effects, cross-browser accessibility certification or production deployment.
