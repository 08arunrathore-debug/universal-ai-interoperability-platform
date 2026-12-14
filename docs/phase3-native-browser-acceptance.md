# Native browser administration acceptance (partial)

The existing required PostgreSQL integration job enables
`UAI_TEST_NATIVE_BROWSER=1` on its disposable hosted runner.
The native TLS fixtures launch the runner-installed Chromium/Chrome
using a temporary profile and loopback-only DevTools connection.
The test driver uses existing locked Python cryptography and websockets
packages; no application dependency, external IdP, or paid service is added.
Missing browser or failed browser assertions fail the required job.

The browser executes the actual served HTML, CSS and JavaScript on the
existing supervised TLS listeners. A fixture-only exception is restricted
to the ephemeral server leaf SPKI. The existing independent HTTP clients
still verify the actual local CA and TLS endpoint. No global certificate
bypass or disabled browser sandbox is used. Only synthetic tokens and
disposable fixture data enter the browser; its subprocess does not inherit
database credentials.

The browser cases exercise the read-only management dashboard, project
creation, membership changes, application status, restrictive policy,
independent expansion proposal and approval, tenant-wide identity
suspension, document classification and personal-data DLP enablement.
The actual HTTP responses are captured through DevTools, then the existing
PostgreSQL assertions verify durable state, audit, revocation and replay.
The original API denial checks remain in place. The optional local
fixture mode without a browser still exercises the original HTTP paths.

Tests check disabled confirmation before consent, authorized review,
denied scopes, changed-target invalidation, repeat review with the
in-memory token, confirmation, disconnect and absence of persistent
browser credentials. Identity review also tests membership drift after
review; document review tests tenant denial and an inactive token.
The read-only dashboard checks rendered metadata and disconnect.
Proposal and approval use separate browser profiles and tokens.

This is an automated Chromium integration slice, not full cross-browser,
keyboard/accessibility, production SSO, external directory, or simultaneous
deployment acceptance. Fixture tokens use a mocked introspection endpoint.
The runner's installed browser is not an independently digest-pinned
production browser. No deployment, new service roles, external accounts,
or production credentials are involved.
