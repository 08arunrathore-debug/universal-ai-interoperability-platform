# Restricted approved-action OAuth token exchange

`OAuthExchangeProvider` implements an operator-configured RFC 8693 access-token exchange profile behind `CredentialBroker`. It is not an HTTP token-vending endpoint. Only an approved running action supplies the execution context; the broker checks current requester/project/action/binding authority before acquisition and again before the connector effect.

Configure one HTTPS token endpoint, private OAuth client credentials, and a bounded map of reference IDs to `ExchangeTarget(audience, scopes, subject_reference)`. Audience is one fixed HTTPS origin and scopes are explicit unique strings, without wildcards. References, destinations, scopes, OAuth grant/type and client identity never come from model output or action payloads. Client-secret rotation fences an exchange already in flight.

A trusted async subject source receives the current `Principal` and the target's configured reference. It returns `SubjectCredential` containing that exact principal and private `CredentialMaterial`. Never resolve an arbitrary caller-provided token/reference or relabel another user's token. Use `VerifiedSubjectSource(verifier, identities, resolver)` to introspect resolver-provided material and verify issuer/subject mapping, active local identity and claim expiry before exchange. Its identity map must be the same application's authoritative identity map. Custom sources are a trusted authentication boundary and must perform equivalent checks. The configured issuer's introspection contract must distinguish accepted access tokens from refresh/ID tokens, as required by the existing verifier profile.

Example trusted composition:

```python
source = VerifiedSubjectSource(verifier, identities, private_subject_resolver)
provider = OAuthExchangeProvider(
    "https://issuer.example/token", client_id, client_secret,
    {"issue": ExchangeTarget("https://service.example", ("issues.write",), "private-subject-ref")},
    source,
)
broker = CredentialBroker(store, {"exchange": provider})
# Provision the usual tenant/project/action-kind binding to reference "issue".
# BrokeredConnector delivers only the exchanged credential to its trusted factory.
```

The source resolver is deployment-specific private storage/service integration; no subject token is persisted in SQLite or collected by the model/action API. The provider rejects mismatched/expired subject material, extra/missing/duplicate scopes, wrong token types, refresh-token responses, invalid lifetimes and client-credential rotation. The restricted response profile requires exactly `access_token`, `issued_token_type`, `token_type`, `expires_in`, and `scope`; issuers omitting scope or adding extra fields need a separately reviewed adapter. It accepts only `Bearer` access tokens with an explicit 1–3600 second lifetime and exactly the configured scope set.

The credential deadline is conservative: request-start plus issuer TTL, capped by a known subject deadline. The broker further caps use to 30 seconds and checks expiry after database scheduling. No token cache/refresh, fallback provider, automatic retry, actor-token chain, arbitrary target selection or sender-constrained downstream token support is provided. Delegation/impersonation semantics and actual token audience are issuer policy; an opaque exchange response is not independent proof of those claims.

Requests use form encoding and OAuth Basic client authentication over verified TLS, bounded JSON, exact-destination DNS/IP egress controls, no inherited proxy/redirect/retry and a finite total deadline. Tests cover real broker/action/connector wiring, approval gates, exact request scope/audience, no plaintext persistence, wrong/expired subjects, introspected identity revocation, unsafe responses, client/binding rotation and rejection of JSON-escaped credential echoes before result persistence.

Protocol source: [RFC 8693 request/response](https://www.rfc-editor.org/rfc/rfc8693.html#section-2). This is fixture-verified protocol/control-plane integration. No real external issuer or provider is claimed to support this profile; production client registration, source-token custody, issuer policy and revocation acceptance remain deployment requirements.
