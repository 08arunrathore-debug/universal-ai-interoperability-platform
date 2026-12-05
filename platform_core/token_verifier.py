"""OAuth token introspection for a resource server with trusted static configuration.

This verifies tokens but does not map subjects to local tenants or authorize project
access. The trusted issuer must return `token_type` as `Bearer` for access tokens.
Bearer alone cannot distinguish all refresh tokens: the configured issuer must
guarantee that accepted introspection responses represent access tokens and that
their audience and subject identify the intended resource and end-user. Missing or
other token types are rejected. Configuration is trusted, never derived from token
claims or requests. No token or client secret is logged by this module.
"""

from .telemetry import observed, trace_headers

import asyncio
import ipaddress
import json
import math
import re
import time
from dataclasses import dataclass, field
from urllib.parse import quote_plus, urlsplit

import httpx

from .egress import EgressTransport, networks

_SCOPE_TOKEN = r"[\x21\x23-\x5b\x5d-\x7e]+"
_SCOPE = re.compile(_SCOPE_TOKEN + r"(?: " + _SCOPE_TOKEN + r")*\Z")


class InvalidToken(Exception):
    """The token is invalid or its introspection claims do not satisfy policy."""


class InsufficientScope(InvalidToken):
    """A valid token does not include the configured resource's base scope."""


class IntrospectionUnavailable(Exception):
    """The configured introspection service could not be used safely."""


def _configured_text(value, name, limit=2048):
    if (not isinstance(value, str) or not value or len(value) > limit
            or value.strip() != value or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError(f"invalid {name}")


def _loopback(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class IntrospectionConfig:
    endpoint: str
    client_id: str
    client_secret: str = field(repr=False)
    issuer: str
    audience: str
    required_scope: str
    timeout_seconds: float = 5.0
    allow_insecure_loopback: bool = False
    allowed_networks: tuple[str, ...] = ()

    def __post_init__(self):
        networks(self.allowed_networks)
        for name in ("endpoint", "client_id", "client_secret", "issuer", "audience", "required_scope"):
            _configured_text(getattr(self, name), name)
        if not re.fullmatch(_SCOPE_TOKEN, self.required_scope):
            raise ValueError("required_scope must be one scope")
        if (isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, (float, int))
                or not math.isfinite(self.timeout_seconds) or not 0 < self.timeout_seconds <= 30):
            raise ValueError("timeout_seconds must be finite and between 0 and 30")
        if type(self.allow_insecure_loopback) is not bool:
            raise ValueError("allow_insecure_loopback must be boolean")
        try:
            parts = urlsplit(self.endpoint)
            host, port = parts.hostname, parts.port
        except ValueError:
            raise ValueError("invalid endpoint") from None
        if (not host or parts.username is not None or parts.password is not None or parts.query or parts.fragment
                or "\\" in self.endpoint or any(c.isspace() for c in self.endpoint)):
            raise ValueError("invalid endpoint")
        if parts.scheme != "https" and not (parts.scheme == "http" and self.allow_insecure_loopback and _loopback(host)):
            raise ValueError("endpoint must use HTTPS, except explicitly allowed loopback HTTP")


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    issuer: str
    audience: tuple[str, ...]
    scopes: frozenset[str]
    expires_at: float


def _object_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _number(value):
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


class TokenVerifier:
    def __init__(self, config: IntrospectionConfig, *, transport=None):
        if not isinstance(config, IntrospectionConfig):
            raise TypeError("config must be an IntrospectionConfig")
        self.config = config
        self._transport = transport

    @observed('oauth.introspect')
    async def verify(self, token: str) -> TokenClaims:
        """Introspect one access token. Reject invalid tokens and fail closed on outages."""
        if (not isinstance(token, str) or not token or len(token) > 8192 or not token.isascii()
                or any(ord(c) <= 32 or ord(c) == 127 for c in token)):
            raise InvalidToken("invalid token")
        config = self.config
        try:
            auth = httpx.BasicAuth(quote_plus(config.client_id), quote_plus(config.client_secret))
            async with asyncio.timeout(config.timeout_seconds):
                async with httpx.AsyncClient(timeout=config.timeout_seconds, follow_redirects=False,
                                             trust_env=False, transport=self._transport or EgressTransport(config.endpoint,
                                                 allowed_networks=config.allowed_networks,
                                                 allow_loopback_http=config.allow_insecure_loopback)) as client:
                    async with client.stream("POST", config.endpoint, auth=auth,
                                             data={"token": token, "token_type_hint": "access_token"},
                                             headers={**trace_headers(),"Accept": "application/json", "Accept-Encoding": "identity"}) as response:
                        if response.status_code != 200 or response.headers.get("content-encoding", "identity").lower() != "identity":
                            raise IntrospectionUnavailable("introspection service unavailable")
                        body = bytearray()
                        async for chunk in response.aiter_raw():
                            if len(body) + len(chunk) > 65536:
                                raise IntrospectionUnavailable("introspection response too large")
                            body.extend(chunk)
            obj = json.loads(body, object_pairs_hook=_object_no_duplicates)
            if not isinstance(obj, dict):
                raise ValueError("expected object")
        except IntrospectionUnavailable:
            raise
        except (httpx.HTTPError, ValueError, UnicodeError, OverflowError, RecursionError, TimeoutError):
            raise IntrospectionUnavailable("introspection service unavailable") from None

        now = time.time()
        aud = obj.get("aud")
        audiences = (aud,) if isinstance(aud, str) else tuple(aud) if isinstance(aud, list) else ()
        scope = obj.get("scope")
        subject = obj.get("sub")
        expiry = obj.get("exp")
        nbf = obj.get("nbf")
        token_type = obj.get("token_type")
        if (obj.get("active") is not True or obj.get("iss") != config.issuer
                or not audiences or any(not isinstance(a, str) or not a for a in audiences)
                or config.audience not in audiences
                or not isinstance(scope, str) or len(scope) > 8192 or not _SCOPE.fullmatch(scope)
                or not isinstance(subject, str) or not subject or len(subject) > 2048
                or subject.strip() != subject or any(ord(c) < 32 or ord(c) == 127 for c in subject)
                or not _number(expiry) or expiry <= now
                or ("nbf" in obj and (not _number(nbf) or nbf > now))
                or not isinstance(token_type, str) or token_type.lower() != "bearer"):
            raise InvalidToken("invalid token")
        if config.required_scope not in scope.split(" "):
            raise InsufficientScope("insufficient scope")
        return TokenClaims(subject, config.issuer, audiences, frozenset(scope.split(" ")), expiry)
