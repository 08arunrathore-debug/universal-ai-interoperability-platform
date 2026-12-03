import asyncio
import gzip
import json
import time
import unittest

import httpx

from platform_core.token_verifier import (InsufficientScope, IntrospectionConfig, IntrospectionUnavailable,
                                          InvalidToken, TokenVerifier)


class ByteStream(httpx.AsyncByteStream):
    def __init__(self, content):
        self.content = content

    async def __aiter__(self):
        yield self.content


class TokenVerifierTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.config = IntrospectionConfig("https://issuer.example/introspect", "client", "private-secret",
                                          "https://issuer.example", "resource", "context.read")
        self.claims = {"active": True, "iss": "https://issuer.example", "aud": ["resource", "other"],
                       "sub": "alice", "scope": "context.read context.write", "token_type": "Bearer",
                       "exp": time.time() + 300, "nbf": time.time() - 1}

    def verifier(self, response):
        async def handler(request):
            self.assertEqual(str(request.url), self.config.endpoint)
            self.assertEqual(request.method, "POST")
            self.assertIn(b"token=secret-token", request.content)
            return httpx.Response(response.status_code, headers=response.headers,
                                  stream=ByteStream(response.content))
        return TokenVerifier(self.config, transport=httpx.MockTransport(handler))

    async def test_active_access_token(self):
        verifier = self.verifier(httpx.Response(200, json=self.claims))
        claims = await verifier.verify("secret-token")
        self.assertEqual(claims.subject, "alice")
        self.assertEqual(claims.audience, ("resource", "other"))
        self.assertIn("context.read", claims.scopes)
        self.assertNotIn("private-secret", repr(self.config))

    async def test_invalid_claims_are_rejected(self):
        cases = [("active", 1), ("active", False), ("iss", "https://wrong"), ("aud", "wrong"),
                 ("aud", ["resource", 4]), ("scope", "context.read.extra"), ("sub", ""),
                 ("exp", time.time() - 1), ("exp", float("nan")), ("exp", float("inf")),
                 ("exp", True), ("nbf", time.time() + 100), ("nbf", float("nan")), ("nbf", None),
                 ("token_type", "refresh_token"), ("token_type", None)]
        for name, value in cases:
            claims = dict(self.claims, **{name: value})
            # json.dumps intentionally permits NaN/Infinity to test malicious responses.
            verifier = self.verifier(httpx.Response(200, content=json.dumps(claims)))
            with self.subTest(name=name, value=value), self.assertRaises(InvalidToken):
                await verifier.verify("secret-token")
        with self.assertRaises(InvalidToken):
            await self.verifier(httpx.Response(200, json=self.claims)).verify("not valid")

    async def test_scope_must_follow_oauth_space_delimited_grammar(self):
        for scope in ("context.read\tcontext.write", "context.read\ncontext.write", "context.read\u00a0context.write",
                      " context.read", "context.read ", "context.read  context.write", 'context.read "write"',
                      r"context.read context\write"):
            with self.subTest(scope=repr(scope)):
                with self.assertRaises(InvalidToken):
                    await self.verifier(httpx.Response(200, json=dict(self.claims, scope=scope))).verify("secret-token")
        claims = await self.verifier(httpx.Response(200, json=dict(self.claims, scope="context.read context.write"))).verify("secret-token")
        self.assertEqual(claims.scopes, frozenset({"context.read", "context.write"}))

    async def test_only_otherwise_valid_tokens_receive_scope_challenge(self):
        claims = dict(self.claims, scope="other")
        with self.assertRaises(InsufficientScope):
            await self.verifier(httpx.Response(200, json=claims)).verify("secret-token")
        claims["exp"] = time.time() - 1
        with self.assertRaises(InvalidToken) as result:
            await self.verifier(httpx.Response(200, json=claims)).verify("secret-token")
        self.assertNotIsInstance(result.exception, InsufficientScope)

    async def test_redirects_outages_and_invalid_responses_fail_closed(self):
        for response in (httpx.Response(302, headers={"location": "https://attacker.example"}),
                         httpx.Response(500), httpx.Response(200, content=b"not json"),
                         httpx.Response(200, content=b'{"active":true,"active":true}'),
                         httpx.Response(200, content=b"x" * 65537),
                         httpx.Response(200, content=gzip.compress(b"{}"), headers={"content-encoding": "gzip"})):
            with self.subTest(status=response.status_code, size=len(response.content)):
                with self.assertRaises(IntrospectionUnavailable) as caught:
                    await self.verifier(response).verify("secret-token")
                self.assertNotIn("secret-token", str(caught.exception))
                self.assertNotIn("private-secret", str(caught.exception))

    async def test_total_timeout(self):
        async def slow(request):
            await asyncio.sleep(0.1)
            return httpx.Response(200, json=self.claims)
        config = IntrospectionConfig("https://issuer.example/introspect", "id", "secret",
                                     "issuer", "resource", "read", timeout_seconds=0.01)
        with self.assertRaises(IntrospectionUnavailable):
            await TokenVerifier(config, transport=httpx.MockTransport(slow)).verify("token")

    def test_trusted_configuration_validation(self):
        for endpoint, allow in [("http://issuer.example/token", False), ("http://issuer.example/token", True),
                                ("http://127.0.0.1/token", False), ("https://u:p@issuer.example/token", False),
                                ("https://issuer.example/token?secret=yes", False),
                                ("https://issuer.example/token#fragment", False),
                                ("https://issuer.example\\@attacker.example/token", False)]:
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                IntrospectionConfig(endpoint, "id", "secret", "issuer", "aud", "scope", allow_insecure_loopback=allow)
        IntrospectionConfig("http://127.0.0.1/token", "id", "secret", "issuer", "aud", "scope", allow_insecure_loopback=True)
        for args in [("", "secret", "issuer", "aud", "scope"), ("id", "", "issuer", "aud", "scope"),
                     ("id", "secret", "", "aud", "scope"), ("id", "secret", "issuer", "aud", "a b")]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                IntrospectionConfig("https://issuer.example/token", *args)


if __name__ == "__main__":
    unittest.main()
