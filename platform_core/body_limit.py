"""Bound HTTP request bodies before handing them to an ASGI application.

This middleware buffers accepted bodies, so it is suited to small JSON APIs,
not streaming uploads. The ASGI server must also apply connection, header,
timeout, and transport-level limits. This does not decompress request bodies.
"""


class BodyLimitMiddleware:
    """Reject bodies larger than ``max_body_bytes`` with HTTP 413.

    Counts actual bytes even without a trustworthy Content-Length. Stops reading
    after the first over-limit chunk. An ASGI server can itself have allocated a
    larger incoming chunk before the middleware receives it.
    """

    def __init__(self, app, *, max_body_bytes):
        if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes < 0:
            raise ValueError("max_body_bytes must be a non-negative integer")
        self.app = app
        self.max_body_bytes = max_body_bytes

    @staticmethod
    async def _reject(send):
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-length", b"0")]})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        # Only reject early for unambiguously oversized decimal declarations.
        # Missing, malformed, duplicate or understated lengths never waive the
        # independent streaming count below.
        for name, value in scope.get("headers", []):
            if name.lower() == b"content-length" and value.isdigit():
                digits = value.lstrip(b"0") or b"0"
                limit = str(self.max_body_bytes).encode("ascii")
                if len(digits) > len(limit) or (len(digits) == len(limit) and digits > limit):
                    await self._reject(send)
                    return

        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                raise RuntimeError("unexpected ASGI HTTP receive message")
            chunk = message.get("body", b"")
            if len(chunk) > self.max_body_bytes - len(body):
                await self._reject(send)
                return
            body.extend(chunk)
            if not message.get("more_body", False):
                break

        sent_body = False

        async def replay():
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)
