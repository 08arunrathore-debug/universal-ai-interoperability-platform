import unittest

from platform_core.body_limit import BodyLimitMiddleware


class BodyLimitTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.called = 0
        self.received = None

        async def app(scope, receive, send):
            self.called += 1
            message = await receive()
            self.received = message
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": message.get("body", b"")})

        self.app = app

    async def run_request(self, messages, *, headers=(), limit=5):
        sent = []
        iterator = iter(messages)
        reads = 0

        async def receive():
            nonlocal reads
            reads += 1
            return next(iterator)

        async def send(message):
            sent.append(message)

        await BodyLimitMiddleware(self.app, max_body_bytes=limit)(
            {"type": "http", "headers": list(headers)}, receive, send)
        return sent, reads

    async def test_streamed_body_at_limit_is_replayed_once(self):
        messages = [{"type": "http.request", "body": b"ab", "more_body": True},
                    {"type": "http.request", "body": b"cde", "more_body": False}]
        sent, reads = await self.run_request(messages)
        self.assertEqual(reads, 2)
        self.assertEqual(self.called, 1)
        self.assertEqual(self.received, {"type": "http.request", "body": b"abcde", "more_body": False})
        self.assertEqual([m["type"] for m in sent], ["http.response.start", "http.response.body"])
        self.assertEqual((sent[0]["status"], sent[1]["body"]), (200, b"abcde"))

    async def test_oversize_stream_rejected_once_and_not_drained(self):
        messages = [{"type": "http.request", "body": b"abc", "more_body": True},
                    {"type": "http.request", "body": b"def", "more_body": True},
                    {"type": "http.request", "body": b"unread", "more_body": False}]
        for headers in ((), ((b"content-length", b"3"),), ((b"content-length", b"bad"),)):
            with self.subTest(headers=headers):
                sent, reads = await self.run_request(messages, headers=headers)
                self.assertEqual(reads, 2)
                self.assertEqual(self.called, 0)
                self.assertEqual([m["type"] for m in sent], ["http.response.start", "http.response.body"])
                self.assertEqual(sent[0]["status"], 413)

    async def test_oversized_declared_length_rejected_before_reading(self):
        for header in (b"6", b"0006", b"9" * 10000):
            with self.subTest(header=header[:20]):
                sent, reads = await self.run_request([], headers=((b"Content-Length", header),))
                self.assertEqual(reads, 0)
                self.assertEqual(self.called, 0)
                self.assertEqual(sent[0]["status"], 413)

    async def test_missing_body_and_zero_limit(self):
        sent, _ = await self.run_request([{"type": "http.request", "body": b"", "more_body": False}], limit=0)
        self.assertEqual(sent[0]["status"], 200)
        self.called = 0
        sent, _ = await self.run_request([{"type": "http.request", "body": b"x"}], limit=0)
        self.assertEqual(sent[0]["status"], 413)
        self.assertEqual(self.called, 0)

    async def test_disconnect_before_body_completion_does_not_call_app_or_send(self):
        sent, reads = await self.run_request([{"type": "http.request", "body": b"a", "more_body": True},
                                              {"type": "http.disconnect"}])
        self.assertEqual(reads, 2)
        self.assertEqual(sent, [])
        self.assertEqual(self.called, 0)

    async def test_non_http_passes_through_without_reading(self):
        calls = []

        async def app(scope, receive, send):
            calls.append((scope, receive, send))

        async def receive():
            raise AssertionError("middleware must not read non-HTTP messages")

        async def send(message):
            raise AssertionError("middleware must not send non-HTTP messages")

        scope = {"type": "websocket"}
        await BodyLimitMiddleware(app, max_body_bytes=5)(scope, receive, send)
        self.assertEqual(calls, [(scope, receive, send)])

    def test_invalid_limits_are_rejected(self):
        for limit in (-1, True, 1.5, None, "5"):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                BodyLimitMiddleware(self.app, max_body_bytes=limit)


if __name__ == "__main__":
    unittest.main()
