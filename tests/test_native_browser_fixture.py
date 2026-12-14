"""Regression tests for browser fixture response handling, without Chromium."""
import unittest
from unittest.mock import AsyncMock

from native_browser_fixture import Browser


class BrowserResponseTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.origin = "https://127.0.0.1:12345"
        self.path = "/v1/identity-console/confirm"
        self.ui = Browser(None, self.origin)
        self.ui.wait = AsyncMock()
        self.ui.command = AsyncMock(side_effect=AssertionError("No response body available"))

    async def test_conflict_status_without_discarded_body(self):
        self.ui.responses.append(("request", self.origin + self.path, 409))
        result = await self.ui.response(self.path, 409)
        self.assertEqual(result.status_code, 409)
        self.ui.command.assert_not_awaited()

    async def test_unexpected_status_and_duplicate_responses_fail(self):
        self.ui.responses.append(("request", self.origin + self.path, 200))
        with self.assertRaises(AssertionError):
            await self.ui.response(self.path, 409)
        self.ui.responses.append(("duplicate", self.origin + self.path, 200))
        with self.assertRaises(AssertionError):
            await self.ui.response(self.path, 200)
        self.ui.command.assert_not_awaited()

    async def test_success_preserves_actual_json_body(self):
        self.ui.responses.append(("request", self.origin + self.path, 200))
        self.ui.finished.add("request")
        self.ui.command = AsyncMock(return_value={"body": '{"suspended":true}'})
        result = await self.ui.response(self.path, 200)
        self.assertEqual(result.json(), {"suspended": True})
        self.ui.command.assert_awaited_once_with("Network.getResponseBody", requestId="request")
