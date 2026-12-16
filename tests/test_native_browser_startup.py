"""Bounded Chromium startup discovery regression, no browser process needed."""
import asyncio
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock

import httpx

from native_browser_fixture import _discover_page


class ChromiumStartupDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_transient_timeout_and_connection_failure_then_page(self):
        request=httpx.Request("GET","http://127.0.0.1:9222/json/list")
        ws="ws://127.0.0.1:9222/devtools/page/fixture"
        client=SimpleNamespace(get=AsyncMock(side_effect=[
            httpx.ReadTimeout("startup",request=request),
            httpx.ConnectError("startup",request=request),
            httpx.Response(200,json=[],request=request),
            httpx.Response(200,json=[{"type":"page","webSocketDebuggerUrl":ws}],request=request),
        ]))
        async with asyncio.timeout(2):
            self.assertEqual(await _discover_page(client,9222,SimpleNamespace(returncode=None)),ws)
        self.assertEqual(client.get.await_count,4)

    async def test_http_error_is_not_retried(self):
        request=httpx.Request("GET","http://127.0.0.1:9222/json/list")
        client=SimpleNamespace(get=AsyncMock(return_value=httpx.Response(403,request=request)))
        with self.assertRaises(httpx.HTTPStatusError):
            await _discover_page(client,9222,SimpleNamespace(returncode=None))
        self.assertEqual(client.get.await_count,1)

    async def test_stopped_browser_is_not_retried(self):
        client=SimpleNamespace(get=AsyncMock())
        with self.assertRaisesRegex(AssertionError,"Chromium stopped"):
            await _discover_page(client,9222,SimpleNamespace(returncode=1))
        client.get.assert_not_awaited()

    async def test_outer_startup_deadline_remains_fatal(self):
        client=SimpleNamespace(get=AsyncMock(side_effect=httpx.ReadTimeout("startup")))
        with self.assertRaises(TimeoutError):
            async with asyncio.timeout(.02):
                await _discover_page(client,9222,SimpleNamespace(returncode=None))
