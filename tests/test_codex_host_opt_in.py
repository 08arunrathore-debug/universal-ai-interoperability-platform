"""Opt-in smoke test against a locally installed Codex app-server.

Run with CODEX_MCP_HOST_BINARY=/absolute/path/to/codex and the project's
virtualenv Python. It uses an isolated temporary home and offline model
configuration, and never starts a model turn. It does not pass user credentials
in its environment; it is not an OS-level filesystem or network sandbox.
The app-server tool-call interface is experimental and may change.
"""

import json
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import unittest

from platform_core.setup_cli import init
from platform_core.context_store import ContextStore


REPO = Path(__file__).resolve().parents[1]
CODEX = os.environ.get("CODEX_MCP_HOST_BINARY")


@unittest.skipUnless(CODEX, "set CODEX_MCP_HOST_BINARY to run the real Codex host test")
class CodexHostTest(unittest.TestCase):
    def test_discovery_calls_and_revoked_writer_permission(self):
        binary = Path(CODEX)
        self.assertTrue(binary.is_absolute() and binary.is_file(), "provide an absolute Codex binary path")
        with tempfile.TemporaryDirectory(prefix="codex-mcp-host-") as directory:
            root = Path(directory)
            home, data, work = (root / name for name in ("home", "data", "work"))
            for path in (home, data, work):
                path.mkdir(mode=0o700)
            database = data / "context.sqlite"
            init(database, "local", "demo", "local-user")
            server_args = ["-m", "platform_core.mcp_server", "--db", str(database),
                           "--tenant", "local", "--project", "demo", "--user", "local-user"]
            # json.dumps strings and string arrays are valid TOML values.
            (home / "config.toml").write_text(
                'model_provider = "offline"\nmodel = "offline-model"\n'
                '[model_providers.offline]\nname = "Offline"\n'
                'base_url = "http://127.0.0.1:9/v1"\nwire_api = "responses"\n'
                '[analytics]\nenabled = false\n'
                '[mcp_servers.platform]\ncommand = ' + json.dumps(sys.executable) + '\n'
                'args = ' + json.dumps(server_args) + '\n'
                '[mcp_servers.platform.env]\nPYTHONPATH = ' + json.dumps(str(REPO)) + '\n',
                encoding="utf-8",
            )
            # A fresh environment does not pass provider credentials or user config.
            env = {"HOME": str(home), "CODEX_HOME": str(home),
                   "XDG_CONFIG_HOME": str(home / "config"), "XDG_CACHE_HOME": str(home / "cache"),
                   "XDG_DATA_HOME": str(home / "share"), "PATH": os.defpath,
                   "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
                   "ALL_PROXY": "http://127.0.0.1:9", "NO_PROXY": "127.0.0.1,localhost"}
            process = subprocess.Popen([str(binary), "app-server"], cwd=work, env=env,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, text=True, bufsize=1,
                                       start_new_session=True)
            messages = queue.Queue()

            def receive():
                for line in process.stdout:
                    messages.put(line)

            reader = threading.Thread(target=receive, daemon=True)
            reader.start()
            next_id = 0

            def request(method, params):
                nonlocal next_id
                next_id += 1
                process.stdin.write(json.dumps({"id": next_id, "method": method, "params": params}) + "\n")
                process.stdin.flush()
                while True:
                    try:
                        message = json.loads(messages.get(timeout=20))
                    except queue.Empty:
                        self.fail(f"Timed out waiting for {method}; process status: {process.poll()}")
                    if message.get("id") == next_id:
                        self.assertNotIn("error", message, message.get("error"))
                        return message["result"]

            try:
                request("initialize", {"clientInfo": {"name": "offline-test", "version": "1"},
                                       "capabilities": {"experimentalApi": True}})
                process.stdin.write('{"method":"initialized","params":{}}\n')
                process.stdin.flush()
                status = request("mcpServerStatus/list", {})
                server = next(item for item in status["data"] if item["name"] == "platform")
                self.assertTrue({"project_list", "context_publish", "context_get"} <= set(server["tools"]))
                thread = request("thread/start", {"cwd": str(work), "ephemeral": True})["thread"]["id"]

                def call(tool, arguments):
                    return request("mcpServer/tool/call", {"threadId": thread, "server": "platform",
                                                           "tool": tool, "arguments": arguments})

                projects = call("project_list", {})
                self.assertFalse(projects.get("isError"), projects)
                self.assertEqual(projects["structuredContent"]["items"][0]["role"], "writer")
                created = call("context_publish", {"summary": "Test", "content": "Shared context"})
                self.assertFalse(created.get("isError"), created)
                context = created["structuredContent"]
                result = call("context_get", {"context_id": context["context_id"], "version": context["version"]})
                self.assertFalse(result.get("isError"), result)
                self.assertEqual(result["structuredContent"]["content"], "Shared context")
                # A trusted administrator changes the local grant while the host remains connected.
                ContextStore(database).set_membership("local", "demo", "local-user", "viewer")
                denied = call("context_publish", {"summary": "Denied", "content": "Must not be written"})
                self.assertTrue(denied.get("isError"), denied)
                viewer_read = call("context_get", {"context_id": context["context_id"]})
                self.assertFalse(viewer_read.get("isError"), viewer_read)
                self.assertEqual(viewer_read["structuredContent"]["content"], "Shared context")
                ContextStore(database).set_membership("local", "demo", "local-user", None)
                revoked_read = call("context_get", {"context_id": context["context_id"]})
                self.assertTrue(revoked_read.get("isError"), revoked_read)
            finally:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=10)
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.stdin.close()
                reader.join(timeout=5)
                if not reader.is_alive():
                    process.stdout.close()


if __name__ == "__main__":
    unittest.main()
