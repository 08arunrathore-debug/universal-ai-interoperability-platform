"""Real Chromium DOM and network acceptance on disposable loopback TLS listeners.

Only synthetic fixture tokens are used. No browser package or runtime dependency.
The required integration runner supplies Chrome and the existing locked websockets.
"""
import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import tempfile
from urllib.parse import urlsplit

import httpx


def enabled():
    return os.environ.get("UAI_TEST_NATIVE_BROWSER") == "1"


class Browser:
    def __init__(self, socket, origin):
        self.socket = socket
        self.origin = origin
        self.sequence = 0
        self.responses = []
        self.finished = set()

    async def command(self, method, **params):
        self.sequence += 1
        ident = self.sequence
        await self.socket.send(json.dumps({"id": ident, "method": method, "params": params}))
        async with asyncio.timeout(15):
            while True:
                message = json.loads(await self.socket.recv())
                if message.get("method") == "Network.loadingFinished":
                    self.finished.add(message["params"]["requestId"])
                if message.get("method") == "Network.responseReceived":
                    event = message["params"]
                    response = event["response"]
                    if response["url"].startswith(self.origin + "/v1/"):
                        self.responses.append((event["requestId"], response["url"], int(response["status"])))
                if message.get("id") == ident:
                    if "error" in message:
                        raise AssertionError("Browser command failed: " + method)
                    return message.get("result", {})

    async def evaluate(self, expression):
        result = await self.command("Runtime.evaluate", expression=expression,
                                    returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in result:
            raise AssertionError("Browser JavaScript evaluation failed")
        return result["result"].get("value")

    async def wait(self, condition, label):
        try:
            async with asyncio.timeout(15):
                while not await self.evaluate(condition):
                    await asyncio.sleep(.05)
        except TimeoutError:
            raise AssertionError("Browser condition timed out: " + label) from None

    async def fill(self, field, value):
        await self.evaluate(
            "(() => {const e=document.getElementById(" + json.dumps(field) +
            ");e.value=" + json.dumps(value) +
            ";e.dispatchEvent(new Event('input',{bubbles:true}));"
            "e.dispatchEvent(new Event('change',{bubbles:true}));})()")

    async def click(self, field):
        clicked = await self.evaluate(
            "(() => {const e=document.getElementById(" + json.dumps(field) +
            ");if(!e||e.disabled)return false;e.click();return true;})()")
        if not clicked:
            raise AssertionError("Browser action unavailable: " + field)

    async def response(self, path, status):
        url = self.origin + path
        await self.wait("document.readyState==='complete'", "document ready")
        matches = [r for r in self.responses if r[1] == url]
        if len(matches) != 1 or matches[0][2] != status:
            raise AssertionError("Unexpected browser HTTP response: " + path)
        # The page deliberately does not consume error response bodies. Chrome may
        # discard them; verify the actual HTTP status and UI error instead.
        if status >= 400:
            return httpx.Response(status)
        request_id = matches[0][0]
        async with asyncio.timeout(10):
            while request_id not in self.finished:
                await self.evaluate("true")
                await asyncio.sleep(.02)
        body = await self.command("Network.getResponseBody", requestId=request_id)
        raw = base64.b64decode(body["body"]) if body.get("base64Encoded") else body["body"]
        return httpx.Response(status, json=json.loads(raw))


async def _discover_page(client, port, process):
    """Poll read-only loopback discovery within the caller's startup deadline.

    DevToolsActivePort can appear before Chromium serves its HTTP endpoint.
    Only transient connection and timeout errors are retried. HTTP failures,
    invalid responses, browser exit and the outer deadline remain fatal.
    """
    while True:
        if process.returncode is not None:
            raise AssertionError("Chromium stopped during page discovery")
        try:
            listing = await client.get(f"http://127.0.0.1:{port}/json/list")
        except (httpx.TimeoutException, httpx.ConnectError):
            await asyncio.sleep(.1)
            continue
        listing.raise_for_status()
        targets = [x for x in listing.json() if x.get("type") == "page"]
        if targets:
            return targets[0]["webSocketDebuggerUrl"]
        await asyncio.sleep(.05)


@asynccontextmanager
async def browser(root, origin, page):
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from websockets.asyncio.client import connect

    chrome = shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chromium")
    if not chrome:
        raise AssertionError("Required Chromium executable is unavailable")
    parsed = urlsplit(origin)
    if parsed.scheme != "https" or parsed.hostname != "127.0.0.1" or not parsed.port:
        raise AssertionError("Only disposable loopback TLS browsers are supported")
    # Exception scoped to this fixture's ephemeral leaf SPKI, not all certificates.
    cert = x509.load_pem_x509_certificate((root / "server.pem").read_bytes())
    spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    pin = base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")
    with tempfile.TemporaryDirectory(prefix="uaip-browser-") as profile:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": profile,
               "LANG": "C.UTF-8"}
        process = await asyncio.create_subprocess_exec(
            chrome, "--headless=new", "--disable-dev-shm-usage",
            "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
            "--disable-extensions", "--disable-sync", "--disable-component-update",
            "--disable-default-apps", "--no-proxy-server", "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0", "--user-data-dir=" + profile,
            "--ignore-certificate-errors-spki-list=" + pin, "about:blank",
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            env=env, start_new_session=True)
        try:
            # Hosted runners can be slow to initialize Chromium after several
            # successive TLS/browser rehearsals. This is a startup-only budget;
            # all navigation, HTTP and DOM assertion deadlines remain unchanged.
            phase = "DevToolsActivePort"
            try:
                async with asyncio.timeout(45):
                    marker = Path(profile) / "DevToolsActivePort"
                    while not marker.exists():
                        if process.returncode is not None:
                            raise AssertionError("Chromium stopped during startup (exit "
                                + str(process.returncode) + ")")
                        await asyncio.sleep(.05)
                    port = int(marker.read_text().splitlines()[0])
                    if not 1024 <= port <= 65535:
                        raise AssertionError("Invalid browser debugging port")
                    phase = "DevTools page discovery"
                    async with httpx.AsyncClient(trust_env=False, timeout=3) as client:
                        ws = await _discover_page(client, port, process)
                    endpoint = urlsplit(ws)
                    if endpoint.scheme != "ws" or endpoint.hostname != "127.0.0.1" or endpoint.port != port:
                        raise AssertionError("Browser debugger must remain loopback-only")
            except TimeoutError:
                raise AssertionError("Chromium startup timed out after 45 seconds: " + phase) from None
            async with connect(ws, proxy=None, open_timeout=5, close_timeout=2, max_size=2**22) as socket:
                driver = Browser(socket, origin)
                await driver.command("Network.enable")
                await driver.command("Page.enable")
                await driver.command("Runtime.enable")
                await driver.command("Page.navigate", url=origin + page)
                await driver.wait("location.href===" + json.dumps(origin + page) +
                                  "&&document.readyState==='complete'&&!!document.getElementById('token')",
                                  "console loaded")
                yield driver
        finally:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(process.wait(), 5)
            except TimeoutError:
                pass
            finally:
                # The browser leader can exit before its renderer/utility
                # children. Ensure the isolated process group is terminated
                # even if waiting for the leader already succeeded.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                await asyncio.wait_for(process.wait(), 5)


async def confirm_in_browser(root, origin, page, fields, token, path, status=200, *,
                             denied_tokens=(), before_confirm=None):
    """Drive actual console DOM, returning the actual confirmation HTTP response."""
    async with browser(root, origin, page) as ui:
        for key, value in fields.items():
            await ui.fill(key, value)
        await ui.wait("document.getElementById('apply').disabled", "initial consent fence")
        for denied in denied_tokens:
            await ui.fill("token", denied)
            await ui.click("review")
            await ui.wait("!document.getElementById('review').disabled&&"
                          "/denied|authorized|unavailable|expired/i.test(document.getElementById('message').textContent)",
                          "denied or expired token")
            await ui.wait("document.getElementById('apply').disabled", "denied confirmation fence")
        await ui.fill("token", token)
        await ui.click("review")
        reviewed = "!document.getElementById('consent').disabled&&!document.getElementById('review').disabled"
        await ui.wait(reviewed, "authorized review")
        await ui.wait("document.getElementById('apply').disabled&&!document.getElementById('token').value",
                      "review does not authorize mutation")
        await ui.click("consent")
        await ui.wait("!document.getElementById('apply').disabled", "explicit consent")
        # Editing the review target invalidates the previously checked consent.
        project = fields["project"]
        await ui.fill("project", project + "-changed")
        await ui.wait("document.getElementById('apply').disabled&&!document.getElementById('consent').checked",
                      "edited target invalidates consent")
        await ui.fill("project", project)
        await ui.click("review")
        await ui.wait(reviewed, "re-review using in-memory token")
        if before_confirm is not None:
            await before_confirm()
        await ui.click("consent")
        ui.responses.clear()
        ui.finished.clear()
        await ui.click("apply")
        await ui.wait("!document.getElementById('review').disabled&&"
                      "document.getElementById('apply').disabled", "confirmation completed")
        response = await ui.response(path, status)
        if status >= 400:
            await ui.wait("/No automatic retry/.test(document.getElementById('message').textContent)",
                          "failure requires fresh review")
        await ui.wait("localStorage.length===0&&sessionStorage.length===0&&document.cookie===''"
                      "&&!document.getElementById('token').value", "no persistent browser credentials")
        await ui.click("disconnect")
        await ui.wait("document.getElementById('apply').disabled&&!document.getElementById('consent').checked",
                      "disconnect clears review")
        return response


async def verify_dashboard_browser(root, origin, project, application):
    async with browser(root, origin, "/dashboard") as ui:
        await ui.fill("token", "admin")
        await ui.evaluate("document.getElementById('auth').requestSubmit()")
        await ui.wait("!document.getElementById('project').disabled", "authorized project listing")
        await ui.fill("project", project)
        await ui.wait("document.getElementById('applications').textContent.includes(" + json.dumps(application) + ")",
                      "application metadata rendered")
        await ui.wait("!document.getElementById('token').value&&localStorage.length===0&&sessionStorage.length===0",
                      "dashboard token stays in memory")
        await ui.click("disconnect")
        await ui.wait("document.getElementById('project').disabled&&document.getElementById('applications').textContent===''",
                      "dashboard disconnect clears metadata")
        if await ui.evaluate("!!document.getElementById('apply')"):
            raise AssertionError("Read-only dashboard exposes confirmation control")


async def verify_finops_browser(root, origin, project, *, schema_version=18):
    async with browser(root, origin, "/finops") as ui:
        await ui.fill("project", project)
        await ui.fill("token", "reviewer-limited")
        await ui.click("review")
        await ui.wait("!document.getElementById('review').disabled&&"
                      "document.getElementById('message').textContent.includes('not authorized')",
                      "missing usage scope")
        await ui.wait("document.getElementById('totals').textContent===''&&"
                      "document.getElementById('states').textContent===''", "no denied usage metadata")
        await ui.fill("token", "reviewer")
        await ui.click("review")
        await ui.wait("!document.getElementById('review').disabled&&"
                      "document.getElementById('message').textContent.startsWith('Usage loaded')",
                      "authorized usage report")
        expected = ["128", "32", "96", "4", "0", "Not accounted"]
        if await ui.evaluate("Array.from(document.querySelectorAll('#totals dd'),e=>e.textContent)") != expected:
            raise AssertionError("FinOps allowance values differ")
        if await ui.evaluate("Array.from(document.querySelectorAll('#states tbody tr'),r=>Array.from(r.cells,c=>c.textContent))") != [
            ["admitted","0","0"],["claimed","0","0"],["started","0","0"],
            ["completed","1","32"],["unknown","0","0"]]:
            raise AssertionError("FinOps execution state counters differ")
        if schema_version==19:
            if await ui.evaluate("Array.from(document.querySelectorAll('#provider-totals dd'),e=>e.textContent)") != [
                    "1 / 1","0","20","4","0"]:
                raise AssertionError("FinOps provider coverage totals differ")
            if await ui.evaluate("Array.from(document.querySelectorAll('#models tbody tr'),r=>Array.from(r.cells,c=>c.textContent))") != [
                    ["fixture:tag","a"*64,"1","20","4","32"]]:
                raise AssertionError("FinOps model usage row differs")
        await ui.wait("!document.getElementById('token').value&&localStorage.length===0&&"
                      "sessionStorage.length===0&&document.cookie===''", "credentials stay in memory")
        await ui.fill("project", "unavailable")
        await ui.wait("document.getElementById('totals').textContent===''&&"
                      "document.getElementById('states').textContent===''", "project edit clears prior data")
        if schema_version==19:
            await ui.wait("document.getElementById('provider-totals').textContent===''&&"
                          "document.getElementById('models').textContent===''", "project edit clears model report")
        await ui.click("review")
        await ui.wait("!document.getElementById('review').disabled&&"
                      "document.getElementById('message').textContent.includes('not authorized')",
                      "unavailable project denied")
        await ui.fill("project", project)
        await ui.click("review")
        await ui.wait("document.getElementById('message').textContent.startsWith('Usage loaded')",
                      "repeat load with in-memory token")
        await ui.click("disconnect")
        await ui.wait("document.getElementById('totals').textContent===''&&"
                      "document.getElementById('states').textContent===''", "disconnect clears report")
        if schema_version==19:
            await ui.wait("document.getElementById('provider-totals').textContent===''&&"
                          "document.getElementById('models').textContent===''", "disconnect clears model report")
        await ui.click("review")
        await ui.wait("document.getElementById('message').textContent.includes('Supply a token')",
                      "disconnect clears in-memory token")
        if await ui.evaluate("!!document.getElementById('apply')"):
            raise AssertionError("FinOps exposes mutation control")



async def verify_task_review_browser(root, origin, project, task, objective, context_id):
    """Approve the existing disposable task using the actual same-origin DOM."""
    async with browser(root, origin, "/task-review") as ui:
        await ui.fill("project", project)
        await ui.fill("token", "reviewer")
        await ui.click("load")
        await ui.wait("!document.getElementById('load').disabled&&"
                      "document.getElementById('message').textContent.startsWith('Select a task')",
                      "task inventory")
        prefix = "/v1/task-review/projects/"+project+"/tasks"
        listing = await ui.response(prefix+"?limit=25", 200)
        if [item["task_id"] for item in listing.json()["items"]] != [task]:
            raise AssertionError("Unexpected task inventory")
        await ui.evaluate("Array.from(document.querySelectorAll('#tasks button')).find(b=>b.textContent==="
                          +json.dumps(task)+").click()")
        await ui.wait("!document.getElementById('choice').disabled&&"
                      "document.getElementById('message').textContent.startsWith('Review the exact task')",
                      "reviewed native intent")
        await ui.response(prefix+"/"+task, 200)
        await ui.response(prefix+"/"+task+"/events", 200)
        await ui.wait("document.getElementById('details').textContent.includes("+json.dumps(objective)+")&&"
                      "document.getElementById('details').textContent.includes("+json.dumps(context_id+" @ 1")+")&&"
                      "!document.querySelector('#details b')", "literal task objective and pinned context")
        await ui.wait("document.getElementById('apply').disabled&&document.getElementById('consent').disabled",
                      "decision absent by default")
        await ui.fill("choice", "reject")
        await ui.click("consent")
        await ui.wait("!document.getElementById('apply').disabled", "explicit rejection consent")
        await ui.fill("choice", "approve")
        await ui.wait("document.getElementById('apply').disabled&&!document.getElementById('consent').checked",
                      "decision change invalidates consent")
        await ui.click("consent")
        await ui.click("apply")
        await ui.wait("document.getElementById('message').textContent.startsWith('Recorded intent status: approved')",
                      "confirmed approval")
        result = await ui.response(prefix+"/"+task+"/decision", 200)
        if result.json() != {"task_id": task, "status": "approved", "revision": 2}:
            raise AssertionError("Wrong confirmed task decision")
        await ui.wait("document.getElementById('details').textContent===''&&"
                      "document.getElementById('apply').disabled&&"
                      "!document.getElementById('token').value&&localStorage.length===0&&"
                      "sessionStorage.length===0&&document.cookie===''", "review cleared and credentials in memory")
        await ui.click("disconnect")
        await ui.click("load")
        await ui.wait("document.getElementById('message').textContent.includes('Supply a token')",
                      "disconnect clears task token")


async def verify_action_review_browser(root, origin, project, action, worker, binding):
    """Confirm one bound action via real browser before the separate worker runs."""
    async with browser(root, origin, "/action-review") as ui:
        await ui.fill("project", project)
        await ui.fill("worker", worker)
        await ui.fill("token", "reviewer")
        await ui.click("browse")
        await ui.wait("document.querySelectorAll('#inventory tbody tr').length===1", "visible action inventory")
        listing=(await ui.response("/v1/action-review/projects/"+project+"/actions?limit=25",200)).json()
        if len(listing["items"])!=1 or listing["items"][0]["action_id"]!=action or listing["items"][0]["status"]!="approval":
            raise AssertionError("Wrong action inventory")
        if set(listing["items"][0])!={"action_id","kind","status","created_at"} or listing["next_cursor"] is not None:
            raise AssertionError("Action inventory disclosure")
        await ui.wait("document.getElementById('next').disabled&&!document.getElementById('token').value&&"
                      "!document.getElementById('inventory').textContent.includes('Synthetic fixture')", "metadata-only inventory")
        await ui.evaluate("document.querySelector('#inventory tbody button').click()")
        await ui.wait("document.getElementById('action').value==="+json.dumps(action)+"&&document.getElementById('preview').disabled",
                      "selection does not authorize approval")
        await ui.click("inspect")
        await ui.wait("!document.getElementById('preview').disabled", "action inspected")
        path = "/v1/action-review/projects/"+project+"/actions/"+action
        record = (await ui.response(path, 200)).json()
        if record["status"] != "approval" or record["action_id"] != action:
            raise AssertionError("Wrong action inspected")
        await ui.click("preview")
        await ui.wait("!document.getElementById('choice').disabled", "exact action assignment")
        preview = (await ui.response(path+"/preview", 200)).json()
        if preview["approval_binding"] != binding or preview["worker"] != worker:
            raise AssertionError("Wrong action approval binding")
        await ui.wait("document.getElementById('review').textContent.includes("+json.dumps(binding)+")&&"
                      "document.getElementById('review').textContent.includes('Synthetic fixture')&&"
                      "document.getElementById('apply').disabled", "displayed bound payload")
        await ui.fill("choice", "reject")
        await ui.click("consent")
        await ui.fill("choice", "approve")
        await ui.wait("document.getElementById('apply').disabled&&!document.getElementById('consent').checked",
                      "decision change clears consent")
        await ui.click("consent")
        await ui.click("apply")
        await ui.wait("document.getElementById('message').textContent.startsWith('Decision recorded: approved')",
                      "confirmed action decision")
        result = (await ui.response(path+"/decision", 200)).json()
        if result != {"approval_binding": binding, "approved": True}:
            raise AssertionError("Wrong action decision")
        await ui.wait("document.getElementById('review').textContent===''&&"
                      "document.getElementById('apply').disabled&&!document.getElementById('token').value&&"
                      "localStorage.length===0&&sessionStorage.length===0&&document.cookie===''",
                      "review cleared and token in memory only")
        await ui.click("disconnect")
        await ui.click("inspect")
        await ui.wait("document.getElementById('message').textContent.includes('Supply a human')",
                      "disconnect clears token")


async def verify_knowledge_workspace_browser(root, origin, project, namespace, promotion, binding, knowledge):
    """Inspect a pinned item and approve a promotion through the actual DOM."""
    async with browser(root, origin, "/knowledge-workspace") as ui:
        await ui.fill("project", project)
        await ui.fill("token", "fixture-access")
        await ui.click("load")
        await ui.wait("!document.getElementById('namespace').disabled&&document.getElementById('namespace').options.length===2",
                      "authorized namespace inventory")
        path="/v1/knowledge-workspace/projects/"+project+"/knowledge"
        namespaces=(await ui.response(path,200)).json()
        if [x["namespace_id"] for x in namespaces["items"]]!=[namespace]:
            raise AssertionError("Unexpected visible namespaces")
        await ui.fill("namespace", namespace)
        await ui.fill("query", "HTTP knowledge fixture")
        await ui.click("browse")
        await ui.wait("document.querySelector('#items button')!==null&&!document.getElementById('browse').disabled",
                      "knowledge search")
        ns=path+"/"+namespace
        page=(await ui.response(ns+"/search",200)).json()
        if knowledge not in [x["knowledge_id"] for x in page["items"]]:
            raise AssertionError("Missing knowledge item")
        await ui.evaluate("Array.from(document.querySelectorAll('#items button')).find(b=>b.textContent.includes('HTTP knowledge fixture')).click()")
        await ui.wait("document.getElementById('detail').textContent.includes('second revision')&&!document.getElementById('history').disabled",
                      "exact knowledge revision")
        await ui.response(ns+"/items/"+knowledge+"?version=2",200)
        await ui.click("history")
        await ui.wait("document.querySelectorAll('#versions button').length===2", "revision history")
        await ui.response(ns+"/items/"+knowledge+"/history?limit=20&after=0",200)
        await ui.click("queue")
        await ui.wait("document.querySelector('#promotions button')!==null&&!document.getElementById('queue').disabled",
                      "pending promotion queue")
        listing=(await ui.response(ns+"/promotions?limit=20",200)).json()
        if promotion not in [x["promotion_id"] for x in listing["items"]] or any("content" in x for x in listing["items"]):
            raise AssertionError("Invalid promotion metadata queue")
        await ui.evaluate("Array.from(document.querySelectorAll('#promotions button')).find(b=>b.textContent.includes("+json.dumps(promotion)+")).click()")
        await ui.wait("!document.getElementById('decision').disabled&&document.getElementById('review').textContent.includes('Reviewed private source')",
                      "exact private source review")
        review=(await ui.response(ns+"/promotions/"+promotion,200)).json()
        if review["binding_hash"]!=binding:
            raise AssertionError("Wrong promotion binding")
        await ui.fill("decision","reject")
        await ui.click("decision-consent")
        await ui.fill("decision","approve")
        await ui.wait("document.getElementById('confirm').disabled&&!document.getElementById('decision-consent').checked",
                      "decision change clears consent")
        await ui.click("decision-consent")
        await ui.click("confirm")
        await ui.wait("document.getElementById('message').textContent.startsWith('Decision recorded: approved')",
                      "promotion confirmed")
        result=(await ui.response(ns+"/promotions/"+promotion+"/decision",200)).json()
        if result["status"]!="approved" or result["revision"]!=2:
            raise AssertionError("Wrong promotion decision")
        await ui.click("disconnect")
        await ui.wait("!document.getElementById('token').value&&document.getElementById('detail').textContent===''&&"
                      "document.getElementById('review').textContent===''&&localStorage.length===0&&sessionStorage.length===0&&document.cookie===''",
                      "disconnect clears private review and credentials")


async def verify_execution_review_browser(root, origin, project, task, worker, binding,
                                          claim_after_admission, before_dispatch):
    """Use one browser across both consents; only the separate worker callback claims."""
    async with browser(root, origin, "/execution-review") as ui:
        await ui.fill("project",project)
        await ui.fill("token","reviewer")
        await ui.click("browse")
        root_path="/v1/execution-review/projects/"+project+"/tasks"
        await ui.wait("document.querySelector('#inventory tbody button')!==null","execution inventory")
        page=(await ui.response(root_path+"?limit=25",200)).json()
        rows=[x for x in page["items"] if x["task_id"]==task]
        if len(rows)!=1 or rows[0]["execution_status"]!="not_admitted" or rows[0]["reserved_output_tokens"]!=0:
            raise AssertionError("Wrong discovered execution state")
        if set(rows[0])!={"task_id","intent_status","execution_status","reserved_output_tokens","deadline"}:
            raise AssertionError("Execution inventory disclosed private fields")
        await ui.evaluate("Array.from(document.querySelectorAll('#inventory tbody button')).find(b=>b.textContent==="+json.dumps(task)+").click()")
        await ui.wait("document.getElementById('task').value==="+json.dumps(task)+"&&"
                      "document.getElementById('admission-preview').disabled","selection grants no approval")
        await ui.fill("worker",worker)
        await ui.click("inspect")
        await ui.wait("!document.getElementById('admission-preview').disabled","approved intent inspection")
        path=root_path+"/"+task
        record=(await ui.response(path,200)).json()
        if record["status"]!="approved" or record["task_id"]!=task:
            raise AssertionError("Invalid execution review intent")
        await ui.click("admission-preview")
        await ui.wait("!document.getElementById('admission-consent').disabled&&document.getElementById('admission-approve').disabled",
                      "exact admission preview")
        data=(await ui.response(path+"/admission/preview",200)).json()
        if data["binding"]!=binding or data["worker"]!=worker or data["remaining_tokens"]!="128":
            raise AssertionError("Wrong admission binding or budget")
        await ui.wait("document.getElementById('admission').textContent.includes("+json.dumps(binding)+")&&"
                      "document.getElementById('admission').textContent.includes('<b>literal</b>')&&"
                      "!document.querySelector('#admission b')","literal bound intent")
        await ui.click("admission-consent")
        await ui.click("admission-approve")
        await ui.wait("document.getElementById('message').textContent.startsWith('Admission recorded.')",
                      "confirmed admission")
        admitted=(await ui.response(path+"/admission/approve",200)).json()
        if admitted["binding"]!=binding or admitted["dispatch_enabled"] is not False:
            raise AssertionError("Admission improperly enabled dispatch")
        claim=await claim_after_admission()
        await ui.click("refresh-claim")
        await ui.wait("document.getElementById('claim').value==="+json.dumps(claim["claim_id"])+"&&"
                      "!document.getElementById('dispatch-preview').disabled&&document.getElementById('dispatch-approve').disabled",
                      "assigned claim retrieved without approval")
        handoff=(await ui.response(path+"/claim/handoff",200)).json()
        if handoff["claim_id"]!=claim["claim_id"] or handoff["worker"]!=worker or handoff["dispatch_enabled"] is not False:
            raise AssertionError("Invalid authorized claim handoff")
        await ui.click("dispatch-preview")
        await ui.wait("!document.getElementById('dispatch-consent').disabled&&document.getElementById('dispatch-approve').disabled",
                      "exact dispatch review")
        data=(await ui.response(path+"/dispatch/preview",200)).json()
        if data["claim_id"]!=claim["claim_id"] or data["worker"]!=worker or "messages" in data:
            raise AssertionError("Wrong dispatch claim or leaked prompt")
        body=await before_dispatch(claim)
        if body["dispatch_binding"]!=data["dispatch_binding"]:
            raise AssertionError("Browser reviewed a different dispatch binding")
        await ui.click("dispatch-consent")
        await ui.click("dispatch-approve")
        await ui.wait("document.getElementById('message').textContent.startsWith('Dispatch consent recorded.')",
                      "confirmed dispatch consent")
        decision=(await ui.response(path+"/dispatch/approve",200)).json()
        if decision["dispatch_binding"]!=body["dispatch_binding"] or decision["consented"] is not True:
            raise AssertionError("Wrong dispatch consent")
        await ui.click("disconnect")
        await ui.wait("!document.getElementById('token').value&&document.getElementById('admission-result').textContent===''&&"
                      "document.getElementById('dispatch-result').textContent===''&&localStorage.length===0&&sessionStorage.length===0&&document.cookie===''",
                      "disconnect clears approval data")
        return body


async def verify_action_recovery_browser(root, origin, project, action):
    """Quarantine and record an unverified finding through the actual DOM."""
    async with browser(root, origin, "/action-recovery") as ui:
        await ui.fill("project",project)
        await ui.fill("action",action)
        await ui.fill("token","reviewer")
        path="/v1/action-recovery/projects/"+project+"/actions/"+action
        await ui.click("preview")
        await ui.wait("!document.getElementById('consent').disabled","expired claim review")
        preview=(await ui.response(path+"/preview",200)).json()
        if preview["status"]!="expired" or preview["provider_verified"] or preview["dispatch_enabled"]:
            raise AssertionError("Invalid recovery preview")
        await ui.wait("document.getElementById('details').textContent.includes("+json.dumps(preview["review_digest"])+")&&"
                      "document.getElementById('confirm').disabled","bound quarantine preview")
        await ui.click("consent")
        await ui.click("confirm")
        await ui.wait("document.getElementById('message').textContent.startsWith('Recorded.')","quarantined claim")
        result=(await ui.response(path+"/confirm",200)).json()
        if result["status"]!="unknown" or result["provider_verified"] or result["dispatch_enabled"]:
            raise AssertionError("Quarantine must not verify or dispatch")
        await ui.fill("operation","reconcile")
        await ui.fill("finding","reported_not_applied")
        await ui.fill("evidence","Synthetic operator observation")
        await ui.click("preview")
        await ui.wait("!document.getElementById('consent').disabled","finding review")
        await ui.click("consent")
        await ui.fill("evidence","Synthetic operator observation <script>")
        await ui.wait("document.getElementById('confirm').disabled&&!document.getElementById('consent').checked",
                      "edited evidence invalidates consent")
        await ui.click("preview")
        await ui.wait("!document.getElementById('consent').disabled&&"
                      "document.getElementById('details').textContent.includes('<script>')&&"
                      "!document.querySelector('#details script')","untrusted evidence rendered as text")
        await ui.click("consent")
        await ui.click("confirm")
        await ui.wait("document.getElementById('message').textContent.startsWith('Recorded.')&&"
                      "document.getElementById('confirm').disabled&&!document.getElementById('evidence').value&&"
                      "!document.getElementById('token').value&&localStorage.length===0&&sessionStorage.length===0",
                      "finding recorded without provider verification")
        await ui.click("disconnect")
        await ui.click("preview")
        await ui.wait("document.getElementById('message').textContent.includes('Supply a human')","token cleared")
