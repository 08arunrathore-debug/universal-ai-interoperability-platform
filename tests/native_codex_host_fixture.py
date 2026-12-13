"""Disposable native Codex app-server acceptance, without model inference."""
import asyncio
import base64
from contextlib import contextmanager
import json
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time
from uuid import uuid4

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REPO=Path(__file__).resolve().parents[1]
LAUNCHER=Path(__file__).with_name("native_mcp_stdio_fixture.py").resolve()


@contextmanager
def _codex(test,binary,root,config):
    home=root/"home"
    work=root/"work"
    home.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    fd=os.open(home/"config.toml",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as stream:
        stream.write(
            'model_provider = "offline"\nmodel = "offline-model"\n'
            '[model_providers.offline]\nname = "Offline"\n'
            'base_url = "http://127.0.0.1:9/v1"\nwire_api = "responses"\n'
            '[analytics]\nenabled = false\n'
            '[mcp_servers.platform]\ncommand = '+json.dumps(sys.executable)+'\n'
            'args = '+json.dumps([str(LAUNCHER)])+'\n'
            '[mcp_servers.platform.env]\nPYTHONPATH = '+json.dumps(str(REPO))+'\n'
            'UAI_NATIVE_MCP_TEST_CONFIG = '+json.dumps(json.dumps(config))+'\n')
    env={"HOME":str(home),"CODEX_HOME":str(home),"XDG_CONFIG_HOME":str(home/"config"),
         "XDG_CACHE_HOME":str(home/"cache"),"XDG_DATA_HOME":str(home/"share"),
         "PATH":os.defpath,"HTTP_PROXY":"http://127.0.0.1:9",
         "HTTPS_PROXY":"http://127.0.0.1:9","ALL_PROXY":"http://127.0.0.1:9",
         "NO_PROXY":"127.0.0.1,localhost"}
    process=subprocess.Popen([str(binary),"app-server"],cwd=work,env=env,
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        text=True,bufsize=1,start_new_session=True)
    messages=queue.Queue()

    def receive():
        for line in process.stdout:
            messages.put(line)

    reader=threading.Thread(target=receive,daemon=True)
    reader.start()
    next_id=0

    def request(method,params):
        nonlocal next_id
        next_id+=1
        process.stdin.write(json.dumps({"id":next_id,"method":method,"params":params})+"\n")
        process.stdin.flush()
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            try:
                message=json.loads(messages.get(timeout=max(.01,deadline-time.monotonic())))
            except queue.Empty:
                break
            if message.get("id")==next_id:
                test.assertNotIn("error",message.keys(),"Codex RPC failed: "+method)
                return message["result"]
        test.fail("Codex RPC timeout: "+method)

    try:
        request("initialize",{"clientInfo":{"name":"native-offline-test","version":"1"},
            "capabilities":{"experimentalApi":True}})
        process.stdin.write('{"method":"initialized","params":{}}\n')
        process.stdin.flush()
        status=request("mcpServerStatus/list",{})
        server=next(item for item in status["data"] if item["name"]=="platform")
        test.assertTrue({"context_publish","context_get","context_search_page","handoff_get",
                         "handoff_list","artifact_get","artifact_list"}<=set(server["tools"]))
        thread=request("thread/start",{"cwd":str(work),"ephemeral":True})["thread"]["id"]

        def call(tool,args,*,denied=False):
            result=request("mcpServer/tool/call",{"threadId":thread,"server":"platform",
                "tool":tool,"arguments":args})
            test.assertEqual(bool(result.get("isError")),denied,"Unexpected Codex result: "+tool)
            return result.get("structuredContent")

        yield call
    finally:
        try:
            os.killpg(process.pid,signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid,signal.SIGKILL)
            process.wait(timeout=10)
        try:
            os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.stdin.close()
        reader.join(timeout=5)
        if not reader.is_alive():
            process.stdout.close()


def verify_native_codex_host(test,database,roles,role_dsns,writer,reviewer):
    binary=Path(os.environ["CODEX_MCP_HOST_BINARY"])
    test.assertTrue(binary.is_absolute() and binary.is_file(),"Pinned Codex binary required")
    project="native-codex-host"
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for actor in (writer,reviewer):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",
                         (project,actor.user_id))

    def config(actor):
        return {"tenant":actor.tenant_id,"user":actor.user_id,"project":project,
            "subject_type":"human","roles":{
                name:{"database":roles[name].target.database,"role":roles[name].target.role,
                      "dsn":role_dsns[name]} for name in
                ("context","document","knowledge","promotion","semantic","ingest")}}

    tag="native-host-"+uuid4().hex
    original="Synthetic original "+uuid4().hex
    revised="Synthetic revision "+uuid4().hex

    async def exchange():
        params=StdioServerParameters(command=sys.executable,args=[str(LAUNCHER)],cwd=REPO,
            env={"PYTHONPATH":str(REPO),"UAI_NATIVE_MCP_TEST_CONFIG":json.dumps(config(reviewer))})
        async with stdio_client(params) as (read,write):
            async with ClientSession(read,write) as session:
                await session.initialize()

                async def call(name,args):
                    result=await session.call_tool(name,args)
                    test.assertFalse(result.isError,"Unexpected SDK result: "+name)
                    return result.structuredContent

                found=await call("context_search_page",{"query":tag})
                test.assertEqual(len(found["items"]),1)
                cid=found["items"][0]["context_id"]
                pinned=await call("context_get",{"context_id":cid,"version":1})
                handoff=await call("handoff_create",{"summary":tag,
                    "instructions":"Synthetic host exchange only",
                    "context_refs":[{"context_id":cid,"version":pinned["version"]}]})
                artifact=await call("artifact_publish",{"title":tag,
                    "content_base64":base64.b64encode(pinned["content"].encode()).decode()})
                return handoff["handoff_id"],artifact["artifact_id"]

    with tempfile.TemporaryDirectory(prefix="native-codex-host-") as directory:
        with _codex(test,binary,Path(directory),config(writer)) as call:
            first=call("context_publish",{"summary":tag,"content":original})
            cid=first["context_id"]
            hid,aid=asyncio.run(exchange())
            second=call("context_publish",{"summary":tag,"content":revised,
                "context_id":cid,"expected_version":1})
            test.assertEqual(second["version"],2)
            handoffs=call("handoff_list",{})
            matches=[row for row in handoffs["items"] if row["summary"]==tag]
            test.assertEqual([row["handoff_id"] for row in matches],[hid])
            handoff=call("handoff_get",{"handoff_id":matches[0]["handoff_id"]})
            test.assertEqual(handoff["context_refs"],[{"context_id":cid,"version":1}])
            artifacts=call("artifact_list",{})
            matches=[row for row in artifacts["items"] if row["title"]==tag]
            test.assertEqual([row["artifact_id"] for row in matches],[aid])
            artifact=call("artifact_get",{"artifact_id":matches[0]["artifact_id"]})
            pinned=call("context_get",{"context_id":cid,"version":1})
            latest=call("context_get",{"context_id":cid})
            test.assertEqual(base64.b64decode(artifact["content_base64"]).decode(),pinned["content"])
            test.assertEqual(pinned["content"],original)
            test.assertEqual(latest["content"],revised)
            with database.transaction() as conn:
                conn.execute("UPDATE uai_persistence.memberships SET role='viewer' WHERE tenant_id='t' AND project_id=%s AND user_id=%s",
                             (project,writer.user_id))
            call("context_publish",{"summary":"Denied","content":"Must not be written"},denied=True)
            test.assertEqual(call("context_get",{"context_id":cid,"version":1})["content"],original)
            with database.transaction() as conn:
                conn.execute("DELETE FROM uai_persistence.memberships WHERE tenant_id='t' AND project_id=%s AND user_id=%s",
                             (project,writer.user_id))
            call("context_get",{"context_id":cid},denied=True)

    print("Native Codex offline app-server and separate SDK: discovery, pinned context/artifact/handoff exchange, live authorization verified")
