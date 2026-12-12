"""Disposable loopback n8n round-trip acceptance. No model calls or real data."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3

from .agent_registry import AgentRegistry
from .approved_actions import ApprovedActions
from .connectors import ConnectorUnavailable, N8nConnector
from .context_store import ContextStore, Principal
from .identity_cli import AdminError, _existing_private_path
from .model_gateway import LocalModelTarget, ModelRegistry
from .n8n_inbound import create_n8n_inbound_app
from .setup_cli import init
from .task_store import TaskStore

TENANT = "acceptance"
PROJECT = "roundtrip"
OPERATOR = Principal(TENANT, "operator")
SERVICE = Principal(TENANT, "n8n")
KIND = "n8n.send"
AGENT = "planner"


def _write(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def _ports(hub_port, n8n_port):
    if (any(type(p) is not int or not 1024 <= p <= 65535 for p in (hub_port, n8n_port))
            or hub_port == n8n_port):
        raise ValueError("distinct unprivileged loopback ports required")


def workflow(config):
    """Importable reference graph. Credentials are assigned privately in n8n."""
    path = "uaip-acceptance-" + config["run_id"]
    prepare_code = """const body = $input.first().json.body;
if (!body || typeof body !== 'object' || Array.isArray(body)
    || Object.keys(body).sort().join(',') !== 'data,event_id'
    || typeof body.event_id !== 'string' || !/^[a-zA-Z0-9_-]{1,100}$/.test(body.event_id)
    || !body.data || typeof body.data !== 'object' || Array.isArray(body.data)
    || Object.keys(body.data).join(',') !== 'objective'
    || typeof body.data.objective !== 'string'
    || !body.data.objective.trim() || body.data.objective.length > 16384) {
  throw new Error('Invalid synthetic acceptance event');
}
const raw = JSON.stringify({event_id: body.event_id, objective: body.data.objective});
return [{json: {event_id: body.event_id, raw, timestamp: String(Math.floor(Date.now()/1000))}}];"""
    nodes = [
        ("Receive approved event", "webhook", 2.3, {
            "httpMethod": "POST", "path": path, "authentication": "headerAuth",
            "responseMode": "responseNode", "options": {},
        }),
        ("Prepare exact body", "code", 2, {"jsCode": prepare_code}),
        ("Sign exact bytes", "crypto", 2, {
            "action": "hmac", "type": "SHA256", "binaryData": False,
            "value": "={{ $json.timestamp + '.' + $json.raw }}",
            "dataPropertyName": "signature", "encoding": "hex",
        }),
        ("Submit to hub", "httpRequest", 4.5, {
            "method": "POST", "url": f"http://127.0.0.1:{config['hub_port']}/n8n/events",
            "sendHeaders": True, "headerParameters": {"parameters": [
                {"name": "X-UAIP-Timestamp", "value": "={{ $('Prepare exact body').first().json.timestamp }}"},
                {"name": "X-UAIP-Signature", "value": "={{ $json.signature }}"},
            ]},
            "sendBody": True, "contentType": "raw", "rawContentType": "application/json",
            "body": "={{ $('Prepare exact body').first().json.raw }}",
            "options": {"redirect": {"redirect": {"followRedirects": False}}, "timeout": 10000},
        }),
        ("Acknowledge durable task", "respondToWebhook", 1.5, {
            "respondWith": "json",
            "responseBody": "={{ { accepted: $json.status === 'approval' && typeof $json.task_id === 'string', event_id: $('Prepare exact body').first().json.event_id } }}",
            "options": {},
        }),
    ]
    graph = [{"id": f"uaip-{i}", "name": name, "type": "n8n-nodes-base." + kind,
              "typeVersion": version, "position": [240*i, 0], "parameters": params,
              "retryOnFail": False} for i, (name, kind, version, params) in enumerate(nodes)]
    graph[0]["webhookId"] = config["run_id"]
    connections = {node["name"]: {"main": [[{"node": graph[i+1]["name"], "type": "main", "index": 0}]]}
                   for i, node in enumerate(graph[:-1])}
    return {"name": "UAIP synthetic acceptance " + config["run_id"], "nodes": graph,
            "connections": connections, "active": False,
            "settings": {"executionOrder": "v1", "saveDataSuccessExecution": "none",
                         "saveDataErrorExecution": "none", "saveManualExecutions": False}}


def prepare(directory, *, hub_port=8766, n8n_port=5678):
    _ports(hub_port, n8n_port)
    root = Path(directory).absolute()
    parent = root.parent.stat()
    if root.parent.resolve(strict=True) != root.parent or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ValueError("use a canonical private operator-owned parent")
    root.mkdir(mode=0o700, exist_ok=False)
    config = {"run_id": secrets.token_hex(16), "header_token": secrets.token_hex(32),
              "hmac_secret": secrets.token_hex(32), "hub_port": hub_port, "n8n_port": n8n_port}
    database = root / "acceptance.sqlite"
    init(database, TENANT, PROJECT, OPERATOR.user_id)
    store = ContextStore(database)
    store.set_membership(TENANT, PROJECT, SERVICE.user_id, "writer")
    models = ModelRegistry(store)
    models.provision(TENANT, PROJECT, "fixture", LocalModelTarget("synthetic:unused", "a"*64))
    agents = AgentRegistry(models)
    agents.provision(TENANT, PROJECT, AGENT, "fixture", ["plan"])
    TaskStore(agents)
    _write(root / "private.json", config)
    _write(root / "workflow.json", workflow(config))
    return root


def _load(directory):
    root = Path(directory).absolute()
    config_path = _existing_private_path(root / "private.json")
    with config_path.open("rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("invalid private acceptance profile")
    cfg = json.loads(raw)
    if (not isinstance(cfg, dict) or set(cfg) != {"run_id", "header_token", "hmac_secret", "hub_port", "n8n_port"}
            or any(not isinstance(cfg[k], str) or not re.fullmatch(pattern, cfg[k])
                   for k, pattern in (("run_id", "[0-9a-f]{32}"), ("header_token", "[0-9a-f]{64}"),
                                      ("hmac_secret", "[0-9a-f]{64}")))):
        raise ValueError("invalid private acceptance profile")
    _ports(cfg["hub_port"], cfg["n8n_port"])
    store = ContextStore(_existing_private_path(root / "acceptance.sqlite"))
    return cfg, store, TaskStore(AgentRegistry(ModelRegistry(store)))


def inbound_app(directory):
    cfg, _, tasks = _load(directory)
    return create_n8n_inbound_app(tasks, SERVICE, project_id=PROJECT, agent_id=AGENT,
                                  capabilities=["plan"], signing_key=cfg["hmac_secret"].encode("ascii"))


async def probe(directory, *, transport=None):
    """One-shot synthetic round trip; only a real operator-run n8n is live evidence."""
    cfg, store, tasks = _load(directory)
    url = f"http://127.0.0.1:{cfg['n8n_port']}/webhook/uaip-acceptance-{cfg['run_id']}"
    valid = N8nConnector(url, cfg["header_token"], transport=transport)
    invalid = N8nConnector(url, secrets.token_hex(32), transport=transport)
    actions = ApprovedActions(store, {(TENANT, PROJECT, KIND): valid,
                                      (TENANT, PROJECT, "n8n.denied"): invalid})
    if tasks.list(OPERATOR, PROJECT)["items"] or actions.list(OPERATOR, PROJECT)["items"]:
        raise ValueError("acceptance workspace already used; do not retry")
    event = "synthetic-" + cfg["run_id"]
    payload = {"event_id": event, "data": {"objective": "Prepare a synthetic support response"}}

    async def send(key, data, *, kind=KIND, reject=False):
        record = actions.submit(OPERATOR, PROJECT, kind, data, key)
        identifier = record["action_id"]
        actions.decide(OPERATOR, PROJECT, identifier, True, expected_revision=1)
        try:
            result = await actions.run(OPERATOR, PROJECT, identifier, expected_revision=2)
        except ConnectorUnavailable:
            if reject and actions.get(OPERATOR, PROJECT, identifier)["status"] == "unknown":
                return
            raise
        if reject or result["status"] != "completed" or result["result"].get("accepted") is not True:
            raise ValueError("unexpected acceptance outcome")

    def only_task():
        page = tasks.list(OPERATOR, PROJECT)
        if len(page["items"]) != 1 or page["next_cursor"] is not None:
            raise ValueError("expected exactly one durable task")
        task = tasks.get(OPERATOR, PROJECT, page["items"][0]["task_id"])
        env = task["envelope"]
        if (env["status"] != "approval" or env["requested_by"] != SERVICE.user_id
                or env["target_agent"] != AGENT or env["objective"] != payload["data"]["objective"]
                or env["idempotency_key"] != "n8n:" + event or task["result"] is not None):
            raise ValueError("unexpected task state or binding")
        return env["task_id"]

    await send("initial", payload)
    task_id = only_task()
    await send("replay", payload)
    if only_task() != task_id:
        raise ValueError("replay created another task")
    await send("changed", {**payload, "data": {"objective": "Different synthetic objective"}}, reject=True)
    await send("wrong-auth", {**payload, "event_id": event + "-bad"}, kind="n8n.denied", reject=True)
    if only_task() != task_id:
        raise ValueError("negative request changed task state")
    store.set_membership(TENANT, PROJECT, SERVICE.user_id, None)
    await send("revoked", {**payload, "event_id": event + "-revoked"}, reject=True)
    if only_task() != task_id:
        raise ValueError("revoked service created task")
    return {"roundtrip_evidence_passed": True, "approved_deliveries": 2,
            "negative_deliveries_unknown": 3, "durable_tasks": 1, "task_status": "approval",
            "real_n8n_product_verified": False,
            "note": "Record actual n8n version and execution evidence separately; HTTP failures alone do not prove their cause."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "serve", "probe"))
    parser.add_argument("--directory", required=True)
    parser.add_argument("--hub-port", type=int, default=8766)
    parser.add_argument("--n8n-port", type=int, default=5678)
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            prepare(args.directory, hub_port=args.hub_port, n8n_port=args.n8n_port)
            print("Private synthetic workspace created; follow docs/phase2-n8n-acceptance.md")
        elif args.command == "serve":
            import uvicorn
            cfg, _, _ = _load(args.directory)
            uvicorn.run(inbound_app(args.directory), host="127.0.0.1", port=cfg["hub_port"],
                        proxy_headers=False, access_log=False, log_level="warning")
        else:
            print(json.dumps(asyncio.run(probe(args.directory)), indent=2))
    except (AdminError, ConnectorUnavailable, ValueError, TypeError, KeyError, OSError, sqlite3.Error):
        parser.exit(1, "Synthetic n8n acceptance failed; inspect private test logs and do not replay this workspace.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
