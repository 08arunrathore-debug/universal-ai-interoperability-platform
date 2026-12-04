"""Real local text-task lifecycle with a demonstration approval and durable outbox.

Requires optional requirements-gateway.txt, Ollama and an installed local model.
It performs no coding, external publishing, notifications or provider login.
"""
import argparse
import asyncio
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx
from platform_core.agent_registry import AgentRegistry
from platform_core.context_store import Conflict, ContextStore, Principal
from platform_core.model_gateway import LocalModelTarget, ModelGateway, ModelRegistry
from platform_core.task_outbox import TaskOutboxPublisher
from platform_core.task_runner import LocalTaskRunner
from platform_core.task_store import TaskStore


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="llama3.2:latest")
    args = parser.parse_args()
    async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
        response = await client.get("http://127.0.0.1:11434/api/tags")
        response.raise_for_status()
        models = [m for m in response.json()["models"] if m["name"] == args.model]
    if len(models) != 1:
        raise SystemExit("Install a local Ollama model first; this demo downloads no models.")
    with tempfile.TemporaryDirectory(prefix="task-demo-") as directory:
        store = ContextStore(Path(directory) / "demo.sqlite")
        store.provision_project("demo", "project")
        store.set_membership("demo", "project", "user", "writer")
        principal = Principal("demo", "user")
        context = store.publish(principal, "project", "Access decision", "Only current project members may retrieve shared context.")
        models_registry = ModelRegistry(store)
        models_registry.provision("demo", "project", "local", LocalModelTarget(args.model, models[0]["digest"], 32))
        agents = AgentRegistry(models_registry)
        agents.provision("demo", "project", "planner", "local", ["plan"])
        tasks = TaskStore(agents)
        runner = LocalTaskRunner(tasks, ModelGateway(models_registry))
        arguments = (principal, "project", "planner", "Reply with the single word READY.", "demo-once", ["plan"],
                     [{"context_id":context["context_id"], "version":1}])
        created = tasks.submit(*arguments, max_tokens=16, max_runtime_seconds=60)
        task_id = created["envelope"]["task_id"]
        try:
            await runner.run(principal, "project", task_id, expected_revision=1)
        except Conflict:
            print("Unapproved execution blocked.")
        else:
            raise SystemExit("Approval check failed")
        # Deliberate test decision, not evidence of a physical human interaction.
        queued = tasks.decide(principal, "project", task_id, True, expected_revision=1)
        result = await runner.run(principal, "project", task_id, expected_revision=queued["revision"])
        if result["envelope"]["status"] != "completed":
            raise SystemExit("Local task failed: " + result["result"]["error_code"])
        print("Approved local task completed: " + result["result"]["text"].strip())
        repeated = tasks.submit(*arguments, max_tokens=16, max_runtime_seconds=60)
        if repeated != result:
            raise SystemExit("Idempotent replay did not preserve the result")
        print("Duplicate submission returned the durable result without re-execution.")
        received = set()
        async def accept(event): received.add(event["event_id"])
        publisher = TaskOutboxPublisher(tasks, "demo", "project")
        count = await publisher.publish(accept)
        if count != 4 or len(received) != 4 or await publisher.publish(accept) != 0:
            raise SystemExit("Outbox delivery check failed")
        print("Four lifecycle events delivered and acknowledged.")
    print("Temporary task demo data deleted.")


if __name__ == "__main__":
    asyncio.run(main())
