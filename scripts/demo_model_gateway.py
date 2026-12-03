"""One real local LiteLLM generation without API keys; requires Ollama and a model.

Run: .venv/bin/python scripts/demo_model_gateway.py
Install optional requirements-gateway.txt first. No model is downloaded here.
"""
import argparse
import asyncio
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx
from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.model_gateway import LocalModelTarget, ModelGateway, ModelRegistry


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="llama3.2:latest")
    args = parser.parse_args()
    async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
        response = await client.get("http://127.0.0.1:11434/api/tags")
        response.raise_for_status()
        models = [m for m in response.json()["models"] if m["name"] == args.model]
    if len(models) != 1:
        raise SystemExit("Install a local Ollama model before running this demo.")
    with tempfile.TemporaryDirectory(prefix="gateway-demo-") as directory:
        store = ContextStore(Path(directory) / "demo.sqlite")
        store.provision_project("demo", "project")
        store.set_membership("demo", "project", "user", "writer")
        principal = Principal("demo", "user")
        registry = ModelRegistry(store)
        registry.provision("demo", "project", "local-model", LocalModelTarget(args.model, models[0]["digest"], 32))
        gateway = ModelGateway(registry)
        messages = [{"role":"user", "content":"Reply with the single word READY."}]
        result = await gateway.complete(principal, "project", "local-model", messages, max_tokens=16)
        print("Real local LiteLLM completion passed: " + result["text"].strip())
        print("Usage is provider-reported; billing and reservations are not implemented.")
        store.set_membership("demo", "project", "user", None)
        try:
            await gateway.complete(principal, "project", "local-model", messages, max_tokens=16)
        except AccessDenied:
            print("Revoked generation access denied before invocation.")
        else:
            raise SystemExit("Revocation check failed")
    print("Temporary gateway demo data deleted.")


if __name__ == "__main__":
    asyncio.run(main())
