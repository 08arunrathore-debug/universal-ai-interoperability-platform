"""Demonstrate real local embeddings; requires a previously pulled Ollama model.

Run from the repo: .venv/bin/python scripts/demo_semantic_memory.py
No model download, paid API or provider credentials are used by this script.
"""
import argparse
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx
from platform_core.context_store import ContextStore, Principal
from platform_core.semantic_memory import OllamaEmbedder, SemanticMemory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="all-minilm:latest")
    args = parser.parse_args()
    with httpx.Client(timeout=10, trust_env=False, follow_redirects=False) as client:
        response = client.get("http://127.0.0.1:11434/api/tags")
        response.raise_for_status()
        matches = [model for model in response.json()["models"] if model["name"] == args.model]
    if len(matches) != 1:
        raise SystemExit("Model unavailable. Pull the model in Ollama before running this demo.")
    embedder = OllamaEmbedder(model=args.model, digest=matches[0]["digest"])
    with tempfile.TemporaryDirectory(prefix="semantic-demo-") as directory:
        store = ContextStore(Path(directory) / "demo.sqlite")
        store.provision_project("demo", "project")
        store.set_membership("demo", "project", "user", "writer")
        principal = Principal("demo", "user")
        memory = SemanticMemory(store, embedder)
        examples = [("Account recovery", "Users reset forgotten credentials through email verification."),
                    ("Garden care", "Water the tomato plants twice a week and fertilize the soil."),
                    ("Build process", "Compile source files and cache dependencies before deploying the application.")]
        expected = None
        for summary, content in examples:
            context = store.publish(principal, "project", summary, content)
            memory.index(principal, "project", context["context_id"])
            if expected is None:
                expected = context["context_id"]
        result = memory.search(principal, "project", "How can users regain access to their account?", limit=1)
        if not result["items"] or result["items"][0]["context_id"] != expected:
            raise SystemExit("Semantic ranking check failed")
        print("Real local embedding retrieval passed: account recovery ranked first.")
        print("Model: " + memory.fingerprint)
        store.set_membership("demo", "project", "user", None)
        from platform_core.context_store import AccessDenied
        try:
            memory.search(principal, "project", "account recovery")
        except AccessDenied:
            print("Revoked access denied.")
        else:
            raise SystemExit("Revocation check failed")
    print("Temporary semantic demo data deleted.")


if __name__ == "__main__":
    main()
