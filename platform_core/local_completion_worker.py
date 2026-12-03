"""Internal one-shot local LiteLLM worker. Input/output is bounded JSON on pipes.

Run only through LiteLLMLocalClient. This process has no inherited API keys and
uses fixed local Ollama routing. Python audit hooks are not an OS sandbox.
"""
import asyncio
import contextlib
import ipaddress
import json
import os
import re
import sys


def network_guard(event, args):
    if event == "socket.getaddrinfo":
        host = args[0]
    elif event == "socket.connect":
        address = args[1]
        if not isinstance(address, tuple):
            raise PermissionError("Only loopback model connections are allowed")
        host = address[0]
    else:
        return
    if host == "localhost":
        return
    try:
        allowed = ipaddress.ip_address(host).is_loopback
    except ValueError:
        allowed = False
    if not allowed:
        raise PermissionError("Only loopback model connections are allowed")


async def run(data):
    if not isinstance(data, dict) or set(data) != {"model", "digest", "messages", "max_tokens"}:
        raise ValueError("invalid worker input")
    if not isinstance(data["model"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9_/.-]{0,95}:[a-z0-9_.-]{1,32}", data["model"]):
        raise ValueError("invalid worker model")
    if not isinstance(data["digest"], str) or not re.fullmatch(r"[a-f0-9]{64}", data["digest"]):
        raise ValueError("invalid worker model digest")
    if type(data["max_tokens"]) is not int or not 1 <= data["max_tokens"] <= 4096:
        raise ValueError("invalid worker output bound")
    os.environ["LITELLM_OFFLINE_MODE"] = "true"
    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "true"
    sys.addaudithook(network_guard)
    import httpx
    import litellm
    litellm.telemetry = False
    litellm.suppress_debug_info = True
    litellm.set_verbose = False
    async def pinned_model():
        async with httpx.AsyncClient(timeout=5, trust_env=False, follow_redirects=False) as client:
            async with client.stream("GET", "http://127.0.0.1:11434/api/tags") as response:
                response.raise_for_status()
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > 2 * 1024 * 1024:
                        raise ValueError("oversized model inventory")
        matches = [model for model in json.loads(body)["models"] if model.get("name") == data["model"]]
        if (len(matches) != 1 or matches[0].get("digest") != data["digest"]
                or matches[0].get("remote_host") or matches[0].get("remote_model")):
            raise ValueError("local model does not match pinned deployment")
    await pinned_model()
    response = await litellm.acompletion(model="ollama_chat/" + data["model"],
        api_base="http://127.0.0.1:11434", messages=data["messages"], max_tokens=data["max_tokens"],
        stream=False, temperature=0, timeout=45, num_retries=0, caching=False,
        keep_alive=0)
    await pinned_model()
    text = response.choices[0].message.content
    if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > 262144:
        raise ValueError("invalid model text")
    usage = response.usage
    counts = None if usage is None else {"prompt_tokens":usage.prompt_tokens, "completion_tokens":usage.completion_tokens}
    return {"text":text, "usage":counts}


def main():
    try:
        raw = sys.stdin.buffer.read(131073)
        if len(raw) > 131072:
            raise ValueError("worker input exceeds limit")
        data = json.loads(raw)
        with contextlib.redirect_stdout(sys.stderr):
            result = asyncio.run(run(data))
        sys.stdout.write(json.dumps(result, ensure_ascii=False))
    except Exception:
        sys.stdout.write('{"error":"Local model completion unavailable"}')
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
