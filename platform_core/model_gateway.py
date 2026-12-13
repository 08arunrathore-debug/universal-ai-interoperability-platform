"""Initial project-scoped local model gateway and trusted deployment registry.

Only trusted operators configure deployments. Client requests select registered
IDs, never provider names, endpoints, credentials or arbitrary model parameters.
This phase supports local Ollama text generation only, with no paid API fallback.
"""
from .telemetry import observed, trace_headers

import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from uuid import uuid4

from .content_policy import ContentRejected, check_content
from .context_store import ContextStore, NotFound, _identifier, _text


class GatewayUnavailable(Exception):
    """The configured model could not produce a bounded text response."""


def _completion_id():
    """Generate a UUID compatible with strict downstream DLP scanning.

    Only system-generated metadata is resampled; user and model content is
    never changed or exempted. Keep the UUID format and bounded failure path.
    """
    for _ in range(16):
        candidate = str(uuid4())
        try:
            check_content(candidate, personal_data=True)
        except ContentRejected:
            continue
        return candidate
    raise GatewayUnavailable("Completion identifier generation unavailable")


@dataclass(frozen=True)
class LocalModelTarget:
    model: str
    digest: str
    max_tokens: int = 512

    def __post_init__(self):
        if not isinstance(self.model, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_/.-]{0,95}:[a-z0-9_.-]{1,32}", self.model):
            raise ValueError("local models require an explicit tag")
        if not isinstance(self.digest, str) or not re.fullmatch(r"[a-f0-9]{64}", self.digest):
            raise ValueError("local models require a pinned SHA-256 digest")
        if type(self.max_tokens) is not int or not 1 <= self.max_tokens <= 4096:
            raise ValueError("max_tokens must be between 1 and 4096")


class ModelRegistry:
    def __init__(self, store):
        if not isinstance(store, ContextStore):
            raise TypeError("store must be a ContextStore")
        self._store = store
        with store._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS model_deployments (
                tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, model_id TEXT NOT NULL,
                model TEXT NOT NULL, digest TEXT NOT NULL, max_tokens INTEGER NOT NULL,
                enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                PRIMARY KEY(tenant_id, project_id, model_id),
                FOREIGN KEY(tenant_id, project_id) REFERENCES projects(tenant_id, project_id))""")

    def provision(self, tenant_id, project_id, model_id, target):
        """Trusted operator only. Deployment IDs are immutable; use a new ID to change a target."""
        for value, name in ((tenant_id,"tenant_id"), (project_id,"project_id"), (model_id,"model_id")):
            _identifier(value, name)
        if not isinstance(target, LocalModelTarget):
            raise TypeError("target must be a LocalModelTarget")
        with self._store._connect() as db:
            db.execute("INSERT INTO model_deployments VALUES (?, ?, ?, ?, ?, ?, 1)",
                       (tenant_id, project_id, model_id, target.model, target.digest, target.max_tokens))

    def set_enabled(self, tenant_id, project_id, model_id, enabled):
        """Trusted operator only; disabled deployments fail subsequent authorization checks."""
        for value, name in ((tenant_id,"tenant_id"), (project_id,"project_id"), (model_id,"model_id")):
            _identifier(value, name)
        if type(enabled) is not bool:
            raise ValueError("enabled must be boolean")
        with self._store._connect() as db:
            result = db.execute("UPDATE model_deployments SET enabled=? WHERE tenant_id=? AND project_id=? AND model_id=?",
                                (int(enabled), tenant_id, project_id, model_id))
            if result.rowcount != 1:
                raise NotFound("model deployment not found")

    def resolve(self, db, principal, project_id, model_id, *, write=False):
        _identifier(model_id, "model_id")
        self._store._authorize(db, principal, project_id, write=write,operation="model.execute" if write else "model.read")
        row = db.execute("SELECT * FROM model_deployments WHERE tenant_id=? AND project_id=? AND model_id=? AND enabled=1",
                         (principal.tenant_id, project_id, model_id)).fetchone()
        if row is None:
            raise NotFound("model deployment not found")
        return LocalModelTarget(row["model"], row["digest"], row["max_tokens"])

    def list(self, principal, project_id, *, limit=100, after=None):
        self._store._validate_page(limit, after)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation="model.read")
            rows = db.execute("""SELECT model_id, model, max_tokens, enabled FROM model_deployments
                WHERE tenant_id=? AND project_id=? AND model_id>? ORDER BY model_id LIMIT ?""",
                (principal.tenant_id, project_id, after or "", limit + 1)).fetchall()
            return self._store._page(rows, limit, "model_id")


class LiteLLMLocalClient:
    """Run the optional SDK in a fresh child with no inherited cloud credentials.

    This bounds lifetime and captured output. It is not an operating-system
    sandbox: code still runs as the same OS account. The worker's Python network
    guard is defense in depth, not a boundary against malicious native code.
    """
    async def complete(self, target, messages, max_tokens):
        worker = Path(__file__).with_name("local_completion_worker.py")
        proc = await asyncio.create_subprocess_exec(sys.executable, "-I", str(worker),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env={"LITELLM_OFFLINE_MODE":"true", "LITELLM_LOCAL_MODEL_COST_MAP":"true", "PYTHONUTF8":"1"})
        async def bounded_read(stream, bound):
            result = bytearray()
            while chunk := await stream.read(8192):
                result.extend(chunk)
                if len(result) > bound:
                    raise GatewayUnavailable("Local model output exceeded limit")
            return bytes(result)
        readers = [asyncio.create_task(bounded_read(proc.stdout, 512 * 1024)),
                   asyncio.create_task(bounded_read(proc.stderr, 64 * 1024))]
        try:
            async with asyncio.timeout(90):
                payload = json.dumps({"model":target.model, "digest":target.digest,
                    "messages":messages, "max_tokens":max_tokens}, ensure_ascii=False).encode()
                proc.stdin.write(payload)
                await proc.stdin.drain()
                proc.stdin.close()
                stdout, _ = await asyncio.gather(*readers)
                await proc.wait()
                if proc.returncode != 0:
                    raise GatewayUnavailable("Local model completion unavailable")
                result = json.loads(stdout)
                if not isinstance(result, dict) or "error" in result:
                    raise GatewayUnavailable("Local model completion unavailable")
                return result
        except (OSError, ValueError, TimeoutError):
            raise GatewayUnavailable("Local model completion unavailable") from None
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await proc.wait()
            for reader in readers:
                reader.cancel()
            await asyncio.gather(*readers, return_exceptions=True)


class ModelGateway:
    def __init__(self, registry, *, client=None, max_concurrent=1):
        if not isinstance(registry, ModelRegistry):
            raise TypeError("registry must be a ModelRegistry")
        if type(max_concurrent) is not int or not 1 <= max_concurrent <= 4:
            raise ValueError("max_concurrent must be between 1 and 4")
        self.registry, self._store = registry, registry._store
        self._client = client if client is not None else LiteLLMLocalClient()
        self._slots = asyncio.Semaphore(max_concurrent)

    def _target(self, principal, project_id, model_id):
        with self._store._connect() as db:
            db.execute("BEGIN")
            return self.registry.resolve(db, principal, project_id, model_id, write=True)

    def _check_inputs(self,principal,project_id,*values):
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db,principal,project_id,write=True,operation="model.execute")
            self._store._check_content(db,principal,project_id,*values)

    def _finish(self, principal, project_id, model_id, target, completion_id, text):
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = self.registry.resolve(db, principal, project_id, model_id, write=True)
            if current != target:
                raise GatewayUnavailable("Model deployment changed")
            self._store._check_content(db,principal,project_id,text)
            self._store._audit(db, principal, project_id, "model.complete", completion_id)

    @observed('model.complete')
    async def complete(self, principal, project_id, model_id, messages, *, max_tokens=256):
        if not isinstance(messages, list) or not 1 <= len(messages) <= 32:
            raise ValueError("messages must contain 1 to 32 text messages")
        validated, total = [], 0
        for message in messages:
            if not isinstance(message, dict) or set(message) != {"role", "content"} or message["role"] not in ("user", "assistant"):
                raise ValueError("messages accept only user/assistant role and text content")
            _text(message["content"], "message content", 32768)
            total += len(message["content"].encode("utf-8"))
            validated.append(dict(message))
        if total > 65536 or type(max_tokens) is not int or not 1 <= max_tokens <= 4096:
            raise ValueError("completion input exceeds limit")
        target = await asyncio.to_thread(self._target, principal, project_id, model_id)
        if max_tokens > target.max_tokens:
            raise ValueError("requested output exceeds deployment limit")
        await asyncio.to_thread(self._check_inputs,principal,project_id,*(message["content"] for message in validated))
        if self._slots.locked():
            raise GatewayUnavailable("Local model gateway is busy")
        async with self._slots:
            result = await self._client.complete(target, validated, max_tokens)
        text = result.get("text") if isinstance(result, dict) else None
        if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > 262144:
            raise GatewayUnavailable("Invalid model response")
        try:
            check_content(text)
        except ValueError:
            raise GatewayUnavailable("Model response rejected by content policy") from None
        usage = result.get("usage")
        if usage is not None and (not isinstance(usage, dict) or set(usage) != {"prompt_tokens", "completion_tokens"}
                or any(type(value) is not int or not 0 <= value <= 10**9 for value in usage.values())):
            raise GatewayUnavailable("Invalid model usage")
        completion_id = _completion_id()
        response = {"completion_id":completion_id, "model_id":model_id, "text":text, "usage":usage,
                    "billing_status":"not_accounted", "trust_level":"untrusted"}
        if len(json.dumps(response, ensure_ascii=False).encode()) > 512 * 1024:
            raise GatewayUnavailable("Serialized model response exceeds limit")
        await asyncio.to_thread(self._finish, principal, project_id, model_id, target, completion_id, text)
        return response
