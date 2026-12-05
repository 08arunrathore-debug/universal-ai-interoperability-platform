"""Trusted tenant/project agent descriptors; these IDs are not authentication identities."""
import json

from .context_store import AccessDenied, NotFound, _identifier
from .model_gateway import ModelRegistry

_CAPABILITIES = frozenset({"text.generate", "plan", "review"})


def _capabilities(values):
    if (not isinstance(values, list) or not values or len(values) > len(_CAPABILITIES)
            or any(not isinstance(value, str) or value not in _CAPABILITIES for value in values)
            or len(set(values)) != len(values)):
        raise ValueError("capabilities must be a unique nonempty list of supported local capabilities")
    return sorted(values)


class AgentRegistry:
    def __init__(self, models, *, provenance=None):
        if not isinstance(models, ModelRegistry):
            raise TypeError("models must be a ModelRegistry")
        self.models, self._store = models, models._store
        if provenance is not None and provenance._store is not self._store:
            raise ValueError("provenance registry must share the agent store")
        self.provenance = provenance
        with self._store._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS agents (
                tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, agent_id TEXT NOT NULL,
                model_id TEXT NOT NULL, capabilities TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                PRIMARY KEY(tenant_id, project_id, agent_id),
                FOREIGN KEY(tenant_id, project_id, model_id) REFERENCES model_deployments(tenant_id, project_id, model_id))""")

    def provision(self, tenant_id, project_id, agent_id, model_id, capabilities):
        """Trusted operator only. Descriptors are immutable; create a new ID to change one."""
        for value, name in ((tenant_id,"tenant_id"), (project_id,"project_id"), (agent_id,"agent_id"), (model_id,"model_id")):
            _identifier(value, name)
        capabilities = _capabilities(capabilities)
        with self._store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM model_deployments WHERE tenant_id=? AND project_id=? AND model_id=? AND enabled=1",
                              (tenant_id, project_id, model_id)).fetchone():
                raise NotFound("enabled model deployment not found")
            db.execute("INSERT INTO agents VALUES (?, ?, ?, ?, ?, 1)",
                       (tenant_id, project_id, agent_id, model_id, json.dumps(capabilities)))

    def set_enabled(self, tenant_id, project_id, agent_id, enabled):
        """Trusted operator only; no caller can grant itself agent authority."""
        for value, name in ((tenant_id,"tenant_id"), (project_id,"project_id"), (agent_id,"agent_id")):
            _identifier(value, name)
        if type(enabled) is not bool:
            raise ValueError("enabled must be boolean")
        with self._store._connect() as db:
            result = db.execute("UPDATE agents SET enabled=? WHERE tenant_id=? AND project_id=? AND agent_id=?",
                                (int(enabled), tenant_id, project_id, agent_id))
            if result.rowcount != 1:
                raise NotFound("agent not found")

    def resolve(self, db, principal, project_id, agent_id, required_capabilities, *, write=False):
        """Resolve an active descriptor with a capability subset and current membership."""
        _identifier(agent_id, "agent_id")
        required = _capabilities(required_capabilities)
        self._store._authorize(db, principal, project_id, write=write,operation="agent.execute" if write else "agent.read")
        row = db.execute("SELECT * FROM agents WHERE tenant_id=? AND project_id=? AND agent_id=? AND enabled=1",
                         (principal.tenant_id, project_id, agent_id)).fetchone()
        if row is None:
            raise NotFound("agent not found")
        entry = dict(row)
        granted = _capabilities(json.loads(entry["capabilities"]))
        if not set(required).issubset(granted):
            raise AccessDenied("agent lacks requested capability")
        target = self.models.resolve(db, principal, project_id, entry["model_id"], write=write)
        entry["capabilities"] = granted
        if self.provenance is not None:
            from .provenance import agent_descriptor
            self.provenance.require(db,principal.tenant_id,project_id,"agent",agent_id,agent_descriptor(entry,target))
        return entry

    def list(self, principal, project_id, *, limit=100, after=None):
        self._store._validate_page(limit, after)
        with self._store._connect() as db:
            db.execute("BEGIN")
            self._store._authorize(db, principal, project_id,operation="agent.read")
            rows = db.execute("""SELECT a.agent_id, a.model_id, a.capabilities, a.enabled, m.enabled AS model_enabled
                FROM agents a JOIN model_deployments m ON a.tenant_id=m.tenant_id AND a.project_id=m.project_id AND a.model_id=m.model_id
                WHERE a.tenant_id=? AND a.project_id=? AND a.agent_id>? ORDER BY a.agent_id LIMIT ?""",
                (principal.tenant_id, project_id, after or "", limit + 1)).fetchall()
            page = self._store._page(rows, limit, "agent_id")
            for item in page["items"]:
                item["capabilities"] = _capabilities(json.loads(item["capabilities"]))
            return page
