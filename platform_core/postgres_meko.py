"""Optional PostgreSQL promotion authority for Meko preview and guarded recall.

Read-only candidate integration. No native egress-review issuance, journal
mutation, provider write, new database privileges or public routes.
"""
import re

from .content_policy import check_content
from .context_store import AccessDenied, Principal, _identifier
from .meko_provider import MekoConfig, MekoProvider
from .meko_sync import ExportScope, _HASH, _export_envelope, _hash
from .postgres_knowledge_authorization import _subject
from .postgres_knowledge_promotion import PostgresKnowledgePromotion


class PostgresMekoAuthority:
    """Use the existing trusted promotion-runtime database and live native policy."""

    def __init__(self, database, scope):
        if not isinstance(scope, ExportScope) or not scope.enabled:
            raise ValueError("explicit enabled Meko export scope required")
        self.scope = scope
        self._promotion = PostgresKnowledgePromotion(database)

    def _public_target(self, conn, principal):
        s = self.scope
        if not isinstance(principal, Principal) or principal.tenant_id != s.tenant:
            raise AccessDenied("Meko scope denied")
        key, ns = self._promotion._target(conn, principal, s.project, s.namespace)
        if ns["classification"] != 0:
            raise AccessDenied("public shared target required")
        return key

    def _worker(self, conn):
        s = self.scope
        worker = Principal(s.tenant, s.worker)
        key = self._public_target(conn, worker)
        if _subject(conn, s.tenant, s.project, s.worker)[1] != "service":
            raise AccessDenied("dedicated service worker required")
        return worker, key

    def _record(self, conn, principal, key, knowledge_id):
        _identifier(knowledge_id, "promotion")
        # Match native unified-read collision precedence; a native item with
        # the same ID must never be interpreted as an approved reference.
        if self._promotion._native_exists(conn, key, knowledge_id):
            raise AccessDenied("Meko promotion unavailable")
        record = self._promotion._approved_record(conn, key, knowledge_id, principal)
        if (not record or record["classification"] != "public"
                or record["author"] != "approved-promotion"
                or type(record["version"]) is not int or record["version"] != 1
                or record["namespace_id"] != key[2] or record["knowledge_id"] != knowledge_id
                or not isinstance(record["content"], str) or not isinstance(record["title"], str)
                or record["content_hash"] != _hash(record["content"].encode())
                or not re.fullmatch(_HASH, record["promotion_binding"])):
            raise AccessDenied("Meko promotion unavailable")
        check_content(record["title"], record["content"], personal_data=True)
        return record

    def preview_export(self, principal, knowledge_id):
        """Human-only immutable metadata preview, not an export approval."""
        with self._promotion._transaction(read_only=True) as conn:
            return self._preview_in(conn, principal, knowledge_id)

    def _preview_in(self, conn, principal, knowledge_id):
        """Trusted internal helper in an already-open native transaction."""
        s = self.scope
        key = self._public_target(conn, principal)
        self._promotion._reviewer(conn, principal, s.project, s.namespace, s.worker)
        worker, _ = self._worker(conn)
        record = self._record(conn, worker, key, knowledge_id)
        if self._record(conn, principal, key, knowledge_id) != record:
            raise AccessDenied("Meko promotion changed")
        operation, payload, content_hash, binding = _export_envelope(
            s, knowledge_id, record["title"], record["content"], record["content_hash"],
            record["promotion_binding"])
        return {"operation": operation, "knowledge_id": knowledge_id,
                "content_hash": content_hash, "promotion_binding": binding,
                "payload_hash": _hash(payload)}

    def records(self, principal, project, knowledge_ids):
        """One serializable read snapshot for every pinned document in a lookup."""
        if (project != self.scope.project or type(knowledge_ids) is not tuple
                or not 1 <= len(knowledge_ids) <= 10
                or any(not isinstance(ident, str) for ident in knowledge_ids)
                or len(set(knowledge_ids)) != len(knowledge_ids)):
            raise AccessDenied("Meko scope denied")
        with self._promotion._transaction(read_only=True) as conn:
            key = self._public_target(conn, principal)
            worker, _ = self._worker(conn)
            records = {}
            for ident in knowledge_ids:
                record = self._record(conn, principal, key, ident)
                if self._record(conn, worker, key, ident) != record:
                    raise AccessDenied("Meko promotion changed")
                records[ident] = record
            return records


class PostgresMekoProvider(MekoProvider):
    """Require a separately trusted live mapping authority; no default mapping."""

    def __init__(self, config, authority, *, token=None, transport=None, mapping_guard):
        if not isinstance(config, MekoConfig) or not isinstance(authority, PostgresMekoAuthority):
            raise TypeError("trusted PostgreSQL Meko composition required")
        s = authority.scope
        if not callable(mapping_guard):
            raise ValueError("live mapping guard required")
        if config.enabled and (config.tenant, config.project, config.namespace,
                               config.datapack, config.endpoint) != (
                s.tenant, s.project, s.namespace, s.datapack, s.endpoint):
            raise ValueError("Meko authority scope mismatch")
        self._authority = authority
        super().__init__(config, None, token=token, transport=transport, mapping_guard=mapping_guard)

    def _native_records(self, principal, project):
        return self._authority.records(principal, project,
                                       tuple(doc.knowledge_id for doc in self._config.documents))
