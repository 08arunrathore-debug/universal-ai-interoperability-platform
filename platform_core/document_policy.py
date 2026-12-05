"""Trusted document classification with live reference inheritance.

Labels restrict existing project permission. They never grant permission. Derived
handoffs and tasks inherit their pinned sources, including delegated ancestors.
"""
import json

from .context_store import AccessDenied, Conflict, NotFound, Principal, _identifier

_TABLES = {'context': ('contexts', 'context_id'), 'artifact': ('artifacts', 'artifact_id'),
           'handoff': ('handoffs', 'handoff_id')}


def visible(db, principal, project, kind, identifier, *, seen=None):
    """Called inside the caller's authorized transaction, including SQL filters."""
    seen = set() if seen is None else seen
    key = (kind, identifier)
    if key in seen or len(seen) >= 64:
        return False
    seen = seen | {key}
    label = db.execute('SELECT classification FROM document_labels WHERE tenant_id=? AND project_id=? AND kind=? AND resource_id=?',
                       (principal.tenant_id, project, kind, identifier)).fetchone()
    if label is not None:
        subject = db.execute('SELECT clearance FROM principal_attributes WHERE tenant_id=? AND user_id=?',
                             (principal.tenant_id, principal.user_id)).fetchone()
        if subject is None or subject[0] < label[0]:
            return False
    if kind not in ('handoff', 'task'):
        return True
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    table = kind + '_context_refs'
    if table not in tables:
        return False
    refs = db.execute('SELECT context_id FROM ' + table + ' WHERE tenant_id=? AND project_id=? AND ' + kind + '_id=?',
                      (principal.tenant_id, project, identifier)).fetchall()
    if any(not visible(db, principal, project, 'context', ref[0], seen=seen) for ref in refs):
        return False
    if kind == 'task':
        task = db.execute('SELECT envelope FROM tasks WHERE tenant_id=? AND project_id=? AND task_id=?',
                          (principal.tenant_id, project, identifier)).fetchone()
        if task is None:
            return False
        parent = json.loads(task[0]).get('parent_task_id')
        if parent and not visible(db, principal, project, 'task', parent, seen=seen):
            return False
    return True


def enforce(db, principal, project, kind, identifier):
    if not visible(db, principal, project, kind, identifier):
        raise AccessDenied('document policy denied access')


def install_filter(db, principal):
    # Register only after project authorization. Tenant is checked again so a
    # query cannot use this predicate as a cross-tenant disclosure oracle.
    db.create_function('document_visible', 4, lambda kind, tenant, project, identifier:
                       int(tenant == principal.tenant_id and visible(db, principal, project, kind, identifier)))


class DocumentPolicy:
    def __init__(self, store):
        self.store = store

    def set_label(self, tenant, project, kind, identifier, *, classification, expected_revision=0):
        """Trusted operator only; applies to every revision of this resource."""
        from .access_policy import _LEVELS
        for value in (tenant, project, identifier):
            _identifier(value, 'identifier')
        if (not isinstance(kind, str) or kind not in _TABLES or not isinstance(classification, str)
                or classification not in _LEVELS or type(expected_revision) is not int
                or not 0 <= expected_revision < 2**63 - 1):
            raise ValueError('invalid document label')
        table, column = _TABLES[kind]
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if table not in tables or not db.execute('SELECT 1 FROM ' + table + ' WHERE tenant_id=? AND project_id=? AND ' + column + '=?',
                                                     (tenant, project, identifier)).fetchone():
                raise NotFound('document not found')
            row = db.execute('SELECT revision FROM document_labels WHERE tenant_id=? AND project_id=? AND kind=? AND resource_id=?',
                             (tenant, project, kind, identifier)).fetchone()
            if (row[0] if row else 0) != expected_revision:
                raise Conflict('document label changed')
            db.execute('''INSERT INTO document_labels VALUES (?,?,?,?,?,?)
                ON CONFLICT(tenant_id,project_id,kind,resource_id) DO UPDATE SET
                classification=excluded.classification,revision=excluded.revision''',
                       (tenant, project, kind, identifier, _LEVELS[classification], expected_revision + 1))
            self.store._audit(db, Principal(tenant, 'policy-operator'), project,
                              'policy.document_set', identifier, expected_revision + 1)
            return expected_revision + 1
