"""Scoped native project and application discovery; no liveness claims."""
from .context_store import AccessDenied, Principal, _identifier
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_knowledge_authorization import authorize_namespace
from .postgres_persistence import PersistenceError


def _page_args(limit,after):
    if type(limit) is not int or not 1<=limit<=100:
        raise ValueError("invalid page size")
    if after is not None:
        _identifier(after,"after")


def _page(items,limit,key):
    return {"items":items[:limit],"next_cursor":items[limit-1][key] if len(items)>limit else None}


class PostgresDiscovery:
    def __init__(self,database):
        self._transaction=PostgresContextStore(database)._transaction

    def projects(self,principal,*,limit=100,after=None):
        _page_args(limit,after)
        if not isinstance(principal,Principal):
            raise AccessDenied("access denied")
        _identifier(principal.tenant_id,"tenant")
        _identifier(principal.user_id,"principal")
        with self._transaction(read_only=True) as conn:
            if conn.execute("""SELECT 1 FROM uai_persistence.principal_suspensions
                WHERE tenant_id=%s AND user_id=%s""",(principal.tenant_id,principal.user_id)).fetchone():
                raise AccessDenied("access denied")
            items=[]
            cursor=after or ""
            scanned=0
            while len(items)<=limit:
                rows=conn.execute("""SELECT project_id FROM uai_persistence.memberships
                    WHERE tenant_id=%s AND user_id=%s AND project_id>%s
                    ORDER BY project_id LIMIT 100""",(principal.tenant_id,principal.user_id,cursor)).fetchall()
                for (project,) in rows:
                    scanned+=1
                    if scanned>1000:
                        raise PersistenceError("project discovery scan exceeds bound")
                    try:
                        role=authorize_project(conn,principal,project,operation="project.read")
                    except AccessDenied:
                        continue
                    items.append({"project_id":project,"role":role})
                    if len(items)>limit:
                        break
                if len(items)>limit or len(rows)<100:
                    break
                cursor=rows[-1][0]
            return _page(items,limit,"project_id")

    def applications(self,principal,project,*,limit=50,after=None,service=False):
        _page_args(limit,after)
        with self._transaction(read_only=True) as conn:
            authorize_project(conn,principal,project,operation="application.read")
            key=(principal.tenant_id,project)
            columns=("application_id","name","client_kind","transport","status","registered_by","created_at")
            if service:
                # Only the enabled application bound to the service's private namespace.
                binding=conn.execute("""SELECT namespace_id,application_id
                    FROM uai_persistence.knowledge_namespaces
                    WHERE tenant_id=%s AND project_id=%s AND kind='private'
                    AND owner_principal=%s AND enabled=1""",(*key,principal.user_id)).fetchone()
                if binding is None:
                    return _page([],limit,"application_id")
                try:
                    authorize_namespace(conn,principal,project,binding[0])
                except AccessDenied:
                    return _page([],limit,"application_id")
                rows=conn.execute("SELECT "+", ".join(columns)+""" FROM uai_persistence.applications
                    WHERE tenant_id=%s AND project_id=%s AND application_id=%s
                    AND status='enabled' AND application_id>%s""",(*key,binding[1],after or "")).fetchall()
            else:
                rows=conn.execute("SELECT "+", ".join(columns)+""" FROM uai_persistence.applications
                    WHERE tenant_id=%s AND project_id=%s AND application_id>%s
                    ORDER BY application_id LIMIT %s""",(*key,after or "",limit+1)).fetchall()
            items=[dict(zip(columns,row,strict=True),tenant_id=key[0],project_id=key[1],
                        connection_state="disabled" if row[4]=="disabled" else "unverified",
                        last_seen_at=None,evidence_type=None) for row in rows]
            return _page(items,limit,"application_id")
