"""Atomic tenant-local identity suspension and accepted-work fencing."""
import json
from uuid import uuid4

from .context_store import AccessDenied, Conflict, NotFound, Principal, _identifier
from .identity_map import IdentityMap
from .task_store import _timestamp


def _table(db,name):
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(name,)).fetchone())


class Deprovisioner:
    def __init__(self,identities,*,issuer,tenant_id):
        if not isinstance(identities,IdentityMap): raise TypeError('trusted identity map required')
        _identifier(issuer,'issuer'); _identifier(tenant_id,'tenant_id')
        self._store,self.issuer,self.tenant_id=identities._store,issuer,tenant_id
        with self._store._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS identity_lifecycle_events (
                tenant_id TEXT NOT NULL,event_id TEXT NOT NULL,issuer TEXT NOT NULL,subject TEXT NOT NULL,
                user_id TEXT NOT NULL,operation TEXT NOT NULL,result TEXT NOT NULL,created_at TEXT NOT NULL,
                PRIMARY KEY(tenant_id,event_id))''')

    def _binding(self,db,subject):
        _identifier(subject,'subject')
        row=db.execute('SELECT * FROM identity_bindings WHERE issuer=? AND subject=? AND tenant_id=?',
                       (self.issuer,subject,self.tenant_id)).fetchone()
        if row is None: raise NotFound('identity not found')
        return row

    def get(self,subject):
        with self._store._connect() as db:
            db.execute('BEGIN'); row=self._binding(db,subject)
            blocked=db.execute('SELECT 1 FROM principal_suspensions WHERE tenant_id=? AND user_id=?',
                               (self.tenant_id,row['user_id'])).fetchone()
            return {'id':subject,'userName':subject,'active':bool(row['active']) and not blocked}

    def disable(self,subject,*,event_id):
        _identifier(event_id,'event_id')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE'); binding=self._binding(db,subject); user=binding['user_id']
            existing=db.execute('SELECT * FROM identity_lifecycle_events WHERE tenant_id=? AND event_id=?',
                                (self.tenant_id,event_id)).fetchone()
            if existing:
                if (existing['issuer'],existing['subject'],existing['operation'])!=(self.issuer,subject,'disable'):
                    raise Conflict('lifecycle event ID already used')
                return json.loads(existing['result'])
            now=_timestamp(); actor=Principal(self.tenant_id,'identity-lifecycle')
            projects={row[0] for row in db.execute('SELECT project_id FROM memberships WHERE tenant_id=? AND user_id=?',
                                                (self.tenant_id,user))}
            db.execute('INSERT OR IGNORE INTO principal_suspensions VALUES (?,?,?,?)',(self.tenant_id,user,event_id,now))
            aliases=db.execute('UPDATE identity_bindings SET active=0 WHERE tenant_id=? AND user_id=? AND active=1',
                               (self.tenant_id,user)).rowcount
            memberships=db.execute('DELETE FROM memberships WHERE tenant_id=? AND user_id=?',(self.tenant_id,user)).rowcount
            if _table(db,'workload_certificates'):
                db.execute('UPDATE workload_certificates SET enabled=0 WHERE tenant_id=? AND user_id=?',(self.tenant_id,user))
            if _table(db,'principal_attributes'):
                db.execute('DELETE FROM principal_attributes WHERE tenant_id=? AND user_id=?',(self.tenant_id,user))
            if _table(db,'tenant_administrators'):
                db.execute('DELETE FROM tenant_administrators WHERE tenant_id=? AND user_id=?',(self.tenant_id,user))
            tasks=actions=0
            if _table(db,'tasks'):
                rows=db.execute("SELECT * FROM tasks WHERE tenant_id=? AND requested_by=? AND status IN ('approval','queued','running')",
                                (self.tenant_id,user)).fetchall()
                for row in rows:
                    project,identifier=row['project_id'],row['task_id']; projects.add(project)
                    db.execute("UPDATE tasks SET status='cancelled',revision=revision+1,claim_token=NULL,deadline=NULL,updated_at=? WHERE tenant_id=? AND project_id=? AND task_id=?",
                               (now,self.tenant_id,project,identifier))
                    if _table(db,'task_costs'):
                        state='unknown' if row['status']=='running' else 'released'
                        changed=db.execute("UPDATE task_costs SET state=? WHERE tenant_id=? AND project_id=? AND task_id=? AND state='reserved'",
                                   (state,self.tenant_id,project,identifier)).rowcount
                        if changed: self._store._audit(db,actor,project,"cost."+state,identifier)
                    db.execute('''INSERT INTO task_outbox(event_id,tenant_id,project_id,task_id,revision,status,actor_id,created_at)
                        VALUES (?,?,?,?,?,'cancelled',?,?)''',(str(uuid4()),self.tenant_id,project,identifier,row['revision']+1,actor.user_id,now))
                    self._store._audit(db,actor,project,'task.cancelled',identifier,row['revision']+1); tasks+=1
            if _table(db,'approved_actions'):
                rows=db.execute("SELECT * FROM approved_actions WHERE tenant_id=? AND requested_by=? AND status IN ('approval','queued','running')",
                                (self.tenant_id,user)).fetchall()
                for row in rows:
                    project=row['project_id']; projects.add(project)
                    status='unknown' if row['status']=='running' else 'cancelled'
                    db.execute('UPDATE approved_actions SET status=?,revision=revision+1,result=NULL,updated_at=? WHERE tenant_id=? AND project_id=? AND action_id=?',
                               (status,now,self.tenant_id,project,row['action_id']))
                    self._store._audit(db,actor,project,'action.'+status,row['action_id'],row['revision']+1); actions+=1
            result={'aliases_revoked':aliases,'memberships_revoked':memberships,'tasks_fenced':tasks,'actions_fenced':actions}
            for project in projects: self._store._audit(db,actor,project,'identity.suspended',user)
            db.execute('INSERT INTO identity_lifecycle_events VALUES (?,?,?,?,?,?,?,?)',
                       (self.tenant_id,event_id,self.issuer,subject,user,'disable',json.dumps(result),now))
            return result

    def restore_user(self,user_id):
        """Trusted operator only. Does not restore bindings, memberships or accepted work."""
        _identifier(user_id,'user_id')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            changed=db.execute('DELETE FROM principal_suspensions WHERE tenant_id=? AND user_id=?',(self.tenant_id,user_id)).rowcount
            db.execute('INSERT INTO identity_lifecycle_events VALUES (?,?,?,?,?,?,?,?)',
                       (self.tenant_id,str(uuid4()),self.issuer,'operator-restoration',user_id,'restore',json.dumps({'suspension_removed':bool(changed)}),_timestamp()))
            return bool(changed)


def main():
    """Explicit private operator restoration; never auto-grant access on rehire."""
    import argparse
    from contextlib import closing
    import sqlite3
    from urllib.parse import quote
    from .identity_cli import AdminError,_existing_private_path,_require_schema
    from .context_store import ContextStore
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['restore-user'])
    parser.add_argument('--db',required=True); parser.add_argument('--issuer',required=True)
    parser.add_argument('--tenant',required=True); parser.add_argument('--user',required=True)
    args=parser.parse_args()
    try:
        path=_existing_private_path(args.db)
        with closing(sqlite3.connect('file:'+quote(str(path),safe='/')+'?mode=rw',uri=True)) as db:
            _require_schema(db,identity=True)
        lifecycle=Deprovisioner(IdentityMap(ContextStore(path)),issuer=args.issuer,tenant_id=args.tenant)
        lifecycle.restore_user(args.user)
    except (AdminError,ValueError,sqlite3.Error,OSError):
        parser.exit(2,'Unable to restore the private principal suspension safely\n')
    print('Suspension removed. Identity bindings, roles and accepted work were not restored.')


if __name__=='__main__':
    main()
