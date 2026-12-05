"""Trusted archived-project retention with holds, dry-run and atomic payload purge."""
import argparse
import json
import sqlite3
import time

from .context_store import Conflict,NotFound,Principal,_identifier


class ProjectRetention:
    def __init__(self,store): self.store=store

    @staticmethod
    def _revision(value):
        if type(value) is not int or not 0<=value<2**63-1: raise ValueError('nonnegative revision required')

    def configure(self,tenant,project,*,retention_days,hold,expected_revision):
        _identifier(tenant,'tenant'); _identifier(project,'project'); self._revision(expected_revision)
        if type(retention_days) is not int or not 1<=retention_days<=3650 or type(hold) is not bool:
            raise ValueError('bounded retention days and explicit hold required')
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM project_retention WHERE tenant_id=? AND project_id=?',(tenant,project)).fetchone()
            if (row['revision'] if row else 0)!=expected_revision: raise Conflict('retention policy changed')
            db.execute('INSERT INTO project_retention VALUES (?,?,?,?,NULL,?) ON CONFLICT(tenant_id,project_id) DO UPDATE SET retention_days=excluded.retention_days,hold=excluded.hold,revision=excluded.revision',
                       (tenant,project,retention_days,int(hold),expected_revision+1))
            self.store._audit(db,Principal(tenant,'retention-operator'),project,'retention.configured',project,expected_revision+1)
            return expected_revision+1

    @staticmethod
    def _tables(db):
        return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}

    def _quiescent(self,db,tenant,project):
        names=self._tables(db)
        for table,condition in [('tasks',"status NOT IN ('completed','failed','cancelled','artifact_stored')"),
                                ('approved_actions',"status NOT IN ('completed','cancelled')"),
                                ('task_costs',"state NOT IN ('settled','released')")]:
            if table in names and db.execute('SELECT 1 FROM '+table+' WHERE tenant_id=? AND project_id=? AND '+condition+' LIMIT 1',(tenant,project)).fetchone():
                raise Conflict('active or ambiguous work must be reconciled before retention')

    def archive(self,tenant,project,*,expected_revision):
        self._revision(expected_revision)
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE'); self._quiescent(db,tenant,project)
            updated=db.execute('UPDATE project_retention SET archived_at=?,revision=revision+1 WHERE tenant_id=? AND project_id=? AND revision=? AND archived_at IS NULL',
                               (time.time(),tenant,project,expected_revision))
            if updated.rowcount!=1: raise Conflict('retention policy changed or project already archived')
            db.execute('DELETE FROM memberships WHERE tenant_id=? AND project_id=?',(tenant,project))
            self.store._audit(db,Principal(tenant,'retention-operator'),project,'retention.archived',project,expected_revision+1)
            return expected_revision+1

    def purge(self,tenant,project,*,expected_revision,execute=False):
        self._revision(expected_revision)
        if type(execute) is not bool: raise ValueError('explicit execution flag required')
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM project_retention WHERE tenant_id=? AND project_id=?',(tenant,project)).fetchone()
            if row is None: raise NotFound('retention policy not found')
            if row['revision']!=expected_revision: raise Conflict('retention policy changed')
            if row['hold'] or row['archived_at'] is None or time.time()<row['archived_at']+row['retention_days']*86400:
                raise Conflict('retention hold, archive or age gate prevents purge')
            self._quiescent(db,tenant,project)
            counts={}
            db.execute('PRAGMA defer_foreign_keys=ON')
            for table in sorted(self._tables(db)-{'projects','audit_events','project_retention'}):
                quoted='"'+table.replace('"','""')+'"'
                columns={item[1] for item in db.execute('PRAGMA table_info('+quoted+')')}
                if not {'tenant_id','project_id'}.issubset(columns): continue
                counts[table]=db.execute('SELECT count(*) FROM '+quoted+' WHERE tenant_id=? AND project_id=?',(tenant,project)).fetchone()[0]
                if execute: db.execute('DELETE FROM '+quoted+' WHERE tenant_id=? AND project_id=?',(tenant,project))
            if execute:
                self.store._audit(db,Principal(tenant,'retention-operator'),project,'retention.purged',project,expected_revision+1)
                db.execute('UPDATE project_retention SET revision=revision+1 WHERE tenant_id=? AND project_id=?',(tenant,project))
            return {'executed':execute,'counts':counts,'revision':expected_revision+int(execute)}


def main(argv=None):
    from .context_store import ContextStore
    from .identity_cli import AdminError,_existing_private_path
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation',choices=['configure','archive','purge'])
    parser.add_argument('--db',required=True); parser.add_argument('--tenant',required=True); parser.add_argument('--project',required=True)
    parser.add_argument('--expected-revision',required=True,type=int)
    parser.add_argument('--retention-days',type=int); parser.add_argument('--hold',choices=['on','off'])
    parser.add_argument('--execute',action='store_true',help='perform an eligible purge; default is dry-run')
    args=parser.parse_args(argv)
    try:
        manager=ProjectRetention(ContextStore(_existing_private_path(args.db)))
        if args.operation=='configure':
            result={'revision':manager.configure(args.tenant,args.project,retention_days=args.retention_days,
                hold={'on':True,'off':False}.get(args.hold),expected_revision=args.expected_revision)}
        elif args.operation=='archive': result={'revision':manager.archive(args.tenant,args.project,expected_revision=args.expected_revision)}
        else: result=manager.purge(args.tenant,args.project,expected_revision=args.expected_revision,execute=args.execute)
    except (ValueError,Conflict,NotFound,AdminError,sqlite3.Error):
        parser.exit(1,'Retention rejected; check private database, policy revision, hold, archive age and unresolved work.\n')
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__': main()
