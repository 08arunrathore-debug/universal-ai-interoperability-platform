"""Trusted project DLP configuration; no user-controlled scanning exemptions."""
from .context_store import Conflict, Principal, _identifier


class ProjectDLP:
    def __init__(self,store): self._store=store

    def configure(self,tenant,project,*,personal_data,expected_revision):
        _identifier(tenant,'tenant'); _identifier(project,'project')
        if type(personal_data) is not bool or type(expected_revision) is not int or not 0<=expected_revision<2**63-1:
            raise ValueError('boolean policy and nonnegative revision required')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT revision FROM project_dlp_policies WHERE tenant_id=? AND project_id=?',(tenant,project)).fetchone()
            if (row['revision'] if row else 0)!=expected_revision: raise Conflict('DLP policy changed')
            revision=expected_revision+1
            db.execute('INSERT INTO project_dlp_policies VALUES (?,?,?,?) ON CONFLICT(tenant_id,project_id) DO UPDATE SET personal_data=excluded.personal_data,revision=excluded.revision',
                       (tenant,project,int(personal_data),revision))
            self._store._audit(db,Principal(tenant,'dlp-operator'),project,'dlp.configured',project,revision)
            return revision


def main(argv=None):
    import argparse
    import sqlite3
    from .context_store import ContextStore
    from .identity_cli import _existing_private_path,AdminError
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',required=True)
    parser.add_argument('--tenant',required=True); parser.add_argument('--project',required=True)
    parser.add_argument('--personal-data',required=True,choices=['block','off'])
    parser.add_argument('--expected-revision',required=True,type=int)
    args=parser.parse_args(argv)
    try:
        store=ContextStore(_existing_private_path(args.db))
        revision=ProjectDLP(store).configure(args.tenant,args.project,personal_data=args.personal_data=='block',
                                           expected_revision=args.expected_revision)
    except (AdminError,ValueError,Conflict,sqlite3.Error):
        parser.exit(1,'DLP configuration rejected; check private database, project and revision.\n')
    print('DLP policy revision',revision)


if __name__=='__main__': main()
