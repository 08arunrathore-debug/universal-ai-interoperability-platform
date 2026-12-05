"""Trusted project RBAC/ABAC overlay; never grants beyond existing membership.

No policy preserves legacy roles. An enabled policy requires explicit subject
attributes and defaults to deny; exact operation rules override the wildcard.
"""
import json

from .context_store import AccessDenied,Conflict,NotFound,Principal,_identifier

_LEVELS={'public':0,'internal':1,'confidential':2,'restricted':3}


def enforce_project_policy(db,principal,project_id,operation,role):
    row=db.execute('SELECT * FROM project_access_policies WHERE tenant_id=? AND project_id=?',
                   (principal.tenant_id,project_id)).fetchone()
    if row is None: return
    subject=db.execute('SELECT * FROM principal_attributes WHERE tenant_id=? AND user_id=?',
                       (principal.tenant_id,principal.user_id)).fetchone()
    if subject is None or subject['clearance']<row['classification']:
        raise AccessDenied('project policy denied access')
    types=json.loads(row['subject_types']); rules=json.loads(row['permissions'])
    if subject['subject_type'] not in types or role not in rules.get(operation,rules.get('*',[])):
        raise AccessDenied('project policy denied access')


class AccessPolicy:
    def __init__(self,store): self._store=store

    def set_subject(self,tenant_id,user_id,*,clearance,subject_type):
        """Trusted operator only. Never derive these attributes from request bodies/claims."""
        _identifier(tenant_id,'tenant_id'); _identifier(user_id,'user_id')
        if not isinstance(clearance,str) or clearance not in _LEVELS or subject_type not in ('human','service'):
            raise ValueError('invalid principal attributes')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('''INSERT INTO principal_attributes VALUES (?,?,?,?) ON CONFLICT(tenant_id,user_id)
                DO UPDATE SET clearance=excluded.clearance,subject_type=excluded.subject_type''',
                (tenant_id,user_id,_LEVELS[clearance],subject_type))
            for row in db.execute('SELECT project_id FROM memberships WHERE tenant_id=? AND user_id=?',(tenant_id,user_id)).fetchall():
                self._store._audit(db,Principal(tenant_id,'policy-operator'),row[0],'policy.subject_set',user_id)

    def set_project(self,tenant_id,project_id,*,classification,permissions,subject_types,expected_revision=0):
        """Trusted operator CAS. Missing operation rules deny; [] explicitly denies."""
        _identifier(tenant_id,'tenant_id'); _identifier(project_id,'project_id')
        if (not isinstance(classification,str) or classification not in _LEVELS or type(expected_revision) is not int or expected_revision<0
                or not isinstance(permissions,dict) or not 1<=len(permissions)<=64
                or not isinstance(subject_types,list) or not subject_types
                or any(kind not in ('human','service') for kind in subject_types)
                or len(set(subject_types))!=len(subject_types)):
            raise ValueError('invalid project policy')
        for operation,roles in permissions.items():
            _identifier(operation,'operation')
            if (not isinstance(roles,list) or any(role not in ('viewer','writer') for role in roles)
                    or len(set(roles))!=len(roles)):
                raise ValueError('invalid operation role rule')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            current=db.execute('SELECT revision FROM project_access_policies WHERE tenant_id=? AND project_id=?',
                               (tenant_id,project_id)).fetchone()
            if (current[0] if current else 0)!=expected_revision:
                raise Conflict('project policy revision changed')
            db.execute('''INSERT INTO project_access_policies VALUES (?,?,?,?,?,?) ON CONFLICT(tenant_id,project_id)
                DO UPDATE SET classification=excluded.classification,permissions=excluded.permissions,
                    subject_types=excluded.subject_types,revision=excluded.revision''',
                (tenant_id,project_id,_LEVELS[classification],json.dumps(permissions,sort_keys=True),
                 json.dumps(subject_types),expected_revision+1))
            self._store._audit(db,Principal(tenant_id,'policy-operator'),project_id,'policy.project_set',project_id,expected_revision+1)


def main():
    import argparse
    from contextlib import closing
    import sqlite3
    from urllib.parse import quote
    from .context_store import ContextStore
    from .enterprise_sso import _pairs
    from .identity_cli import AdminError,_existing_private_path,_require_schema
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['set-subject','set-project','set-document'])
    parser.add_argument('--db',required=True); parser.add_argument('--tenant',required=True)
    parser.add_argument('--user'); parser.add_argument('--clearance',choices=list(_LEVELS))
    parser.add_argument('--subject-type',choices=['human','service'])
    parser.add_argument('--project'); parser.add_argument('--policy-file')
    parser.add_argument('--kind',choices=['context','artifact','handoff'])
    parser.add_argument('--resource'); parser.add_argument('--classification',choices=list(_LEVELS))
    parser.add_argument('--expected-revision',type=int)
    args=parser.parse_args()
    try:
        path=_existing_private_path(args.db)
        with closing(sqlite3.connect('file:'+quote(str(path),safe='/')+'?mode=rw',uri=True)) as db:
            _require_schema(db)
        policy=AccessPolicy(ContextStore(path))
        if args.command=='set-subject':
            policy.set_subject(args.tenant,args.user,clearance=args.clearance,subject_type=args.subject_type)
        elif args.command=='set-document':
            from .document_policy import DocumentPolicy
            DocumentPolicy(policy._store).set_label(args.tenant,args.project,args.kind,args.resource,
                classification=args.classification,expected_revision=args.expected_revision)
        else:
            source=_existing_private_path(args.policy_file)
            with open(source,'rb') as stream: raw=stream.read(65537)
            if len(raw)>65536: raise ValueError('policy exceeds limit')
            value=json.loads(raw,object_pairs_hook=_pairs)
            if not isinstance(value,dict) or set(value)!={'classification','permissions','subject_types','expected_revision'}:
                raise ValueError('invalid policy fields')
            policy.set_project(args.tenant,args.project,**value)
    except (AdminError,ValueError,TypeError,Conflict,NotFound,sqlite3.Error,OSError):
        parser.exit(2,'Unable to update private access policy safely; check inputs and expected revision\n')
    print('Access policy updated; existing membership and suspension rules remain authoritative.')


if __name__=='__main__':
    main()
