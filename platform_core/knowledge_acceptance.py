"""Disposable knowledge exchange acceptance and offline SQLite snapshot verification.

Trusted local operator only. Does not launch AI products or attest host software.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from uuid import uuid4

from .access_policy import AccessPolicy
from .application_registry import ApplicationRegistry
from .context_store import ContextStore, Principal, AccessDenied, Conflict, NotFound
from .host_acceptance import _private_write, REPO
from .identity_cli import AdminError, _existing_private_path
from .knowledge_store import KnowledgeStore, _digest
from .setup_cli import init

TENANT, OTHER, PROJECT = "shared", "isolated", "knowledge-acceptance"
HOSTS = {"a":"codex","b":"claude-code","c":"cursor","d":"other"}


def prepare(directory):
    root = Path(directory).absolute()
    if root.parent.resolve(strict=True) != root.parent:
        raise ValueError("canonical parent required")
    parent = root.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ValueError("private parent required")
    root.mkdir(mode=0o700,exist_ok=False)
    database = root/"acceptance.sqlite"
    init(database,TENANT,PROJECT,"reviewer")
    store=ContextStore(database)
    policy=AccessPolicy(store)
    apps=ApplicationRegistry(store)
    kb=KnowledgeStore(store)
    namespaces={}
    for tenant in (TENANT,OTHER):
        store.provision_project(tenant,PROJECT)
        store.set_membership(tenant,PROJECT,"reviewer","writer")
        policy.set_subject(tenant,"reviewer",clearance="internal",subject_type="human")
        namespaces[tenant]=kb.provision(tenant,PROJECT,classification="internal")
    kb.set_grant(TENANT,PROJECT,namespaces[TENANT],"reviewer","writer",expected_revision=0)
    kb.set_approver(TENANT,PROJECT,namespaces[TENANT],"reviewer",True,expected_revision=0)
    private={}
    for user,kind in HOSTS.items():
        tenant=OTHER if user=="d" else TENANT
        store.set_membership(tenant,PROJECT,user,"writer")
        policy.set_subject(tenant,user,clearance="internal",subject_type="service")
        app=apps.register(Principal(tenant,"reviewer"),PROJECT,"Synthetic host "+user,kind,"stdio")
        private[user]=kb.provision(tenant,PROJECT,classification="internal",
                                   application_id=app["application_id"],service_principal=user)
        kb.set_grant(tenant,PROJECT,namespaces[tenant],user,"writer" if user=="a" else "viewer",expected_revision=0)
        _private_write(root/("host-"+user+".json"),{"mcpServers":{"knowledge":{
            "command":sys.executable,"args":["-m","platform_core.mcp_server","--db",str(database),
                "--tenant",tenant,"--project",PROJECT,"--user",user],"cwd":str(REPO)}}})
    plan={"run_id":uuid4().hex,"original":"Synthetic finding "+uuid4().hex,
          "revised":"Synthetic revision "+uuid4().hex,"private":private,"shared":namespaces}
    _private_write(root/"operator-plan.json",plan)
    return root


def load_plan(root):
    with _existing_private_path(root/"operator-plan.json").open("rb") as stream:
        data=stream.read(16385)
    if len(data)>16384: raise ValueError("oversized plan")
    plan=json.loads(data)
    if not isinstance(plan,dict) or set(plan)!={"run_id","original","revised","private","shared"}:
        raise ValueError("invalid plan")
    for key,prefix in (("run_id",""),("original","Synthetic finding "),("revised","Synthetic revision ")):
        if not isinstance(plan[key],str) or not re.fullmatch(re.escape(prefix)+"[0-9a-f]{32}",plan[key]):
            raise ValueError("invalid marker")
    ids=[]
    for key,expected in (("private",set(HOSTS)),("shared",{TENANT,OTHER})):
        group=plan[key]
        if not isinstance(group,dict) or set(group)!=expected: raise ValueError("invalid namespace map")
        for value in group.values():
            if not isinstance(value,str) or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",value):
                raise ValueError("invalid namespace identifier")
            ids.append(value)
    if len(set(ids))!=6: raise ValueError("duplicate namespace")
    return plan


def decide(directory,promotion_id,binding_hash,expected_revision):
    """Explicit operator decision, no automatic approval or model-callable route."""
    root=Path(directory).absolute()
    plan=load_plan(root)
    kb=KnowledgeStore(ContextStore(_existing_private_path(root/"acceptance.sqlite")))
    return kb.decide_promotion(Principal(TENANT,"reviewer"),PROJECT,plan["shared"][TENANT],
        promotion_id,True,expected_revision=expected_revision,binding_hash=binding_hash)


def review(directory,*,snapshot=False):
    """Read-only, bounded evidence review; no product or denial attestation."""
    root=Path(directory).absolute(); plan=load_plan(root)
    database=_existing_private_path(root/("snapshot.sqlite" if snapshot else "acceptance.sqlite"))
    tag="kb-"+plan["run_id"]; original=_digest(plan["original"]); revised=_digest(plan["revised"])
    checks={}
    with closing(sqlite3.connect(database.as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory=sqlite3.Row; db.execute("BEGIN")
        def rows(sql,*args):
            result=db.execute(sql,args).fetchmany(129)
            if len(result)>128: raise ValueError("unexpected acceptance records")
            return [dict(r) for r in result]
        checks["sqlite_integrity"]=db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        checks["foreign_keys"]=db.execute("PRAGMA foreign_key_check").fetchone() is None
        ns=rows("SELECT tenant_id,namespace_id,kind,owner_principal,application_id FROM knowledge_namespaces WHERE project_id=?",PROJECT)
        actual={(r["tenant_id"],r["namespace_id"],r["kind"],r["owner_principal"]) for r in ns}
        expected={(t,n,"shared",None) for t,n in plan["shared"].items()} | {
            (OTHER if u=="d" else TENANT,n,"private",u) for u,n in plan["private"].items()}
        apps=rows("SELECT tenant_id,application_id,registered_by,client_kind,status FROM applications WHERE project_id=?",PROJECT)
        appmap={(r["tenant_id"],r["application_id"]):r for r in apps}
        checks["separate_tool_bindings"]=actual==expected and len(ns)==6 and len(apps)==4 and all(
            (r["tenant_id"],r["application_id"]) in appmap
            and appmap[r["tenant_id"],r["application_id"]]["registered_by"]=="reviewer"
            and appmap[r["tenant_id"],r["application_id"]]["client_kind"]==HOSTS[r["owner_principal"]]
            and appmap[r["tenant_id"],r["application_id"]]["status"]=="enabled"
            for r in ns if r["kind"]=="private" and r["owner_principal"] in HOSTS)
        records=rows("""SELECT tenant_id,namespace_id,knowledge_id,version,author,title,content,content_hash
            FROM knowledge_revisions WHERE project_id=? ORDER BY version""",PROJECT)
        ar=[r for r in records if r["tenant_id"]==TENANT and r["namespace_id"]==plan["private"]["a"]]
        checks["publisher_revisions"]=len(ar)==2 and ar[0]["knowledge_id"]==ar[1]["knowledge_id"] and all(
            r["author"]=="a" and r["title"]==tag and r["version"]==i and r["content"]==content and r["content_hash"]==digest
            for r,i,content,digest in zip(ar,(1,2),(plan["original"],plan["revised"]),(original,revised)))
        source=ar[0]["knowledge_id"] if checks["publisher_revisions"] else None
        p=rows("SELECT * FROM knowledge_promotions WHERE project_id=?",PROJECT)
        checks["pinned_revoked_reference"]=source is not None and len(p)==1 and all(
            p[0][k]==v for k,v in {"tenant_id":TENANT,"target_namespace":plan["shared"][TENANT],
                "source_namespace":plan["private"]["a"],"source_id":source,"source_version":1,
                "requester":"a","approver":"reviewer","status":"revoked","revision":3}.items())
        promotion=p[0]["promotion_id"] if checks["pinned_revoked_reference"] else None
        receipt=original+"\n"+promotion if promotion else None
        checks["independent_reader_receipts"]=receipt is not None and all(
            len(matches)==1 and matches[0]["author"]==u and matches[0]["version"]==1
            and matches[0]["title"]==tag+"-receipt" and matches[0]["content"]==receipt
            and matches[0]["content_hash"]==_digest(receipt)
            for u in ("b","c") for matches in [[r for r in records if r["tenant_id"]==TENANT
                                                      and r["namespace_id"]==plan["private"][u]]])
        checks["no_extra_knowledge"]=len(records)==4 and all(r["tenant_id"]==TENANT for r in records)
        grants=rows("SELECT tenant_id,namespace_id,principal_id,role FROM knowledge_grants WHERE project_id=?",PROJECT)
        checks["final_grants"]={(r["tenant_id"],r["namespace_id"],r["principal_id"],r["role"]) for r in grants}=={
            (TENANT,plan["shared"][TENANT],"a","writer"),(TENANT,plan["shared"][TENANT],"b","viewer"),
            (TENANT,plan["shared"][TENANT],"c",None),(TENANT,plan["shared"][TENANT],"reviewer","writer"),
            (OTHER,plan["shared"][OTHER],"d","viewer")}
        audit=rows("""SELECT tenant_id,namespace_id,actor_id,operation,resource_id,resource_version
            FROM knowledge_audit WHERE project_id=? AND operation IN
            ('knowledge.publish','promotion.request','promotion.approved','promotion.revoked')""",PROJECT)
        expected_audit={(r["tenant_id"],r["namespace_id"],r["author"],"knowledge.publish",r["knowledge_id"],r["version"]) for r in records}
        if promotion:
            expected_audit.update((TENANT,plan["shared"][TENANT],actor,op,promotion,version)
                for actor,op,version in (("a","promotion.request",1),("reviewer","promotion.approved",2),("a","promotion.revoked",3)))
        checks["mutation_audit"]=len(audit)==7 and {tuple(r.values()) for r in audit}==expected_audit
    return {"database_evidence_passed":all(checks.values()),"checks":checks,
            "independent_host_acceptance":"unverified","production_storage":"unverified",
            "snapshot":snapshot}


def backup(directory):
    """Create a new private snapshot of this synthetic run, never restore over live data."""
    root=Path(directory).absolute()
    if not review(root)["database_evidence_passed"]:
        raise ValueError("completed synthetic acceptance required")
    source=_existing_private_path(root/"acceptance.sqlite")
    dest=root/"snapshot.sqlite"
    fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(source.as_uri()+"?mode=ro",uri=True)) as src, closing(sqlite3.connect(dest)) as dst:
            src.backup(dst)
        result=review(root,snapshot=True)
        if not result["database_evidence_passed"]:
            raise ValueError("snapshot evidence failed")
        return result
    except BaseException:
        # This path was created exclusively by this operation inside a trusted directory.
        dest.unlink(missing_ok=True)
        raise


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation",choices=("prepare","review","backup","snapshot-review","approve"))
    parser.add_argument("--directory",required=True)
    parser.add_argument("--promotion-id");parser.add_argument("--binding-hash")
    parser.add_argument("--expected-revision",type=int)
    args=parser.parse_args(argv)
    try:
        if args.operation=="prepare":
            prepare(args.directory)
            print("Private synthetic workspace created. See docs/kb07-knowledge-acceptance.md.")
            return 0
        if args.operation=="approve":
            if args.promotion_id is None or args.binding_hash is None or args.expected_revision is None:
                raise ValueError("exact explicit decision required")
            result=decide(args.directory,args.promotion_id,args.binding_hash,args.expected_revision)
            print(json.dumps(result,sort_keys=True));return 0
        result=backup(args.directory) if args.operation=="backup" else review(args.directory,snapshot=args.operation=="snapshot-review")
    except (AdminError,AccessDenied,Conflict,NotFound,ValueError,TypeError,KeyError,OSError,sqlite3.Error):
        parser.exit(2,"Knowledge acceptance workspace unavailable or incomplete.\n")
    print(json.dumps(result,sort_keys=True,indent=2))
    return 0 if result["database_evidence_passed"] else 1


if __name__=="__main__":
    raise SystemExit(main())
