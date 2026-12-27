"""Explicit single-run private workflow listener; no activation or dispatch."""
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import ssl

import uvicorn

from .context_store import Principal
from .native_content_service import _check_server_certificate, _pairs, _private, _read, _secret
from .native_deployment import DeploymentError, NativeDeployment, NativeEndpoint
from .native_workflow_service import NativeWorkflowService
from .native_workflow_journal import NativeWorkflowJournal
from .native_workflow_reconciliation import acknowledge_workflow_review, preflight_workflow_scope, reconcile_workflow_run
from .postgres_persistence import PostgresDatabase, PostgresTarget
from .postgres_workflow_worker import WorkflowWorkerPin

_PROFILES=("execution","outbox")
_FIELDS={"version","port","database","host","db_port","db_ca","roles","certificate","key",
    "tenant","worker","project","workflows","max_rounds","interval_seconds",
    "monitor_interval","probe_deadline","schema_version"}


@dataclass(frozen=True)
class WorkflowLaunchConfig:
    port:int
    endpoint:NativeEndpoint
    db_ca:Path
    roles:tuple
    certificate:Path
    key:Path
    pins:tuple
    max_rounds:int
    interval_seconds:float
    monitor_interval:int
    probe_deadline:int
    schema_version:int
    recovery_activation:str | None
    history_file:Path | None=None
    require_operational_preflight:bool=False
    expected_preflight_digest:str | None=None
    require_project_claim_fence:bool=False
    require_cross_host_supervision:bool=False


def _bounded(value, minimum, maximum, *, fractional=False):
    if type(value) not in ((int,float) if fractional else (int,)) or not minimum<=value<=maximum:
        raise ValueError("invalid bounded configuration")
    return value


def load_config(path):
    """Only a trusted operator's existing private version-one JSON file."""
    try:
        source=_private(str(path))
        obj=json.loads(_read(source,65536).decode("utf-8"),object_pairs_hook=_pairs)
        if (type(obj) is not dict or not _FIELDS<=set(obj)<=_FIELDS|{"recovery_activation","history_file","require_operational_preflight","expected_preflight_digest","require_project_claim_fence","require_cross_host_supervision"}
                or type(obj["version"]) is not int or obj["version"]!=1):
            raise ValueError("unsupported workflow configuration")
        schema=_bounded(obj["schema_version"],18,19)
        activation=obj.get("recovery_activation")
        if "recovery_activation" in obj and (schema!=19 or type(activation) is not str
                or not re.fullmatch(r"[a-f0-9]{64}",activation)):
            raise ValueError("explicit recovered v19 activation digest required")
        endpoint=NativeEndpoint(obj["host"],obj["db_port"])
        if type(obj["roles"]) is not dict or set(obj["roles"])!=set(_PROFILES):
            raise ValueError("dedicated role inventory required")
        roles=[]
        for name in _PROFILES:
            row=obj["roles"][name]
            if type(row) is not dict or set(row)!={"role","password_file"}:
                raise ValueError("explicit role and secret path required")
            roles.append((name,PostgresTarget(obj["database"],row["role"]),_private(row["password_file"])))
        if roles[0][1].role==roles[1][1].role:
            raise ValueError("distinct roles required")
        ca,cert,key=(_private(obj[field]) for field in ("db_ca","certificate","key"))
        history=_private(obj["history_file"]) if "history_file" in obj else None
        strict=obj.get("require_operational_preflight",False)
        project_fence=obj.get("require_project_claim_fence",False)
        cross_host=obj.get("require_cross_host_supervision",False)
        if type(cross_host) is not bool or (cross_host and (not project_fence or history is None)):
            raise ValueError("cross-host supervision requires journal and project claim fence")
        if type(project_fence) is not bool:
            raise ValueError("explicit project claim fence flag required")
        if type(strict) is not bool or (strict and history is None):
            raise ValueError("operational startup preflight requires a journal")
        expected=obj.get("expected_preflight_digest")
        if "expected_preflight_digest" in obj and (not strict or type(expected) is not str
                or not re.fullmatch(r"[a-f0-9]{64}",expected)):
            raise ValueError("expected preflight digest requires strict startup")
        files=(source,ca,cert,key,*(item[2] for item in roles))
        if len(set(files))!=6 or history in files:
            raise ValueError("distinct private files required")
        actor=Principal(obj["tenant"],obj["worker"])
        workflows=obj["workflows"]
        if type(workflows) is not list or not 1<=len(workflows)<=32:
            raise ValueError("1–32 workflow pins required")
        pins=[]
        for row in workflows:
            if type(row) is not dict or set(row)!={"workflow_id","digest"}:
                raise ValueError("explicit immutable workflow pin required")
            pins.append(WorkflowWorkerPin(actor,obj["project"],row["workflow_id"],row["digest"]))
        if len({pin.workflow_id for pin in pins})!=len(pins):
            raise ValueError("unique workflow identities required")
        return WorkflowLaunchConfig(_bounded(obj["port"],1024,65535),endpoint,ca,tuple(roles),
            cert,key,tuple(pins),_bounded(obj["max_rounds"],1,60),
            _bounded(obj["interval_seconds"],0.1,60,fractional=True),
            _bounded(obj["monitor_interval"],5,300),_bounded(obj["probe_deadline"],5,60),
            schema,activation,history,strict,expected,project_fence,cross_host)
    except Exception:
        raise DeploymentError("invalid or unavailable private workflow configuration") from None


def _deployment(config):
    if any(name.startswith("PG") for name in os.environ):
        raise DeploymentError("ambient PostgreSQL configuration forbidden")
    databases={}
    for name,target,path in config.roles:
        password=_secret(path)
        def connect(target=target,password=password):
            import psycopg
            return psycopg.connect(host=config.endpoint.host,port=config.endpoint.port,
                dbname=target.database,user=target.role,password=password,sslmode="verify-full",
                sslrootcert=str(config.db_ca),gssencmode="disable",connect_timeout=5,
                application_name="uaip-native-workflow",autocommit=True)
        databases[name]=PostgresDatabase(target,connect,statement_timeout_ms=15000,lock_timeout_ms=5000)
    return NativeDeployment(config.endpoint,databases,schema_version=config.schema_version,
                            recovery_activation=config.recovery_activation)


def prepare(config):
    """Verify roles and TLS before creating the unstarted private service."""
    if type(config) is not WorkflowLaunchConfig:
        raise DeploymentError("validated workflow configuration required")
    journal=NativeWorkflowJournal(config.history_file) if config.history_file is not None else None
    if journal is not None and config.require_project_claim_fence:
        journal.check_launch_policy(require_project_claim_fence=True)
    deployment=_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    service=NativeWorkflowService(deployment,config.pins,max_rounds=config.max_rounds,
                                  interval_seconds=config.interval_seconds,journal=journal,
                                  require_operational_preflight=config.require_operational_preflight,
                                  expected_preflight_digest=config.expected_preflight_digest,
                                  require_project_claim_fence=config.require_project_claim_fence,
                                  require_cross_host_supervision=config.require_cross_host_supervision)
    app=service.create_app(monitor_interval=config.monitor_interval,probe_deadline=config.probe_deadline)
    server=uvicorn.Config(app,host="127.0.0.1",port=config.port,http="h11",lifespan="on",
        proxy_headers=False,access_log=False,log_level="warning",workers=1,reload=False,
        ssl_certfile=str(config.certificate),ssl_keyfile=str(config.key),ssl_keyfile_password="",
        timeout_keep_alive=5,timeout_graceful_shutdown=60,limit_concurrency=64)
    server.load()
    server.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
    return server,service


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private bounded native workflow supervisor")
    commands=parser.add_subparsers(dest="command",required=True)
    for command in ("check","serve","preflight"):
        commands.add_parser(command).add_argument("--config",required=True)
    reconcile=commands.add_parser("reconcile")
    reconcile.add_argument("--config",required=True)
    reconcile.add_argument("--run-id",required=True)
    reviewed=commands.add_parser("acknowledge-reviewed")
    reviewed.add_argument("--config",required=True)
    reviewed.add_argument("--run-id",required=True)
    reviewed.add_argument("--review-digest",required=True)
    reviewed.add_argument("--confirm-inspected",action="store_true",required=True)
    for command in ("init-history","upgrade-history","history","acknowledge"):
        sub=commands.add_parser(command)
        sub.add_argument("--journal",required=True)
        if command=="upgrade-history":
            sub.add_argument("--target-version",type=int,choices=(2,3,4),default=2)
        if command=="acknowledge":
            sub.add_argument("--run-id",required=True)
            sub.add_argument("--confirm-inspected",action="store_true",required=True)
    args=parser.parse_args(argv)
    try:
        if args.command=="init-history":
            NativeWorkflowJournal.initialize(args.journal)
            print("native workflow history initialized",flush=True)
            return
        if args.command=="upgrade-history":
            NativeWorkflowJournal(args.journal).upgrade(target_version=args.target_version)
            print("native workflow history upgraded",flush=True)
            return
        if args.command=="history":
            print(json.dumps(NativeWorkflowJournal(args.journal).snapshot()),flush=True)
            return
        if args.command=="acknowledge":
            NativeWorkflowJournal(args.journal).acknowledge(args.run_id,confirmed=args.confirm_inspected)
            print("native workflow inspection attested; outcome unchanged",flush=True)
            return
        if args.command=="preflight":
            config=load_config(args.config)
            if config.history_file is None:
                raise DeploymentError("explicit initialized history file required")
            _check_server_certificate(config)
            options={"require_project_claim_fence":True} if config.require_project_claim_fence else {}
            report=preflight_workflow_scope(_deployment(config),config.pins,
                                            NativeWorkflowJournal(config.history_file),**options)
            print(json.dumps(report),flush=True)
            if not report["preflight_passed"]:
                parser.exit(2,"Native workflow operational preflight blocked; inspect before restart\n")
            return
        if args.command in ("reconcile","acknowledge-reviewed"):
            config=load_config(args.config)
            if config.history_file is None:
                raise DeploymentError("explicit initialized history file required")
            journal=NativeWorkflowJournal(config.history_file)
            options={"require_project_claim_fence":True} if config.require_project_claim_fence else {}
            if args.command=="reconcile":
                report=reconcile_workflow_run(_deployment(config),config.pins,journal,args.run_id,**options)
            else:
                report=acknowledge_workflow_review(_deployment(config),config.pins,journal,args.run_id,
                    expected_review_digest=args.review_digest,confirmed=args.confirm_inspected,**options)
            print(json.dumps(report),flush=True)
            return
        config,service=prepare(load_config(args.config))
        if args.command=="check":
            print("native workflow preflight passed; no polling performed",flush=True)
            return
        server=uvicorn.Server(config)
        server.run()
        if (not server.started or service.status()["state"] in ("ready","running","failed")
                or service.status().get("journal_status") in ("pending","unconfirmed")):
            raise DeploymentError("native workflow startup or run failed")
        print("native workflow stopped:",service.status()["state"],flush=True)
    except Exception:
        parser.exit(2,"Native workflow configuration or run failed; inspect before restart\n")


if __name__=="__main__":
    main()

