"""Private operator launcher for the isolated lease rehearsal only."""
import argparse
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path

from .context_store import Principal, _identifier
from .native_content_service import _pairs, _private, _read, _secret
from .native_deployment import DeploymentError, NativeDeployment, NativeEndpoint
from .native_isolated_lease_service import NativeIsolatedLeaseService
from .postgres_execution_admission import MAX_CLAIM_COHORT
from .postgres_persistence import PostgresDatabase, PostgresTarget
from .postgres_supervisor_lease_candidate import CANDIDATE
from .postgres_workflow_worker import WorkflowWorkerPin

_FIELDS={"version","isolated","writers_fenced","candidate_digest","mode","port","database","host","db_port",
         "db_ca","roles","certificate","key","tenant","worker","project","max_rounds","interval_seconds",
         "monitor_interval","probe_deadline"}


@dataclass(frozen=True)
class LeaseLaunchConfig:
    port:int
    endpoint:NativeEndpoint
    db_ca:Path
    roles:tuple
    certificate:Path
    key:Path
    worker:Principal
    project:str
    task_ids:tuple | None
    workflow_pin:WorkflowWorkerPin | None
    max_rounds:int
    interval_seconds:float
    monitor_interval:int
    probe_deadline:int
    candidate_digest:str
    workflow_pins:tuple | None = None
    renew_between_rounds:bool = False


def _bounded(value,minimum,maximum,*,fractional=False):
    if (type(value) not in ((int,float) if fractional else (int,))
            or not minimum<=value<=maximum or not math.isfinite(value)):
        raise ValueError("invalid bounded lease configuration")
    return value


def load_config(path):
    """Strict private JSON, one scope, explicit isolation and writer fencing."""
    try:
        source=_private(str(path))
        obj=json.loads(_read(source,65536).decode("utf-8"),object_pairs_hook=_pairs)
        if type(obj) is not dict:
            raise ValueError("private lease config object required")
        mode=obj.get("mode")
        extra={"task_ids"} if mode=="tasks" else {"workflow"} if mode=="workflow" else {"workflows"} if mode=="workflow_cohort" else None
        renew=obj.get("renew_between_rounds",False)
        optional={"renew_between_rounds"} if "renew_between_rounds" in obj else set()
        if (extra is None or set(obj)!=_FIELDS|extra|optional or type(renew) is not bool
                or type(obj["version"]) is not int
                or obj["version"]!=1 or obj["isolated"] is not True or obj["writers_fenced"] is not True
                or obj["candidate_digest"]!=CANDIDATE.digest):
            raise ValueError("explicit isolated candidate and writer fencing required")
        worker=Principal(_identifier(obj["tenant"],"tenant"),_identifier(obj["worker"],"worker"))
        project=_identifier(obj["project"],"project")
        endpoint=NativeEndpoint(obj["host"],obj["db_port"])
        profiles=("execution",) if mode=="tasks" else ("execution","outbox")
        if type(obj["roles"]) is not dict or set(obj["roles"])!=set(profiles):
            raise ValueError("exact runtime role inventory required")
        roles=[]
        for name in profiles:
            row=obj["roles"][name]
            if type(row) is not dict or set(row)!={"role","password_file"}:
                raise ValueError("explicit restricted role and password path required")
            roles.append((name,PostgresTarget(obj["database"],row["role"]),_private(row["password_file"])))
        if len({target.role for _,target,_ in roles})!=len(roles):
            raise ValueError("distinct runtime roles required")
        ca,cert,key=(_private(obj[field]) for field in ("db_ca","certificate","key"))
        paths=(source,ca,cert,key,*(path for _,_,path in roles))
        identities={(path.stat().st_dev,path.stat().st_ino) for path in paths}
        if len(identities)!=len(paths):
            raise ValueError("distinct private files required")
        tasks=pin=pins=None
        if mode=="tasks":
            values=obj["task_ids"]
            if type(values) is not list or not 1<=len(values)<=MAX_CLAIM_COHORT:
                raise ValueError("bounded ordered task IDs required")
            tasks=tuple(_identifier(value,"task ID") for value in values)
            if len(set(tasks))!=len(tasks):
                raise ValueError("duplicate task ID")
        else:
            values=[obj["workflow"]] if mode=="workflow" else obj["workflows"]
            if type(values) is not list or not 1<=len(values)<=32:
                raise ValueError("bounded ordered workflow pins required")
            parsed=[]
            for value in values:
                if type(value) is not dict or set(value)!={"workflow_id","digest"}:
                    raise ValueError("exact workflow pin required")
                parsed.append(WorkflowWorkerPin(worker,project,value["workflow_id"],value["digest"]))
            if len({p.workflow_id for p in parsed})!=len(parsed):
                raise ValueError("duplicate workflow ID")
            if mode=="workflow":
                pin=parsed[0]
            else:
                pins=tuple(parsed)
        return LeaseLaunchConfig(_bounded(obj["port"],1024,65535),endpoint,ca,tuple(roles),cert,key,
            worker,project,tasks,pin,_bounded(obj["max_rounds"],1,10),
            _bounded(obj["interval_seconds"],0.1,2,fractional=True),
            _bounded(obj["monitor_interval"],1,300),_bounded(obj["probe_deadline"],1,60),CANDIDATE.digest,workflow_pins=pins,renew_between_rounds=renew)
    except Exception:
        raise DeploymentError("invalid or unavailable private isolated lease configuration") from None


def _deployment(config):
    if type(config) is not LeaseLaunchConfig or config.candidate_digest!=CANDIDATE.digest:
        raise DeploymentError("validated isolated lease configuration required")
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
                application_name="uaip-isolated-lease",autocommit=True)
        databases[name]=PostgresDatabase(target,connect,statement_timeout_ms=15000,lock_timeout_ms=5000)
    return NativeDeployment(config.endpoint,databases,isolated_lease=True,
                            isolated_lease_digest=config.candidate_digest)


def prepare(config):
    """Read-only preflight and unstarted loopback TLS server; never acquires."""
    deployment=_deployment(config)
    service=NativeIsolatedLeaseService(deployment,config.worker,config.project,config.task_ids,
        workflow_pin=config.workflow_pin,workflow_pins=config.workflow_pins,max_rounds=config.max_rounds,
        interval_seconds=config.interval_seconds,renew_between_rounds=config.renew_between_rounds)
    server=service.prepare_listener(port=config.port,certificate=str(config.certificate),key=str(config.key),
        monitor_interval=config.monitor_interval,probe_deadline=config.probe_deadline)
    return server,service


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private isolated lease rehearsal")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config,service=prepare(load_config(args.config))
        if args.command=="check":
            print("isolated lease preflight passed; no lease acquired",flush=True)
            return
        import uvicorn
        server=uvicorn.Server(config)
        server.run()
        if not server.started:
            raise DeploymentError("isolated lease startup failed")
        state=service.status()["state"]
        if state not in ("poll_limit","completed","stopped","claim_acquired"):
            raise DeploymentError("isolated lease outcome requires inspection")
        # Never print a private receipt, identity, token or configuration.
        print("isolated lease run ended; inspect native state before restart",flush=True)
    except Exception:
        parser.exit(2,"Isolated lease configuration or run failed; inspect before restart\n")


if __name__=="__main__":
    main()
