"""Private, human-reviewed isolated supervisor lease recovery; never a listener."""
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path

from .context_store import Principal, _identifier
from .native_content_service import _pairs, _private, _read, _secret
from .native_deployment import DeploymentError, NativeDeployment, NativeEndpoint
from .postgres_api import _HumanDatabase
from .postgres_persistence import PostgresDatabase, PostgresTarget
from .postgres_supervisor_lease_candidate import CANDIDATE, PostgresSupervisorLeaseCandidate

_FIELDS={"version","isolated","writers_fenced","candidate_digest","database","host","db_port",
         "db_ca","execution_role","password_file","tenant","reviewer","worker","project"}


@dataclass(frozen=True)
class RecoveryConfig:
    endpoint: NativeEndpoint
    target: PostgresTarget
    db_ca: Path
    password_file: Path
    reviewer: Principal
    worker: str
    project: str


def load_config(path):
    """One exact private scope, no service listener or owner credentials."""
    try:
        source=_private(str(path))
        obj=json.loads(_read(source,65536).decode("utf-8"),object_pairs_hook=_pairs)
        if (type(obj) is not dict or set(obj)!=_FIELDS or type(obj["version"]) is not int
                or obj["version"]!=1 or obj["isolated"] is not True or obj["writers_fenced"] is not True
                or obj["candidate_digest"]!=CANDIDATE.digest):
            raise ValueError("explicit isolated configuration required")
        reviewer=Principal(_identifier(obj["tenant"],"tenant"),_identifier(obj["reviewer"],"reviewer"))
        worker=_identifier(obj["worker"],"worker")
        project=_identifier(obj["project"],"project")
        if reviewer.user_id==worker:
            raise ValueError("independent reviewer required")
        ca,password=(_private(obj[field]) for field in ("db_ca","password_file"))
        if len({(p.stat().st_dev,p.stat().st_ino) for p in (source,ca,password)})!=3:
            raise ValueError("distinct private files required")
        return RecoveryConfig(NativeEndpoint(obj["host"],obj["db_port"]),
            PostgresTarget(obj["database"],obj["execution_role"]),ca,password,reviewer,worker,project)
    except Exception:
        raise DeploymentError("invalid or unavailable private isolated recovery configuration") from None


class NativeIsolatedLeaseReviewer:
    """Trusted local operator only; all native authorization is transactional."""

    def __init__(self,deployment,reviewer,project,worker):
        if (type(deployment) is not NativeDeployment
                or deployment.isolated_lease_digest!=CANDIDATE.digest
                or set(deployment.databases)!={"execution"}
                or type(reviewer) is not Principal):
            raise ValueError("dedicated isolated recovery execution profile required")
        for value in (reviewer.tenant_id,reviewer.user_id,project,worker):
            _identifier(value,"recovery scope")
        if reviewer.user_id==worker:
            raise ValueError("independent reviewer required")
        self._reviewer,self._project,self._worker=reviewer,project,worker
        self._candidate=PostgresSupervisorLeaseCandidate(
            _HumanDatabase(deployment.runtime_database("execution"),reviewer),isolated_candidate=True)

    def preview(self):
        return self._candidate.preview_recovery(self._reviewer,self._project,self._worker)

    def recover(self,*,expected_generation,expected_review_digest,consent=False):
        return self._candidate.recover_reviewed(self._reviewer,self._project,self._worker,
            expected_generation=expected_generation,expected_review_digest=expected_review_digest,consent=consent)


def prepare(config):
    if type(config) is not RecoveryConfig or any(name.startswith("PG") for name in os.environ):
        raise DeploymentError("explicit recovery config without ambient PostgreSQL settings required")
    password=_secret(config.password_file)
    def connect():
        import psycopg
        return psycopg.connect(host=config.endpoint.host,port=config.endpoint.port,
            dbname=config.target.database,user=config.target.role,password=password,sslmode="verify-full",
            sslrootcert=str(config.db_ca),gssencmode="disable",connect_timeout=5,
            application_name="uaip-isolated-lease-recovery",autocommit=True)
    database=PostgresDatabase(config.target,connect,statement_timeout_ms=15000,lock_timeout_ms=5000)
    deployment=NativeDeployment(config.endpoint,{"execution":database},isolated_lease=True,
                                isolated_lease_digest=CANDIDATE.digest)
    deployment.verify_runtime()
    return NativeIsolatedLeaseReviewer(deployment,config.reviewer,config.project,config.worker)


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private isolated lease recovery")
    commands=parser.add_subparsers(dest="command",required=True)
    preview=commands.add_parser("preview")
    preview.add_argument("--config",required=True)
    recover=commands.add_parser("recover")
    recover.add_argument("--config",required=True)
    recover.add_argument("--generation",required=True,type=int)
    recover.add_argument("--review-digest",required=True)
    recover.add_argument("--confirm-reviewed",required=True,action="store_true")
    args=parser.parse_args(argv)
    try:
        reviewer=prepare(load_config(args.config))
        if args.command=="preview":
            result=reviewer.preview()
        else:
            result=reviewer.recover(expected_generation=args.generation,
                expected_review_digest=args.review_digest,consent=args.confirm_reviewed)
        print(json.dumps(result,sort_keys=True,allow_nan=False),flush=True)
    except Exception:
        parser.exit(2,"Isolated lease review failed; inspect current state before any further action\n")


if __name__=="__main__":
    main()
