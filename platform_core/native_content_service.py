"""Explicitly provisioned private native human context/document service.

No owner credentials, migrations, workload routes or automatic activation.
Only a trusted operator may supply the private configuration and secrets.
"""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import ssl
from urllib.parse import urlsplit

import uvicorn
from cryptography import x509

from .context_store import ContextStore, Principal
from .identity_cli import _existing_private_path
from .native_deployment import NativeDeployment, NativeEndpoint, DeploymentError, guard_native_listener
from .postgres_api import NativeHumanBindings, create_postgres_app
from .postgres_persistence import PostgresDatabase, PostgresTarget
from .token_verifier import IntrospectionConfig, TokenVerifier

_FIELDS=frozenset(("version","port","database","host","db_port","db_ca","roles",
    "issuer","introspection_endpoint","client_id","client_secret_file","audience",
    "identities","certificate","key","audit_path","monitor_interval"))


def _pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key]=value
    return result


def _private(value):
    if not isinstance(value,str) or not Path(value).is_absolute():
        raise ValueError("absolute private path required")
    return _existing_private_path(value)


def _read(path,limit):
    with path.open("rb") as stream:
        value=stream.read(limit+1)
    if not 1<=len(value)<=limit:
        raise ValueError("private file exceeds bound")
    return value


def _secret(path):
    value=_read(path,2048).decode("utf-8").removesuffix("\n")
    if not value or any(ord(c)<32 or ord(c)==127 for c in value):
        raise ValueError("invalid secret file")
    return value


@dataclass(frozen=True)
class ServiceConfig:
    port:int
    endpoint:NativeEndpoint
    database:str
    db_ca:Path
    roles:tuple
    verifier:TokenVerifier
    bindings:NativeHumanBindings
    certificate:Path
    key:Path
    audit_path:Path
    monitor_interval:int
    client_ca:Path | None=None
    embedding:tuple | None=None
    schema_version:int=18
    recovery_activation:str | None=None
    require_project_claim_fence:bool=False
    monitor_snapshot:Path | None=None
    monitor_operators:frozenset=frozenset()
    enable_task_claim_next:bool=False


def load_config(path):
    return _load_config(path,workload=False)


def _load_config(path,*,workload,task=False,a2a=False,n8n=False,action=False,outbox=False,mcp=False,project_admin=False,membership_admin=False,application_admin=False,identity_admin=False,policy_admin=False,policy_expansion=False,document_governance=False,management_dashboard=False):
    try:
        source=_private(str(path))
        obj=json.loads(_read(source,65536).decode("utf-8"),object_pairs_hook=_pairs)
        fields=_FIELDS | ({"client_ca"} if workload else set()) | ({"embedding"} if mcp else set())
        # All fixed native listener profiles use the same reviewed schema gate.
        if type(obj) is dict and "schema_version" in obj:
            fields=fields|{"schema_version"}
        if type(obj) is dict and "recovery_activation" in obj:
            fields=fields|{"recovery_activation"}
        # Only the private mTLS task-worker profile may opt into the fence.
        if task and workload and type(obj) is dict and "require_project_claim_fence" in obj:
            fields=fields|{"require_project_claim_fence"}
        if task and workload and type(obj) is dict and "enable_task_claim_next" in obj:
            fields=fields|{"enable_task_claim_next"}
        if management_dashboard and type(obj) is dict and ("monitor_snapshot" in obj or "monitor_operators" in obj):
            fields=fields|{"monitor_snapshot","monitor_operators"}
        if type(obj) is not dict or set(obj)!=fields or type(obj["version"]) is not int or obj["version"]!=1:
            raise ValueError("unsupported configuration")
        require_project_claim_fence=obj.get("require_project_claim_fence",False)
        if type(require_project_claim_fence) is not bool:
            raise ValueError("explicit project claim fence flag required")
        enable_task_claim_next=obj.get("enable_task_claim_next",False)
        if type(enable_task_claim_next) is not bool or (enable_task_claim_next and not require_project_claim_fence):
            raise ValueError("claim-next requires explicit project claim fence")
        schema_version=obj.get("schema_version",18)
        if type(schema_version) is not int or schema_version not in (18,19):
            raise ValueError("reviewed native schema version required")
        recovery_activation=obj.get("recovery_activation")
        if "recovery_activation" in obj:
            import re
            if schema_version!=19 or not isinstance(recovery_activation,str) or not re.fullmatch(r"[a-f0-9]{64}",recovery_activation):
                raise ValueError("explicit v19 recovery activation digest required")
        if type(obj["port"]) is not int or not 1024<=obj["port"]<=65535:
            raise ValueError("unprivileged port required")
        if type(obj["monitor_interval"]) is not int or not 5<=obj["monitor_interval"]<=300:
            raise ValueError("bounded health interval required")
        endpoint=NativeEndpoint(obj["host"],obj["db_port"])
        roles=obj["roles"]
        if sum((task,a2a,n8n,action,outbox,mcp,project_admin,membership_admin,application_admin,identity_admin,policy_admin,policy_expansion,document_governance,management_dashboard))>1 or ((outbox or a2a or n8n) and not workload) or ((project_admin or membership_admin or application_admin or identity_admin or policy_admin or policy_expansion or document_governance or management_dashboard) and workload):
            raise ValueError("one fixed service profile required")
        embedding=None
        if management_dashboard:
            profiles=("management-dashboard",)
        elif document_governance:
            profiles=("document-governance",)
        elif policy_expansion:
            profiles=("policy-expansion",)
        elif policy_admin:
            profiles=("policy-admin",)
        elif identity_admin:
            profiles=("identity-admin",)
        elif application_admin:
            profiles=("application-admin",)
        elif membership_admin:
            profiles=("membership-admin",)
        elif project_admin:
            profiles=("project-admin",)
        elif n8n:
            profiles=("intent",)
            if obj["audience"]!=f'https://127.0.0.1:{obj["port"]}/n8n/events':
                raise ValueError("exact loopback n8n resource audience required")
        elif a2a:
            profiles=("intent","attempt")
            if obj["audience"]!=f'https://127.0.0.1:{obj["port"]}/a2a':
                raise ValueError("exact loopback A2A resource audience required")
        elif mcp:
            profiles=("context","document","knowledge","promotion","semantic","organization")
            if workload:
                profiles+=("ingest",)
            if obj["audience"]!=f'https://127.0.0.1:{obj["port"]}/mcp':
                raise ValueError("exact loopback MCP resource audience required")
            model=obj["embedding"]
            if type(model) is not dict or set(model)!={"model","digest"}:
                raise ValueError("pinned local embedding model required")
            from .semantic_memory import OllamaEmbedder
            checked=OllamaEmbedder(model=model["model"],digest=model["digest"])
            embedding=(checked.model,checked.digest)
        else:
            profiles=("outbox",) if outbox else (("broker",) if action else (
                ("intent","execution","attempt","dispatch") if task else (
                ("knowledge","promotion","ingest") if workload else (("context","document","knowledge","promotion")
                        if type(roles) is dict and set(roles)=={"context","document","knowledge","promotion"}
                        else ("context","document")))))
        if type(roles) is not dict or set(roles)!=set(profiles):
            raise ValueError("fixed service role inventory required")
        specs=[]
        for name in profiles:
            row=roles[name]
            if type(row) is not dict or set(row)!={"role","password_file"}:
                raise ValueError("explicit role and secret file required")
            target=PostgresTarget(obj["database"],row["role"])
            specs.append((name,target,_private(row["password_file"])))
        if len({item[1].role for item in specs})!=len(specs):
            raise ValueError("distinct roles required")
        names=("db_ca","client_secret_file","certificate","key","audit_path")
        if workload:
            names+=("client_ca",)
        paths=tuple(_private(obj[name]) for name in names)
        if len(set((source,*paths,*(item[2] for item in specs))))!=1+len(paths)+len(specs):
            raise ValueError("distinct private files required")
        for field in ("issuer","introspection_endpoint"):
            parts=urlsplit(obj[field])
            if parts.scheme!="https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
                raise ValueError("HTTPS identity endpoint required")
        verifier=TokenVerifier(IntrospectionConfig(endpoint=obj["introspection_endpoint"],client_id=obj["client_id"],
            client_secret=_secret(paths[1]),issuer=obj["issuer"],audience=obj["audience"],required_scope="mcp" if mcp else "platform.access"))
        if type(obj["identities"]) is not list or not 1<=len(obj["identities"])<=1000:
            raise ValueError("bounded identity inventory required")
        bindings={}
        for row in obj["identities"]:
            if type(row) is not dict or set(row)!={"subject","tenant","user"}:
                raise ValueError("explicit identity binding required")
            ident=(obj["issuer"],row["subject"])
            if ident in bindings:
                raise ValueError("duplicate identity")
            bindings[ident]=Principal(row["tenant"],row["user"])
        snapshot=None
        operators=frozenset()
        if "monitor_snapshot" in obj:
            snapshot=_private(obj["monitor_snapshot"])
            if snapshot in {source,*paths,*(item[2] for item in specs)}:
                raise ValueError("distinct operations snapshot required")
            subjects=obj["monitor_operators"]
            if (type(subjects) is not list or not 1<=len(subjects)<=1000
                    or any(type(subject) is not str or (obj["issuer"],subject) not in bindings for subject in subjects)
                    or len(set(subjects))!=len(subjects)):
                raise ValueError("explicit mapped host operators required")
            operators=frozenset(bindings[(obj["issuer"],subject)] for subject in subjects)
        binding_type=NativeHumanBindings
        if workload:
            from .postgres_workload_api import NativeServiceBindings
            binding_type=NativeServiceBindings
        return ServiceConfig(obj["port"],endpoint,obj["database"],paths[0],tuple(specs),verifier,
            binding_type(bindings),paths[2],paths[3],paths[4],obj["monitor_interval"],
            paths[5] if workload else None,embedding,schema_version,recovery_activation,require_project_claim_fence,snapshot,operators,enable_task_claim_next)
    except Exception:
        raise DeploymentError("invalid or unavailable private content service configuration") from None


def build_deployment(config):
    # Libpq's PG* environment variables can silently override unspecified
    # options. This dedicated launcher accepts no ambient libpq config.
    if any(name.startswith("PG") for name in os.environ):
        raise DeploymentError("ambient PostgreSQL configuration forbidden")
    if type(config) is not ServiceConfig:
        raise ValueError("validated service configuration required")
    databases={}
    for name,target,path in config.roles:
        password=_secret(path)
        def connect(target=target,password=password):
            import psycopg
            return psycopg.connect(host=config.endpoint.host,port=config.endpoint.port,
                dbname=target.database,user=target.role,password=password,sslmode="verify-full",
                sslrootcert=str(config.db_ca),gssencmode="disable",connect_timeout=5,
                application_name="uaip-native-workload" if config.client_ca else "uaip-native-content",autocommit=True)
        databases[name]=PostgresDatabase(target,connect)
    return NativeDeployment(config.endpoint,databases,schema_version=config.schema_version,recovery_activation=config.recovery_activation)


def _check_server_certificate(config):
    cert=x509.load_pem_x509_certificate(_read(config.certificate,1024*1024))
    now=datetime.now(timezone.utc)
    if not cert.not_valid_before_utc<=now<=cert.not_valid_after_utc:
        raise DeploymentError("server certificate outside validity")
    import ipaddress
    sans=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if ipaddress.ip_address("127.0.0.1") not in sans.get_values_for_type(x509.IPAddress):
        raise DeploymentError("loopback IP server certificate required")


def prepare(config):
    """Construct only the fixed native human content API with guarded roles."""
    if (type(config) is not ServiceConfig or config.client_ca is not None
            or type(config.bindings) is not NativeHumanBindings
            or {item[0] for item in config.roles} not in ({"context","document"},{"context","document","knowledge","promotion"})):
        raise DeploymentError("fixed human content configuration required")
    deployment=build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit=ContextStore(config.audit_path)
    knowledge = {item[0] for item in config.roles} == {"context","document","knowledge","promotion"}
    options = ({"knowledge_database":deployment.runtime_database("knowledge"),
                "promotion_database":deployment.runtime_database("promotion"),"browser_port":config.port}
               if knowledge else {})
    app=create_postgres_app(deployment.runtime_database("context"),deployment.runtime_database("document"),
        config.bindings,config.verifier,audit_store=audit,**options)
    guard_native_listener(app,deployment,monitor_interval=config.monitor_interval)
    server=uvicorn.Config(app,host="127.0.0.1",port=config.port,http="h11",lifespan="on",
        proxy_headers=False,access_log=False,log_level="warning",workers=1,
        ssl_certfile=str(config.certificate),ssl_keyfile=str(config.key),ssl_keyfile_password="",
        timeout_keep_alive=5,timeout_graceful_shutdown=20,limit_concurrency=64)
    server.load()
    server.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
    return server


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private native human content service")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=prepare(load_config(args.config))
        if args.command=="check":
            print("native content preflight passed",flush=True)
            return
        server=uvicorn.Server(config)
        server.run()
        if not server.started:
            raise DeploymentError("native content startup failed")
    except Exception:
        parser.exit(2,"Native content service configuration or startup failed\n")


if __name__=="__main__":
    main()

