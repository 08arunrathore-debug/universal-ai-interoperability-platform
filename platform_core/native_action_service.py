"""Private supervised external action approval and credential-broker worker.

Only pinned built-in connectors and one explicit Vault AppRole provider.
Human approval never holds provider authentication material.
"""
import argparse
from dataclasses import dataclass, field
import json
import ssl
from types import MappingProxyType
from urllib.parse import urlsplit

import uvicorn

from .context_store import ContextStore, _identifier
from .credential_broker import CredentialUnavailable
from .native_content_service import ServiceConfig, _load_config, _private, _read, _secret, _pairs, _check_server_certificate, build_deployment
from .native_deployment import DeploymentError, guard_native_listener
from .native_workload_service import _registered_store, _ProbeIdentity
from .postgres_action_api import create_postgres_action_app
from .postgres_api import NativeHumanBindings
from .postgres_credential_broker import brokered_binding, _load, _digest, _reference, _connector
from .postgres_workload_api import NativeServiceBindings
from .vault_provider import VaultKVProvider, _segment
from .vault_session import VaultAppRoleSession
from .workload_identity import WorkloadRegistry
from .workload_server import VerifiedH11Protocol


class ReferencePolicy:
    """Only validate the approved reference namespace; never fetch a secret."""
    def __init__(self,prefix):
        for part in prefix.split("/"):
            _segment(part)
        self.prefix=prefix+"/"

    def validate_reference(self,reference):
        if not isinstance(reference,str) or not reference.startswith(self.prefix):
            raise ValueError("reference outside approved prefix")
        for part in reference.split("/"):
            _segment(part)

    async def read(self,reference):
        raise CredentialUnavailable("human listener cannot retrieve credentials")


@dataclass(frozen=True)
class BrokerConfig:
    worker:bool
    handlers:object=field(repr=False)
    providers:object=field(repr=False)
    private_paths:tuple=field(repr=False)


def load_config(path,*,worker):
    if type(worker) is not bool:
        raise ValueError("explicit listener kind required")
    return _load_config(path,workload=worker,action=True)


def load_broker_config(path,*,worker):
    try:
        if type(worker) is not bool:
            raise ValueError("explicit listener kind required")
        source=_private(str(path))
        obj=json.loads(_read(source,65536).decode("utf-8"),object_pairs_hook=_pairs)
        fields={"version","prefix","bindings"} | ({"vault"} if worker else set())
        if type(obj) is not dict or set(obj)!=fields or type(obj["version"]) is not int or obj["version"]!=1:
            raise ValueError("unsupported broker configuration")
        policy=ReferencePolicy(obj["prefix"])
        paths=(source,)
        provider=policy
        if worker:
            vault=obj["vault"]
            if type(vault) is not dict or set(vault)!={"origin","mount","auth_mount","ca","role_file","secret_file","allowed_networks"}:
                raise ValueError("explicit Vault AppRole configuration required")
            ca,role,secret=(_private(vault[name]) for name in ("ca","role_file","secret_file"))
            paths+=(ca,role,secret)
            if len(set(paths))!=len(paths):
                raise ValueError("distinct private broker files required")
            context=ssl.create_default_context(cafile=str(ca))
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            session=VaultAppRoleSession(vault["origin"],_secret(role),_secret(secret),
                mount=vault["auth_mount"],allowed_networks=vault["allowed_networks"],ssl_context=context)
            provider=VaultKVProvider(vault["origin"],vault["mount"],prefix=obj["prefix"],
                allowed_networks=vault["allowed_networks"],session=session,ssl_context=context)
        rows=obj["bindings"]
        if type(rows) is not list or not 1<=len(rows)<=128:
            raise ValueError("bounded explicit connector inventory required")
        handlers={}
        for row in rows:
            if type(row) is not dict or set(row)!={"tenant","project","kind","binding_id","connector","destination","config_digest"}:
                raise ValueError("pinned connector descriptor required")
            key=tuple(row[name] for name in ("tenant","project","kind"))
            for value in key:
                _identifier(value,"connector scope")
            if key in handlers:
                raise ValueError("duplicate connector scope")
            if row["connector"]=="n8n" and urlsplit(row["destination"]).scheme!="https":
                raise ValueError("supervised n8n requires HTTPS")
            _connector(row["connector"],row["destination"],"validation-placeholder")
            handlers[key]=brokered_binding(row)
        return BrokerConfig(worker,MappingProxyType(handlers),MappingProxyType({"vault":provider}),paths)
    except Exception:
        raise DeploymentError("invalid or unavailable private broker configuration") from None


def _verify_bindings(database,broker):
    # Compare operator-pinned descriptors to current native configuration.
    # Never enumerate and auto-enable new connectors from the database.
    with database.transaction(read_only=True) as conn:
        for key,handler in broker.handlers.items():
            row=_load(conn,key[:2],handler.handler.binding_id)
            if (row["enabled"]!=1 or row["action_kind"]!=key[2]
                    or row["connector"]!=handler.handler.connector
                    or row["destination"]!=handler.destination
                    or _digest(key[:2],row)!=handler.config_digest):
                raise DeploymentError("connector descriptor stale or disabled")
            _reference(broker.providers,row["provider_id"],row["reference"])


def prepare(config,broker,*,worker):
    if (type(worker) is not bool or type(config) is not ServiceConfig or type(broker) is not BrokerConfig
            or broker.worker is not worker or (config.client_ca is not None)!=worker
            or type(config.bindings) is not (NativeServiceBindings if worker else NativeHumanBindings)
            or tuple(row[0] for row in config.roles)!=("broker",)
            or set(broker.providers)!={"vault"}
            or type(broker.providers["vault"]) is not (VaultKVProvider if worker else ReferencePolicy)):
        raise DeploymentError("fixed separate action listener configuration required")
    service_paths={config.db_ca,config.certificate,config.key,config.audit_path,config.client_ca,
                   *(row[2] for row in config.roles)}
    if service_paths.intersection(broker.private_paths):
        raise DeploymentError("distinct service and broker files required")
    if worker and uvicorn.__version__!="0.55.0":
        raise DeploymentError("tested workload protocol version required")
    deployment=build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    database=deployment.runtime_database("broker")
    _verify_bindings(database,broker)
    audit=_registered_store(config.audit_path) if worker else ContextStore(config.audit_path)
    registry=WorkloadRegistry(audit) if worker else None
    app=create_postgres_action_app(database,broker.handlers,broker.providers,config.bindings,config.verifier,
                                   audit_store=audit,workloads=registry,browser_port=None if worker else config.port)
    # Include pinned connector drift in the periodic fail-closed check.
    original=deployment.verify_runtime
    def verify_runtime():
        result=original()
        _verify_bindings(database,broker)
        return result
    deployment.verify_runtime=verify_runtime
    guard_native_listener(app,deployment,monitor_interval=config.monitor_interval)
    tls={}
    if worker:
        app.add_middleware(_ProbeIdentity,registry=registry,bindings=config.bindings)
        tls={"ssl_ca_certs":str(config.client_ca),"ssl_cert_reqs":ssl.CERT_REQUIRED}
    server=uvicorn.Config(app,host="127.0.0.1",port=config.port,
        http=VerifiedH11Protocol if worker else "h11",lifespan="on",workers=1,
        proxy_headers=False,access_log=False,log_level="warning",
        ssl_certfile=str(config.certificate),ssl_keyfile=str(config.key),ssl_keyfile_password="",
        timeout_keep_alive=5,timeout_graceful_shutdown=20,limit_concurrency=64,**tls)
    server.load()
    server.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
    if worker:
        server.ssl.verify_flags|=ssl.VERIFY_X509_STRICT
    return server


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private supervised native action service")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--listener",required=True,choices=("human","worker"))
    parser.add_argument("--config",required=True)
    parser.add_argument("--broker-config",required=True)
    args=parser.parse_args(argv)
    try:
        worker=args.listener=="worker"
        server_config=prepare(load_config(args.config,worker=worker),
            load_broker_config(args.broker_config,worker=worker),worker=worker)
        if args.command=="check":
            print("native action preflight passed",flush=True)
            return
        server=uvicorn.Server(server_config)
        server.run()
        if not server.started:
            raise DeploymentError("native action startup failed")
    except Exception:
        parser.exit(2,"Native action service configuration or startup failed\n")


if __name__=="__main__":
    main()
