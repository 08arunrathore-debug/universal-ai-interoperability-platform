"""Separate supervised native human approval and mTLS task execution listeners.

Only preprovisioned runtime roles. No model configuration from requests,
automatic dispatch, paid provider fallback or production activation.
"""
import argparse
import ssl

import uvicorn

from .context_store import ContextStore
from .native_content_service import ServiceConfig, _load_config, _check_server_certificate, build_deployment
from .native_deployment import DeploymentError, guard_native_listener
from .native_workload_service import _registered_store, _ProbeIdentity
from .postgres_api import NativeHumanBindings
from .postgres_task_api import create_postgres_task_app
from .postgres_workload_api import NativeServiceBindings
from .workload_identity import WorkloadRegistry
from .workload_server import VerifiedH11Protocol

_TASK_PROFILES=("intent","execution","attempt","dispatch")


def load_config(path,*,worker):
    if type(worker) is not bool:
        raise ValueError("explicit listener kind required")
    return _load_config(path,workload=worker,task=True)


def prepare(config,*,worker):
    if (type(worker) is not bool or type(config) is not ServiceConfig
            or type(config.require_project_claim_fence) is not bool
            or (config.require_project_claim_fence and not worker)
            or type(config.enable_task_claim_next) is not bool
            or (config.enable_task_claim_next and (not worker or not config.require_project_claim_fence))
            or (config.client_ca is not None)!=worker
            or type(config.bindings) is not (NativeServiceBindings if worker else NativeHumanBindings)
            or {row[0] for row in config.roles}!=set(_TASK_PROFILES)
            or len(config.roles)!=len(_TASK_PROFILES)):
        raise DeploymentError("fixed task service configuration required")
    if worker and uvicorn.__version__!="0.55.0":
        raise DeploymentError("tested workload protocol version required")
    deployment=build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit=_registered_store(config.audit_path) if worker else ContextStore(config.audit_path)
    registry=WorkloadRegistry(audit) if worker else None
    targets=tuple(deployment.runtime_database(name) for name in _TASK_PROFILES)
    # No local-client or model endpoint override exposed by this launcher.
    app=create_postgres_task_app(*targets,config.bindings,config.verifier,
                                 audit_store=audit,workloads=registry,browser_port=None if worker else config.port,
                                 accounting_version=config.schema_version,
                                 require_project_claim_fence=config.require_project_claim_fence,
                                 enable_task_claim_next=config.enable_task_claim_next)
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
    parser=argparse.ArgumentParser(description="Private native task service")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--listener",required=True,choices=("human","worker"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        worker=args.listener=="worker"
        config=prepare(load_config(args.config,worker=worker),worker=worker)
        if args.command=="check":
            print("native task preflight passed",flush=True)
            return
        server=uvicorn.Server(config)
        server.run()
        if not server.started:
            raise DeploymentError("native task startup failed")
    except Exception:
        parser.exit(2,"Native task service configuration or startup failed\n")


if __name__=="__main__":
    main()

