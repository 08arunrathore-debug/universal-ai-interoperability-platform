"""Private supervised native outbox pull listener; no producer or dispatch authority."""
import argparse
import ssl

import uvicorn

from .native_content_service import ServiceConfig, _load_config, _check_server_certificate, build_deployment
from .native_deployment import DeploymentError, guard_native_listener
from .native_workload_service import _registered_store, _ProbeIdentity
from .postgres_outbox_api import create_postgres_outbox_app
from .postgres_workload_api import NativeServiceBindings
from .workload_identity import WorkloadRegistry
from .workload_server import VerifiedH11Protocol


def load_config(path):
    return _load_config(path,workload=True,outbox=True)


def prepare(config):
    if (type(config) is not ServiceConfig or config.client_ca is None
            or type(config.bindings) is not NativeServiceBindings
            or tuple(item[0] for item in config.roles)!=("outbox",)):
        raise DeploymentError("fixed outbox configuration required")
    if uvicorn.__version__!="0.55.0":
        raise DeploymentError("tested workload protocol version required")
    deployment=build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit=_registered_store(config.audit_path)
    registry=WorkloadRegistry(audit)
    app=create_postgres_outbox_app(deployment.runtime_database("outbox"),config.bindings,config.verifier,
        audit_store=audit,workloads=registry)
    guard_native_listener(app,deployment,monitor_interval=config.monitor_interval)
    app.add_middleware(_ProbeIdentity,registry=registry,bindings=config.bindings)
    server=uvicorn.Config(app,host="127.0.0.1",port=config.port,http=VerifiedH11Protocol,
        lifespan="on",workers=1,proxy_headers=False,access_log=False,log_level="warning",
        ssl_certfile=str(config.certificate),ssl_keyfile=str(config.key),ssl_keyfile_password="",
        ssl_ca_certs=str(config.client_ca),ssl_cert_reqs=ssl.CERT_REQUIRED,
        timeout_keep_alive=5,timeout_graceful_shutdown=20,limit_concurrency=64)
    server.load()
    server.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
    server.ssl.verify_flags|=ssl.VERIFY_X509_STRICT
    return server


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private native outbox service")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=prepare(load_config(args.config))
        if args.command=="check":
            print("native outbox preflight passed",flush=True)
            return
        server=uvicorn.Server(config)
        server.run()
        if not server.started:
            raise DeploymentError("native outbox startup failed")
    except Exception:
        parser.exit(2,"Native outbox service configuration or startup failed\n")


if __name__=="__main__":
    main()
