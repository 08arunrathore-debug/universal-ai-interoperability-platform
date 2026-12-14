"""Private native application administration. All configured identities are explicit administrator grants."""
import argparse
import ssl

import uvicorn

from .context_store import ContextStore
from .native_content_service import ServiceConfig, _load_config, _check_server_certificate, build_deployment
from .native_deployment import DeploymentError, guard_native_listener
from .postgres_api import NativeHumanBindings
from .postgres_application_admin import create_postgres_application_admin_app


def load_config(path):
    return _load_config(path,workload=False,application_admin=True)


def prepare(config):
    """Construct the dedicated human-only administration listener."""
    if (type(config) is not ServiceConfig or config.client_ca is not None
            or type(config.bindings) is not NativeHumanBindings
            or config.embedding is not None or tuple(item[0] for item in config.roles)!=("application-admin",)):
        raise DeploymentError("fixed human application administration configuration required")
    deployment=build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit=ContextStore(config.audit_path)
    app=create_postgres_application_admin_app(deployment.runtime_database("application-admin"),
        config.bindings,config.verifier,audit_store=audit,administrators=frozenset(config.bindings._bindings.values()),browser_port=config.port)
    guard_native_listener(app,deployment,monitor_interval=config.monitor_interval)
    server=uvicorn.Config(app,host="127.0.0.1",port=config.port,http="h11",lifespan="on",
        proxy_headers=False,access_log=False,log_level="warning",workers=1,
        ssl_certfile=str(config.certificate),ssl_keyfile=str(config.key),ssl_keyfile_password="",
        timeout_keep_alive=5,timeout_graceful_shutdown=20,limit_concurrency=64)
    server.load()
    server.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
    return server


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private native human application administration service")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=prepare(load_config(args.config))
        if args.command=="check":
            print("native application administration preflight passed",flush=True)
            return
        server=uvicorn.Server(config)
        server.run()
        if not server.started:
            raise DeploymentError("native application administration startup failed")
    except Exception:
        parser.exit(2,"Native application administration service configuration or startup failed\n")


if __name__=="__main__":
    main()
