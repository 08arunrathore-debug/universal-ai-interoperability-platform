"""Private native management dashboard. All configured identities are explicit administrator grants."""
import argparse
import ssl

import uvicorn

from .context_store import ContextStore
from .native_content_service import ServiceConfig, _load_config, _check_server_certificate, build_deployment
from .native_monitor_snapshot import MonitorSnapshot
from .native_deployment import DeploymentError, guard_native_listener
from .postgres_api import NativeHumanBindings
from .postgres_management_dashboard import create_postgres_management_dashboard_app


def load_config(path):
    return _load_config(path,workload=False,management_dashboard=True)


def prepare(config):
    """Construct the dedicated human-only administration listener."""
    if (type(config) is not ServiceConfig or config.client_ca is not None
            or type(config.bindings) is not NativeHumanBindings
            or config.embedding is not None or tuple(item[0] for item in config.roles)!=("management-dashboard",)):
        raise DeploymentError("fixed human management dashboard configuration required")
    deployment=build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit=ContextStore(config.audit_path)
    app=create_postgres_management_dashboard_app(deployment.runtime_database("management-dashboard"),
        config.bindings,config.verifier,audit_store=audit,administrators=frozenset(config.bindings._bindings.values()),port=config.port,
        monitor_snapshot=MonitorSnapshot(config.monitor_snapshot) if config.monitor_snapshot is not None else None,
        monitor_operators=config.monitor_operators)
    guard_native_listener(app,deployment,monitor_interval=config.monitor_interval)
    server=uvicorn.Config(app,host="127.0.0.1",port=config.port,http="h11",lifespan="on",
        proxy_headers=False,access_log=False,log_level="warning",workers=1,
        ssl_certfile=str(config.certificate),ssl_keyfile=str(config.key),ssl_keyfile_password="",
        timeout_keep_alive=5,timeout_graceful_shutdown=20,limit_concurrency=64)
    server.load()
    server.ssl.minimum_version=ssl.TLSVersion.TLSv1_3
    return server


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private native human management dashboard service")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=prepare(load_config(args.config))
        if args.command=="check":
            print("native management dashboard preflight passed",flush=True)
            return
        server=uvicorn.Server(config)
        server.run()
        if not server.started:
            raise DeploymentError("native management dashboard startup failed")
    except Exception:
        parser.exit(2,"Native management dashboard service configuration or startup failed\n")


if __name__=="__main__":
    main()

