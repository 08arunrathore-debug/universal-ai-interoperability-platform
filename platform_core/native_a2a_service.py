"""Supervised private mTLS A2A listener with only intent/attempt runtime roles."""
import argparse
import ssl

import uvicorn

from .native_content_service import ServiceConfig, _load_config, _check_server_certificate, build_deployment
from .native_deployment import DeploymentError, guard_native_listener
from .native_workload_service import _ProbeIdentity, _registered_store
from .postgres_a2a import create_postgres_a2a_app
from .postgres_workload_api import NativeServiceBindings
from .workload_identity import WorkloadRegistry
from .workload_server import VerifiedH11Protocol


def load_config(path):
    return _load_config(path, workload=True, a2a=True)


def prepare(config, *, project_id, agent_id, capabilities, max_tokens=256, max_runtime_seconds=60):
    if (type(config) is not ServiceConfig or config.client_ca is None
            or type(config.bindings) is not NativeServiceBindings
            or len(config.roles) != 2 or {row[0] for row in config.roles} != {"intent", "attempt"}
            or config.require_project_claim_fence is not False):
        raise DeploymentError("fixed A2A workload configuration required")
    url = f"https://127.0.0.1:{config.port}/a2a"
    if config.verifier.config.audience != url or uvicorn.__version__ != "0.55.0":
        raise DeploymentError("exact A2A audience and tested workload protocol version required")
    deployment = build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit = _registered_store(config.audit_path)
    registry = WorkloadRegistry(audit)
    app = create_postgres_a2a_app(deployment.runtime_database("intent"),
        deployment.runtime_database("attempt"), config.bindings, config.verifier,
        audit_store=audit, workloads=registry, project_id=project_id, agent_id=agent_id,
        capabilities=capabilities, public_url=url, max_tokens=max_tokens,
        max_runtime_seconds=max_runtime_seconds)
    guard_native_listener(app, deployment, monitor_interval=config.monitor_interval)
    app.add_middleware(_ProbeIdentity, registry=registry, bindings=config.bindings)
    server = uvicorn.Config(app, host="127.0.0.1", port=config.port, http=VerifiedH11Protocol,
        lifespan="on", workers=1, proxy_headers=False, access_log=False, log_level="warning",
        ssl_certfile=str(config.certificate), ssl_keyfile=str(config.key), ssl_keyfile_password="",
        ssl_ca_certs=str(config.client_ca), ssl_cert_reqs=ssl.CERT_REQUIRED,
        timeout_keep_alive=5, timeout_graceful_shutdown=20, limit_concurrency=64)
    server.load()
    server.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
    server.ssl.verify_flags |= ssl.VERIFY_X509_STRICT
    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description="Private native A2A service")
    parser.add_argument("command", choices=("check", "serve"))
    parser.add_argument("--config", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--capability", required=True, action="append")
    parser.add_argument("--max-tokens", type=int, default=256)
    parser.add_argument("--max-runtime-seconds", type=int, default=60)
    args = parser.parse_args(argv)
    try:
        server_config = prepare(load_config(args.config), project_id=args.project,
            agent_id=args.agent, capabilities=args.capability, max_tokens=args.max_tokens,
            max_runtime_seconds=args.max_runtime_seconds)
        if args.command == "check":
            print("native A2A preflight passed", flush=True)
            return
        server = uvicorn.Server(server_config)
        server.run()
        if not server.started:
            raise DeploymentError("native A2A startup failed")
    except Exception:
        parser.exit(2, "Native A2A configuration or startup failed\n")


if __name__ == "__main__":
    main()
