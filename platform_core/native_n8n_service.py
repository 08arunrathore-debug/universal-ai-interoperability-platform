"""Supervised private n8n ingress with one intent runtime role and signing key."""
import argparse
import ssl

import uvicorn

from .native_content_service import ServiceConfig, _load_config, _check_server_certificate, build_deployment, _private, _read
from .native_deployment import DeploymentError, guard_native_listener
from .native_workload_service import _ProbeIdentity, _registered_store
from .postgres_n8n import create_postgres_n8n_app, _signing_key
from .postgres_workload_api import NativeServiceBindings
from .workload_identity import WorkloadRegistry
from .workload_server import VerifiedH11Protocol


def load_config(path):
    return _load_config(path, workload=True, n8n=True)


def prepare(config, *, project_id, agent_id, capabilities, signing_key,
            max_tokens=256, max_runtime_seconds=60):
    if (type(config) is not ServiceConfig or config.client_ca is None
            or type(config.bindings) is not NativeServiceBindings
            or len(config.roles) != 1 or config.roles[0][0] != "intent"
            or len(set(config.bindings._bindings.values())) != 1
            or config.require_project_claim_fence is not False):
        raise DeploymentError("fixed n8n workload configuration required")
    url = f"https://127.0.0.1:{config.port}/n8n/events"
    if config.verifier.config.audience != url or uvicorn.__version__ != "0.55.0":
        raise DeploymentError("exact n8n audience and tested workload protocol version required")
    signing_key = _signing_key(signing_key)
    deployment = build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit = _registered_store(config.audit_path)
    registry = WorkloadRegistry(audit)
    app = create_postgres_n8n_app(deployment.runtime_database("intent"), config.bindings,
        config.verifier, audit_store=audit, workloads=registry,
        service_principal=next(iter(config.bindings._bindings.values())),
        project_id=project_id, agent_id=agent_id, capabilities=capabilities, signing_key=signing_key,
        max_tokens=max_tokens, max_runtime_seconds=max_runtime_seconds)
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
    parser = argparse.ArgumentParser(description="Private native n8n ingress")
    parser.add_argument("command", choices=("check", "serve"))
    parser.add_argument("--config", required=True)
    parser.add_argument("--signing-key-file", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--agent", required=True)
    parser.add_argument("--capability", required=True, action="append")
    parser.add_argument("--max-tokens", type=int, default=256)
    parser.add_argument("--max-runtime-seconds", type=int, default=60)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        key_path = _private(args.signing_key_file)
        if key_path in {_private(args.config), config.db_ca, config.certificate, config.key,
                        config.audit_path, config.client_ca, *(row[2] for row in config.roles)}:
            raise DeploymentError("distinct private signing key file required")
        server_config = prepare(config, project_id=args.project, agent_id=args.agent,
            capabilities=args.capability, signing_key=_read(key_path, 128),
            max_tokens=args.max_tokens, max_runtime_seconds=args.max_runtime_seconds)
        if args.command == "check":
            print("native n8n preflight passed", flush=True)
            return
        server = uvicorn.Server(server_config)
        server.run()
        if not server.started:
            raise DeploymentError("native n8n startup failed")
    except Exception:
        parser.exit(2, "Native n8n configuration or startup failed\n")


if __name__ == "__main__":
    main()
