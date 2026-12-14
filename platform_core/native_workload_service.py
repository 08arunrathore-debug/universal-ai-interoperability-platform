"""Private supervised native workload knowledge and ingestion listener.

No owner credentials, enrollment, arbitrary plugin imports or external actions.
"""
import argparse
import asyncio
from contextlib import closing
import sqlite3
import ssl
from urllib.parse import quote

import uvicorn
from starlette.responses import JSONResponse

from .context_store import AccessDenied, ContextStore
from .native_content_service import ServiceConfig, _load_config, _check_server_certificate, build_deployment
from .native_deployment import DeploymentError, guard_native_listener
from .postgres_workload_api import NativeServiceBindings, create_postgres_workload_app
from .workload_identity import WorkloadRegistry
from .workload_server import VerifiedH11Protocol


def load_config(path):
    return _load_config(path,workload=True)


def _registered_store(path):
    # Do not initialize a missing registry or silently accept an empty
    # enrollment. Certificate administration is a separate operator action.
    with closing(sqlite3.connect("file:"+quote(str(path),safe="/")+"?mode=ro",uri=True,timeout=5)) as conn:
        columns={row[1] for row in conn.execute("PRAGMA table_info(workload_certificates)")}
        if columns!={"fingerprint","uri","tenant_id","user_id","enabled"}:
            raise DeploymentError("preprovisioned workload registry required")
        if conn.execute("SELECT 1 FROM workload_certificates LIMIT 1").fetchone() is None:
            raise DeploymentError("preprovisioned workload enrollment required")
    return ContextStore(path)


class _ProbeIdentity:
    """Readiness is certificate-authenticated, never a header or bearer bypass."""
    def __init__(self,app,registry,bindings):
        self.app,self.registry=app,registry
        self.allowed=frozenset(bindings._bindings.values())

    async def __call__(self,scope,receive,send):
        if scope["type"]=="http" and scope["path"]=="/readyz":
            try:
                principal=await asyncio.to_thread(self.registry.resolve,scope.get("uaip.verified_peer"))
                if principal not in self.allowed:
                    raise AccessDenied("unmapped probe")
            except AccessDenied:
                return await JSONResponse({"detail":"Workload authentication required"},status_code=401,
                    headers={"Cache-Control":"no-store"})(scope,receive,send)
            except (sqlite3.Error,OSError):
                return await JSONResponse({"detail":"Workload authentication unavailable"},status_code=503,
                    headers={"Cache-Control":"no-store"})(scope,receive,send)
        return await self.app(scope,receive,send)


def prepare(config):
    if (type(config) is not ServiceConfig or config.client_ca is None
            or type(config.bindings) is not NativeServiceBindings
            or {item[0] for item in config.roles}!={"knowledge","promotion","ingest"}):
        raise DeploymentError("fixed workload configuration required")
    if uvicorn.__version__!="0.55.0":
        raise DeploymentError("tested workload protocol version required")
    deployment=build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit=_registered_store(config.audit_path)
    registry=WorkloadRegistry(audit)
    app=create_postgres_workload_app(deployment.runtime_database("knowledge"),
        deployment.runtime_database("promotion"),config.bindings,config.verifier,
        audit_store=audit,workloads=registry,ingestion_database=deployment.runtime_database("ingest"))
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
    parser=argparse.ArgumentParser(description="Private native workload service")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=prepare(load_config(args.config))
        if args.command=="check":
            print("native workload preflight passed",flush=True)
            return
        server=uvicorn.Server(config)
        server.run()
        if not server.started:
            raise DeploymentError("native workload startup failed")
    except Exception:
        parser.exit(2,"Native workload service configuration or startup failed\n")


if __name__=="__main__":
    main()
