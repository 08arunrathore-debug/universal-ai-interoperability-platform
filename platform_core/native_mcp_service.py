"""Private supervised native MCP Streamable HTTP human and workload services.

Fixed native roles, exact resource audience, local pinned embedding model.
No arbitrary plugins, automatic deployment, model pulls or paid fallback.
"""
import argparse
import ssl

import uvicorn
from starlette.responses import JSONResponse

from .context_store import ContextStore
from .native_content_service import ServiceConfig, _load_config, _check_server_certificate, build_deployment
from .native_deployment import DeploymentError, guard_native_listener
from .native_workload_service import _registered_store, _ProbeIdentity
from .postgres_api import NativeHumanBindings
from .postgres_remote_mcp import create_native_remote_app
from .postgres_workload_api import NativeServiceBindings
from .semantic_memory import OllamaEmbedder
from .workload_identity import WorkloadRegistry
from .workload_server import VerifiedH11Protocol

_BASE=("context","document","knowledge","promotion","semantic","organization")


def load_config(path,*,worker):
    if type(worker) is not bool:
        raise ValueError("explicit listener kind required")
    return _load_config(path,workload=worker,mcp=True)


class _HealthHost:
    """Readiness must not create a host/origin exception to the MCP boundary."""
    def __init__(self,app,host):
        self.app,self.host=app,host.encode("ascii")

    async def __call__(self,scope,receive,send):
        if scope["type"]=="http" and scope["path"]=="/readyz":
            hosts=[v for k,v in scope.get("headers",[]) if k.lower()==b"host"]
            origins=[v for k,v in scope.get("headers",[]) if k.lower()==b"origin"]
            if hosts!=[self.host] or origins:
                return await JSONResponse({"detail":"Invalid probe target"},status_code=403,
                    headers={"Cache-Control":"no-store"})(scope,receive,send)
        return await self.app(scope,receive,send)


def prepare(config,*,worker):
    profiles=_BASE+ (("ingest",) if worker else ())
    if (type(worker) is not bool or type(config) is not ServiceConfig
            or (config.client_ca is not None)!=worker
            or type(config.bindings) is not (NativeServiceBindings if worker else NativeHumanBindings)
            or tuple(row[0] for row in config.roles)!=profiles
            or type(config.embedding) is not tuple or len(config.embedding)!=2):
        raise DeploymentError("fixed native MCP configuration required")
    host=f"127.0.0.1:{config.port}"
    resource="https://"+host+"/mcp"
    if config.verifier.config.audience!=resource or config.verifier.config.required_scope!="mcp":
        raise DeploymentError("exact native MCP audience and scope required")
    if worker and uvicorn.__version__!="0.55.0":
        raise DeploymentError("tested workload protocol version required")
    deployment=build_deployment(config)
    deployment.verify_runtime()
    _check_server_certificate(config)
    audit=_registered_store(config.audit_path) if worker else ContextStore(config.audit_path)
    registry=WorkloadRegistry(audit) if worker else None
    embedder=OllamaEmbedder(model=config.embedding[0],digest=config.embedding[1])
    db=deployment.runtime_database
    app=create_native_remote_app(db("context"),db("document"),db("knowledge"),db("promotion"),
        config.bindings,config.verifier,audit_store=audit,resource_url=resource,
        issuer_url=config.verifier.config.issuer,allowed_hosts=[host],allowed_origins=[],
        workloads=registry,semantic_database=db("semantic"),embedder=embedder,
        organization_database=db("organization"),ingestion_database=db("ingest") if worker else None)
    guard_native_listener(app,deployment,monitor_interval=config.monitor_interval)
    tls={}
    if worker:
        app.add_middleware(_ProbeIdentity,registry=registry,bindings=config.bindings)
        tls={"ssl_ca_certs":str(config.client_ca),"ssl_cert_reqs":ssl.CERT_REQUIRED}
    app.add_middleware(_HealthHost,host=host)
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
    parser=argparse.ArgumentParser(description="Private supervised native MCP")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--listener",required=True,choices=("human","worker"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        worker=args.listener=="worker"
        config=prepare(load_config(args.config,worker=worker),worker=worker)
        if args.command=="check":
            print("native MCP preflight passed",flush=True)
            return
        server=uvicorn.Server(config)
        server.run()
        if not server.started:
            raise DeploymentError("native MCP startup failed")
    except Exception:
        parser.exit(2,"Native MCP service configuration or startup failed\n")


if __name__=="__main__":
    main()
