"""Opt-in deployment preflight and fail-closed private HTTP startup gate.

Owner inspection is a separate operator action, never a listener dependency.
No migrations, role grants, credentials, service activation or public bind.
"""
import asyncio
import logging
import time
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
import re
import ipaddress
from types import MappingProxyType

from fastapi import FastAPI
from starlette.applications import Starlette
from starlette.responses import JSONResponse

from .postgres_persistence import PostgresDatabase, PersistenceError, SchemaMigrator
from .native_readiness_metrics import NativeReadinessMetrics
from .postgres_runtime_role import (
    ContextRuntimeRole, DocumentRuntimeRole, KnowledgeRuntimeRole,
    PromotionRuntimeRole, IngestionRuntimeRole, SemanticRuntimeRole,
    OrganizationRuntimeRole, TaskIntentRuntimeRole, RegistryRuntimeRole,
    ExecutionAdmissionRuntimeRole, ExecutionAttemptRuntimeRole,
    LocalDispatchRuntimeRole, OutboxRuntimeRole, CredentialActionRuntimeRole, ProjectAdminRuntimeRole, MembershipAdminRuntimeRole, ApplicationAdminRuntimeRole, IdentityAdminRuntimeRole, PolicyAdminRuntimeRole, PolicyExpansionRuntimeRole, DocumentGovernanceRuntimeRole, ManagementDashboardRuntimeRole,
)

_PROFILES=MappingProxyType({
    "context":ContextRuntimeRole,"document":DocumentRuntimeRole,
    "knowledge":KnowledgeRuntimeRole,"promotion":PromotionRuntimeRole,
    "ingest":IngestionRuntimeRole,"semantic":SemanticRuntimeRole,
    "organization":OrganizationRuntimeRole,"intent":TaskIntentRuntimeRole,
    "registry":RegistryRuntimeRole,"execution":ExecutionAdmissionRuntimeRole,
    "attempt":ExecutionAttemptRuntimeRole,"dispatch":LocalDispatchRuntimeRole,
    "outbox":OutboxRuntimeRole,"broker":CredentialActionRuntimeRole,"project-admin":ProjectAdminRuntimeRole,"membership-admin":MembershipAdminRuntimeRole,"application-admin":ApplicationAdminRuntimeRole,"identity-admin":IdentityAdminRuntimeRole,"policy-admin":PolicyAdminRuntimeRole,"policy-expansion":PolicyExpansionRuntimeRole,"document-governance":DocumentGovernanceRuntimeRole,"management-dashboard":ManagementDashboardRuntimeRole,
})


class DeploymentError(PersistenceError):
    pass


@dataclass(frozen=True)
class NativeEndpoint:
    host:str
    port:int=5432

    def __post_init__(self):
        if (not isinstance(self.host,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",self.host)
                or type(self.port) is not int or not 1<=self.port<=65535):
            raise ValueError("explicit single PostgreSQL TLS host and port required")

    def check(self,conn):
        # Verify both actual server TLS state and libpq client verification
        # mode. Endpoint/CA trust remains an operator responsibility.
        params=conn.info.get_parameters()
        if (conn.info.host!=self.host or str(conn.info.port)!=str(self.port)
                or params.get("sslmode")!="verify-full"
                or not params.get("sslrootcert")):
            raise DeploymentError("pinned verify-full PostgreSQL endpoint required")
        # Psycopg itself resolves hosts into hostaddr before connecting. The
        # effective connection parameters cannot distinguish that from an
        # operator-provided address. Do not confuse resolution with a bypass
        # of verify-full, which still verifies the configured host identity.
        address=params.get("hostaddr")
        if address:
            try:
                resolved=ipaddress.ip_address(address)
                peer=ipaddress.ip_address(conn.info.hostaddr)
                try:
                    literal=ipaddress.ip_address(self.host)
                except ValueError:
                    literal=None
                if resolved!=peer or (literal is not None and resolved!=literal):
                    raise ValueError("address mismatch")
            except (ValueError,TypeError,AttributeError):
                raise DeploymentError("PostgreSQL peer address mismatch") from None
        row=conn.execute("SELECT ssl,version FROM pg_catalog.pg_stat_ssl WHERE pid=pg_catalog.pg_backend_pid()").fetchone()
        if not row or row[0] is not True or row[1] not in ("TLSv1.2","TLSv1.3"):
            raise DeploymentError("verified PostgreSQL TLS session required")


class _VerifiedRuntimeDatabase(PostgresDatabase):
    """Use the reviewed endpoint on every actual application transaction."""
    def __init__(self,database,endpoint,schema_version=18,*,profile=None,recovery_activation=None,isolated_lease_digest=None,lease_execution_role=None):
        self.target=database.target
        self._base=database
        self._endpoint=endpoint
        self._schema_version=schema_version
        self._profile=profile
        self._recovery_activation=recovery_activation
        self._isolated_lease_digest=isolated_lease_digest
        self._lease_execution_role=lease_execution_role

    @contextmanager
    def transaction(self,*,read_only=False,migration=False):
        if migration is not False or (self._lease_execution_role is not None and read_only is not True):
            raise DeploymentError("runtime migration forbidden")
        with self._base.transaction(read_only=read_only) as conn:
            self._endpoint.check(conn)
            if conn.execute("SELECT session_user, current_user").fetchone()!=(self.target.role,self.target.role):
                raise DeploymentError("runtime session identity mismatch")
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_hold",)).fetchone()!=(None,):
                raise DeploymentError("offline recovery hold")
            if self._isolated_lease_digest is not None:
                # Verify the candidate on every real transaction, not only
                # the periodic probe. No schema/role mutation is allowed.
                from .postgres_supervisor_lease_profile import _check_lease_runtime_connection
                _check_lease_runtime_connection(conn,self.target.role,execution_role=self._lease_execution_role)
            if self._schema_version==19:
                if self._recovery_activation is not None:
                    from .postgres_v19_runtime_activation import verify_recovered_runtime
                    verify_recovered_runtime(conn,self._profile,self.target.role,self._recovery_activation)
                elif conn.execute("SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_fence",)).fetchone()!=(None,):
                    raise DeploymentError("v19 recovery activation not authorized")
                if conn.execute("SELECT pg_catalog.to_regclass(%s)",
                        ("uai_persistence.execution_token_usage",)).fetchone() in (None,(None,)):
                    raise DeploymentError("v19 usage ledger unavailable")
            yield conn


class NativeDeployment:
    """Fixed role inventory for one listener; no owner credentials retained."""
    def __init__(self,endpoint,databases,*,schema_version=18,recovery_activation=None,
                 isolated_lease_digest=None,isolated_lease=False):
        if (type(endpoint) is not NativeEndpoint or type(databases) is not dict or not databases
                or not set(databases)<=set(_PROFILES)
                or any(not isinstance(db,PostgresDatabase) for db in databases.values())
                or len({db.target.database for db in databases.values()})!=1
                or len({db.target.role for db in databases.values()})!=len(databases)):
            raise ValueError("distinct native runtime targets and explicit endpoint required")
        if type(schema_version) is not int or schema_version not in (18,19):
            raise ValueError("reviewed native schema version required")
        if recovery_activation is not None and (schema_version!=19 or not isinstance(recovery_activation,str)
                or not re.fullmatch(r"[a-f0-9]{64}",recovery_activation)):
            raise ValueError("explicit v19 activation digest required")
        if type(isolated_lease) is not bool:
            raise ValueError("explicit isolated lease consent required")
        if isolated_lease or isolated_lease_digest is not None:
            from .postgres_supervisor_lease_candidate import CANDIDATE
            if (isolated_lease is not True or isolated_lease_digest!=CANDIDATE.digest
                    or schema_version!=18 or recovery_activation is not None
                    or set(databases) not in ({"execution"},{"execution","outbox"})):
                raise ValueError("isolated lease listener requires exact candidate and dedicated v18 role inventory")
        self.isolated_lease_digest=isolated_lease_digest
        self.recovery_activation=recovery_activation
        self.endpoint=endpoint
        self.schema_version=schema_version
        self.databases=MappingProxyType({name:_VerifiedRuntimeDatabase(db,endpoint,schema_version,profile=name,recovery_activation=recovery_activation,
                                                                     isolated_lease_digest=isolated_lease_digest,
                                                                     lease_execution_role=(databases["execution"].target.role if isolated_lease and name=="outbox" else None))
                                         for name,db in databases.items()})

    def runtime_database(self,profile):
        """Pass this guarded target, not the raw factory, to the app builder."""
        if profile not in self.databases:
            raise ValueError("unconfigured runtime profile")
        return self.databases[profile]

    def verify_owner(self,owner):
        """Read-only offline preflight; run separately from the listener process."""
        targets=tuple(self.databases.values())
        if (not isinstance(owner,PostgresDatabase) or owner.target.database!=targets[0].target.database
                or owner.target.role in {db.target.role for db in targets}):
            raise ValueError("separate owner connection required")
        try:
            with owner.transaction(read_only=True) as conn:
                self.endpoint.check(conn)
                if conn.execute("SELECT session_user, current_user").fetchone()!=(owner.target.role,owner.target.role):
                    raise DeploymentError("owner session identity mismatch")
                if self.isolated_lease_digest is not None:
                    from .postgres_supervisor_lease_profile import verify_lease_owner_connection
                    verify_lease_owner_connection(conn,owner,self.databases["execution"].target.role,
                        outbox_role=self.databases["outbox"].target.role if "outbox" in self.databases else None)
                    return {"verified":True,"schema_version":18,"profiles":sorted(self.databases),
                            "candidate_digest":self.isolated_lease_digest,"activation_enabled":False}
                if self.schema_version==19:
                    from .postgres_v19_recovery_candidate import _verify_candidate_schema
                    _verify_candidate_schema(conn)
                    conn.execute("SET LOCAL row_security = off")
                elif SchemaMigrator._ledger(conn)!=18:
                    raise DeploymentError("reviewed migration ledger v18 required")
                if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_hold",)).fetchone()!=(None,):
                    raise DeploymentError("offline recovery hold")
                quarantined=conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                                         ("recovery.quarantined",)).fetchone()
                fence=conn.execute("SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_fence",)).fetchone()
                if not fence:
                    raise DeploymentError("recovery inventory unavailable")
                if self.schema_version==19 and (quarantined or fence[0] is not None):
                    if self.recovery_activation is None:
                        raise DeploymentError("v19 recovery activation not authorized")
                    from .postgres_v19_runtime_activation import verify_recovered_owner
                    verify_recovered_owner(conn,self.recovery_activation,
                        {name:db.target.role for name,db in self.databases.items()})
                elif self.recovery_activation is not None:
                    raise DeploymentError("recovered target required")
                for name,db in self.databases.items():
                    if self.schema_version==18 and (quarantined or fence[0] is not None):
                        from .postgres_recovery_release import _verify_release_gate
                        _verify_release_gate(conn,db.target.role)
                    profile=_PROFILES[name](owner,db.target.role)
                    if (profile._inspect(conn,version=19) if self.schema_version==19 else profile._inspect(conn)):
                        raise DeploymentError("runtime privileges incomplete")
            return {"verified":True,"schema_version":self.schema_version,"profiles":sorted(self.databases)}
        except PersistenceError:
            raise
        except Exception:
            raise DeploymentError("native owner preflight failed") from None

    def verify_runtime(self):
        """Fresh actual-role catalog and TLS checks, no migration owner needed."""
        if self.isolated_lease_digest is not None:
            from .postgres_supervisor_lease_profile import verify_lease_role, verify_lease_outbox_role
            execution=self.runtime_database("execution")
            verify_lease_role(execution)
            if "outbox" in self.databases:
                verify_lease_outbox_role(self.runtime_database("outbox"),execution_role=execution.target.role)
            return {"verified":True,"profiles":sorted(self.databases),"candidate_digest":self.isolated_lease_digest,
                    "activation_enabled":False}
        for name,db in self.databases.items():
            profile=_PROFILES[name](db,db.target.role,runtime_only=True)
            if self.schema_version==19:
                profile.verify_runtime(connection_check=self.endpoint.check,schema_version=19,
                    recovery_activation=self.recovery_activation,profile_name=name)
            else:
                profile.verify_runtime(connection_check=self.endpoint.check)
        return {"verified":True,"profiles":sorted(self.databases)}


_LOG=logging.getLogger("uaip.native.readiness")


def _close_readiness(state):
    if state["ready"]:
        state["ready"]=False
        service=state.get("workflow_service")
        if service is not None:
            service._request_stop()
        _LOG.warning("native readiness lost; controlled restart required")


def _fresh(state):
    service=state.get("workflow_service")
    if state["ready"] and service is not None and service.status()["state"] not in ("ready","running"):
        _close_readiness(state)
    if state["interval"] is not None and state["ready"]:
        if time.monotonic()-state["checked"]>state["interval"]+state["deadline"]:
            _close_readiness(state)
    return state["ready"]


async def _probe(state,deployment):
    """Bound every probe, including on-demand checks; record fixed outcomes."""
    try:
        await asyncio.wait_for(asyncio.to_thread(deployment.verify_runtime),timeout=state["deadline"])
        outcome="passed"
    except asyncio.CancelledError:
        _close_readiness(state)
        raise
    except asyncio.TimeoutError:
        outcome="timed_out"
    except Exception:
        outcome="failed"
    if outcome!="passed":
        _close_readiness(state)
    metrics=state.get("metrics")
    if metrics is not None:
        try:
            await asyncio.wait_for(asyncio.to_thread(metrics.record,outcome),timeout=state["deadline"])
        except asyncio.CancelledError:
            _close_readiness(state)
            raise
        except Exception:
            _close_readiness(state)
            raise DeploymentError("native metrics persistence unavailable") from None
    if outcome!="passed":
        raise DeploymentError("native readiness probe failed")


async def _monitor(state,deployment):
    """One bounded read-only probe at a time; failure never auto-reopens."""
    while _fresh(state):
        await asyncio.sleep(state["interval"])
        if not _fresh(state):
            return
        async with state["lock"]:
            try:
                await _probe(state,deployment)
            except Exception:
                _close_readiness(state)
                return
            if state["ready"]:
                state["checked"]=time.monotonic()


async def _run_supervision(state,service):
    try:
        await asyncio.to_thread(service._run)
    except Exception:
        # Do not place database errors or private claim metadata in logs.
        _LOG.warning("native supervision failed; operator inspection required")
    finally:
        _close_readiness(state)


class _ReadinessGate:
    def __init__(self,app,state,deployment):
        self.app,self.state,self.deployment=app,state,deployment

    async def __call__(self,scope,receive,send):
        if scope["type"]!="http":
            return await self.app(scope,receive,send)
        if scope["path"]=="/livez" and scope["method"]=="GET":
            return await JSONResponse({"status":"alive"},headers={"Cache-Control":"no-store"})(scope,receive,send)
        if (scope["path"]==self.state["status_path"] and scope["method"]=="GET"
                and self.state.get("workflow_service") is not None):
            return await JSONResponse(self.state["workflow_service"].status(),
                headers={"Cache-Control":"no-store"})(scope,receive,send)
        if (scope["path"]=="/ops/readiness-metrics" and scope["method"]=="GET"
                and self.state.get("metrics") is not None):
            try:
                report=await asyncio.wait_for(asyncio.to_thread(self.state["metrics"].snapshot),
                                              timeout=self.state["deadline"])
                response=JSONResponse(report,headers={"Cache-Control":"no-store"})
            except Exception:
                response=JSONResponse({"status":"unavailable"},status_code=503,
                                      headers={"Cache-Control":"no-store"})
            return await response(scope,receive,send)
        if scope["path"]=="/readyz" and scope["method"]=="GET":
            # Private health probe only; no database names, roles or errors.
            if _fresh(self.state) and self.state["interval"] is None:
                async with self.state["lock"]:
                    if self.state["ready"]:
                        try:
                            await _probe(self.state,self.deployment)
                        except Exception:
                            _close_readiness(self.state)
            ready=_fresh(self.state)
            response=JSONResponse({"status":"ready" if ready else "not-ready"},
                status_code=200 if ready else 503,headers={"Cache-Control":"no-store"})
            return await response(scope,receive,send)
        if not _fresh(self.state):
            return await JSONResponse({"detail":"Service not ready"},status_code=503,
                headers={"Cache-Control":"no-store"})(scope,receive,send)
        return await self.app(scope,receive,send)


def guard_native_listener(app,deployment,*,monitor_interval=None,probe_deadline=30,metrics=None,
                          _workflow_service=None,_lease_service=None):
    """Install before serving; operator must separately run owner preflight.

    Readiness failure latches the listener closed until controlled restart.
    Use Uvicorn lifespan=on, a private TLS listener and private probe access.
    This is not a continuous schema audit or a production activation grant.
    """
    if (type(app) not in (FastAPI,Starlette) or type(deployment) is not NativeDeployment
            or getattr(app.state,"native_deployment_guard",False)
            or (metrics is not None and type(metrics) is not NativeReadinessMetrics)):
        raise ValueError("one explicit native deployment guard required")
    if (monitor_interval is not None and (type(monitor_interval) is not int or not 1<=monitor_interval<=300)
            or type(probe_deadline) is not int or not 1<=probe_deadline<=60):
        raise ValueError("bounded readiness timing required")
    if _lease_service is not None:
        from .native_isolated_lease_service import NativeIsolatedLeaseService
        if (type(_lease_service) is not NativeIsolatedLeaseService
                or _workflow_service is not None or _lease_service.deployment is not deployment
                or deployment.isolated_lease_digest is None or monitor_interval is None
                or app.routes):
            raise ValueError("isolated claim-only listener with continuous monitoring required")
    elif deployment.isolated_lease_digest is not None:
        raise ValueError("isolated lease deployment requires its dedicated listener")
    if _workflow_service is not None:
        from .native_workflow_service import NativeWorkflowService
        if (type(_workflow_service) is not NativeWorkflowService
                or _workflow_service.deployment is not deployment or monitor_interval is None):
            raise ValueError("explicit continuously monitored workflow service required")
    status_path="/ops/lease-status" if _lease_service is not None else "/ops/workflow-status"
    if _lease_service is not None:
        _workflow_service=_lease_service
    state={"status_path":status_path,"ready":False,"lock":None,"interval":monitor_interval,
           "deadline":probe_deadline,"checked":0.0,"metrics":metrics,"workflow_service":_workflow_service}
    previous=app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application):
        state["ready"]=False
        state["lock"]=asyncio.Lock()
        try:
            await _probe(state,deployment)
        except Exception:
            raise DeploymentError("native startup preflight failed") from None
        async with previous(application) as value:
            if _workflow_service is not None:
                _workflow_service._begin()
            state["checked"]=time.monotonic()
            state["ready"]=True
            task=asyncio.create_task(_monitor(state,deployment)) if monitor_interval is not None else None
            supervision=(asyncio.create_task(_run_supervision(state,_workflow_service))
                         if _workflow_service is not None else None)
            try:
                yield value
            finally:
                state["ready"]=False
                if _workflow_service is not None:
                    _workflow_service._request_stop()
                if task is not None:
                    task.cancel()
                    try:
                        await task
                    except asyncio.CancelledError:
                        pass
                if supervision is not None:
                    # Do not cancel a thread that might have committed a claim.
                    # The host must allow bounded database calls to drain.
                    await asyncio.shield(supervision)

    app.router.lifespan_context=lifespan
    app.add_middleware(_ReadinessGate,state=state,deployment=deployment)
    app.state.native_deployment_guard=True
    return app
