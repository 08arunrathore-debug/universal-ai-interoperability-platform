"""Dedicated native workload knowledge listener, requiring TLS peer and OAuth.

Only use with the trusted VerifiedH11Protocol adapter and TLS 1.3
configuration in workload_server. Arbitrary forwarded headers are not peer
metadata. No automatic credentials, schema changes, or public listener.
"""
from .context_store import ContextStore
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_persistence import PostgresDatabase
from .postgres_knowledge_api import register_native_knowledge_routes
from .token_verifier import TokenVerifier
from .workload_identity import WorkloadRegistry


class NativeServiceBindings(NativeHumanBindings):
    """Exact, separately approved OAuth subject mappings for service identities."""


class _ServiceDatabase(_HumanDatabase):
    _subject_type="service"


def create_postgres_workload_app(knowledge_database,promotion_database,bindings,verifier,*,
                                  audit_store,workloads,ingestion_database=None,semantic_database=None,embedder=None,organization_database=None):
    """Build only the workload knowledge routes, not human or execution routes.

    The certificate registry and HTTP security events use an explicitly
    supplied protected local metadata store. Native data and authorization
    remain in PostgreSQL. The operator verifies exact runtime role grants,
    endpoint identity, certificate enrollment and OAuth subject bindings.
    """
    if (not isinstance(knowledge_database,PostgresDatabase)
            or not isinstance(promotion_database,PostgresDatabase)
            or knowledge_database.target.database!=promotion_database.target.database
            or knowledge_database.target.role==promotion_database.target.role
            or type(bindings) is not NativeServiceBindings
            or not isinstance(verifier,TokenVerifier)
            or not isinstance(audit_store,ContextStore)
            or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store):
        raise ValueError("explicit native workload role targets, verifier and shared security metadata store required")
    if ingestion_database is not None:
        if (not isinstance(ingestion_database,PostgresDatabase)
                or ingestion_database.target.database!=knowledge_database.target.database
                or ingestion_database.target.role in (knowledge_database.target.role,promotion_database.target.role)):
            raise ValueError("distinct native ingestion role required")
    from .postgres_semantic_api import semantic_configuration, register_semantic_routes
    targets=(knowledge_database,promotion_database)
    if ingestion_database is not None:
        targets+= (ingestion_database,)
    semantic_factory=semantic_configuration(semantic_database,embedder,targets)
    from .postgres_organization_api import validate_organization_target, register_organization_routes
    org_targets=targets+((semantic_database,) if semantic_database is not None else ())
    validate_organization_target(organization_database,org_targets)
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,
                                               database_type=_ServiceDatabase,workloads=workloads)
    register_native_knowledge_routes(app,principal_for,invoke,knowledge_database,promotion_database,service=True,
                                     ingestion_database=ingestion_database)
    from .postgres_discovery_api import register_discovery_routes
    register_discovery_routes(app,principal_for,invoke,knowledge_database,
                              application_database=knowledge_database,service=True)
    if semantic_factory is not None:
        register_semantic_routes(app,principal_for,invoke,semantic_database,semantic_factory)
    if organization_database is not None:
        register_organization_routes(app,principal_for,invoke,organization_database)
    return app
