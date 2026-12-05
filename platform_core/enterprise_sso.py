"""Enterprise resource-server configuration; not an IdP or browser login flow."""
import argparse
from contextlib import closing
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import sqlite3
from urllib.parse import quote, urlsplit

from .context_store import ContextStore, _identifier
from .identity_cli import AdminError, _existing_private_path, _require_schema
from .identity_map import IdentityMap
from .token_verifier import IntrospectionConfig, TokenVerifier


class ConfigurationError(Exception):
    pass


def _pairs(pairs):
    result = {}
    for key,value in pairs:
        if key in result: raise ValueError('duplicate configuration field')
        result[key] = value
    return result


def _https(value, *, origin=False):
    if not isinstance(value,str) or not value or len(value)>2048 or any(ord(c)<33 or ord(c)>126 for c in value):
        raise ValueError('invalid HTTPS URL')
    parsed = urlsplit(value); port = parsed.port
    if (parsed.scheme!='https' or not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or '\\' in value or (port is not None and not 1<=port<=65535)
            or origin and parsed.path not in ('','/')):
        raise ValueError('invalid HTTPS URL')
    return parsed


@dataclass(frozen=True)
class EnterpriseSettings:
    database_path: Path
    resource_origin: str
    port: int
    enable_local_models: bool
    verifier_config: IntrospectionConfig = field(repr=False)
    deprovision_tenant: str | None = None
    deprovision_credential: str | None = field(default=None,repr=False)


def load_settings(path, *, environ=None):
    """Read a private operator file; secrets come from one explicit UAIP env name."""
    try:
        path = _existing_private_path(path)
        with open(path,'rb') as source:
            raw = source.read(65537)
        if len(raw)>65536: raise ValueError('configuration exceeds limit')
        value = json.loads(raw,object_pairs_hook=_pairs)
        required = {'database_path','resource_origin','issuer','audience','introspection_endpoint','client_id','client_secret_env'}
        if not isinstance(value,dict) or not required.issubset(value) or set(value)-required-{'port','enable_local_models','required_scope','deprovision_tenant','deprovision_secret_env','introspection_networks'}:
            raise ValueError('invalid configuration fields')
        if not isinstance(value['database_path'],str) or not Path(value['database_path']).is_absolute():
            raise ValueError('absolute database path required')
        database = _existing_private_path(value['database_path'])
        _https(value['resource_origin'],origin=True); _https(value['issuer']); _https(value['introspection_endpoint'])
        _identifier(value['issuer'],'issuer')
        reference = value['client_secret_env']
        if not isinstance(reference,str) or not re.fullmatch(r'UAIP_[A-Z][A-Z0-9_]{0,95}',reference):
            raise ValueError('explicit UAIP secret environment reference required')
        environment = os.environ if environ is None else environ
        secret = environment.get(reference)
        if not isinstance(secret,str) or not secret:
            raise ValueError('configured secret unavailable')
        port = value.get('port',8765); models = value.get('enable_local_models',False)
        if type(port) is not int or not 1<=port<=65535 or type(models) is not bool:
            raise ValueError('invalid server settings')
        if 'introspection_networks' in value and not isinstance(value['introspection_networks'],list):
            raise ValueError('introspection_networks must be a list')
        config = IntrospectionConfig(endpoint=value['introspection_endpoint'],client_id=value['client_id'],client_secret=secret,
            issuer=value['issuer'],audience=value['audience'],required_scope=value.get('required_scope','platform.access'),
            allowed_networks=tuple(value.get('introspection_networks',())))
        tenant=value.get('deprovision_tenant'); integration=None
        if ('deprovision_tenant' in value) != ('deprovision_secret_env' in value):
            raise ValueError('both lifecycle tenant and secret reference required')
        if 'deprovision_tenant' in value:
            _identifier(tenant,'deprovision_tenant')
            reference=value['deprovision_secret_env']
            if not isinstance(reference,str) or not re.fullmatch(r'UAIP_[A-Z][A-Z0-9_]{0,95}',reference):
                raise ValueError('invalid lifecycle secret reference')
            integration=environment.get(reference)
            if not isinstance(integration,str) or not re.fullmatch(r'[A-Za-z0-9._~+/-]{32,256}={0,2}',integration):
                raise ValueError('invalid lifecycle credential')
        return EnterpriseSettings(database,value['resource_origin'],port,models,config,tenant,integration)
    except (AdminError,ValueError,TypeError,KeyError,OSError,UnicodeError):
        raise ConfigurationError('Enterprise configuration is invalid or a required private secret/file is unavailable') from None


def validate_schema(settings):
    """Check existing schema without creating tables or opening a listener."""
    if not isinstance(settings,EnterpriseSettings):
        raise TypeError('explicit enterprise settings required')
    try:
        database = _existing_private_path(settings.database_path)
        with closing(sqlite3.connect('file:'+quote(str(database),safe='/')+'?mode=ro',uri=True)) as db:
            _require_schema(db,identity=True)
    except (AdminError,sqlite3.Error):
        raise ConfigurationError('Initialize the private database and identity mappings before serving') from None
    return database


def build_app(settings, *, transport=None, require_workloads=False):
    """No schema/bootstrap identities or network calls inferred from token claims."""
    database=validate_schema(settings)
    from .api import create_app
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    store = ContextStore(database); identities = IdentityMap(store)
    gateway = None
    if settings.enable_local_models:
        from .model_gateway import ModelGateway, ModelRegistry
        gateway = ModelGateway(ModelRegistry(store))
    workloads=None
    if type(require_workloads) is not bool: raise ValueError('explicit workload mode required')
    if require_workloads:
        from .workload_identity import WorkloadRegistry
        workloads=WorkloadRegistry(store)
    app = create_app(store,identities,TokenVerifier(settings.verifier_config,transport=transport),gateway=gateway,workloads=workloads)
    if settings.deprovision_tenant is not None:
        from .deprovisioning import Deprovisioner
        from .scim_deprovisioning import create_scim_deprovisioning_app
        lifecycle=Deprovisioner(identities,issuer=settings.verifier_config.issuer,tenant_id=settings.deprovision_tenant)
        app.mount('/identity-lifecycle',create_scim_deprovisioning_app(lifecycle,settings.deprovision_credential))
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=[urlsplit(settings.resource_origin).hostname,'127.0.0.1'])
    return app


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True)
    parser.add_argument('--check',action='store_true',help='Validate private settings/schema without listening or calling the IdP')
    args=parser.parse_args()
    try:
        settings=load_settings(args.config); validate_schema(settings)
    except ConfigurationError as exc:
        parser.exit(2,str(exc)+'\n')
    if args.check:
        print('Enterprise resource-server configuration and private schema validated; IdP connectivity not checked')
        return
    app=build_app(settings)
    import uvicorn
    uvicorn.run(app,host='127.0.0.1',port=settings.port,proxy_headers=False,access_log=False)


if __name__=='__main__':
    main()
