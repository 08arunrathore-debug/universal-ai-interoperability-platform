"""Restricted SCIM 2.0 profile: read known users and replace active with false.

This is not a full SCIM provisioning implementation. One integration credential
is explicitly bound to one issuer/tenant; no user identity comes from the body.
"""
import asyncio
import hmac
import json
import re
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .body_limit import BodyLimitMiddleware
from .context_store import Conflict, NotFound
from .deprovisioning import Deprovisioner
from .enterprise_sso import _pairs

_USER='urn:ietf:params:scim:schemas:core:2.0:User'
_PATCH='urn:ietf:params:scim:api:messages:2.0:PatchOp'
_ERROR='urn:ietf:params:scim:api:messages:2.0:Error'


def create_scim_deprovisioning_app(deprovisioner,credential):
    if not isinstance(deprovisioner,Deprovisioner): raise TypeError('fixed deprovisioning binding required')
    if not isinstance(credential,str) or not re.fullmatch(r'[A-Za-z0-9._~+/-]{32,256}={0,2}',credential):
        raise ValueError('explicit private integration credential required')
    app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    app.add_middleware(BodyLimitMiddleware,max_body_bytes=16384)
    def error(status,message):
        return JSONResponse({'schemas':[_ERROR],'status':str(status),'detail':message},status_code=status,
            media_type='application/scim+json',headers={'Cache-Control':'no-store',**({'WWW-Authenticate':'Bearer'} if status==401 else {})})
    def authenticated(request):
        values=request.headers.getlist('authorization')
        if len(values)!=1 or not values[0].isascii() or not values[0].startswith('Bearer '): return False
        return hmac.compare_digest(values[0][7:],credential)
    def user_response(value):
        return JSONResponse({'schemas':[_USER],**value,'meta':{'resourceType':'User'}},
                            media_type='application/scim+json',headers={'Cache-Control':'no-store'})

    @app.get('/scim/v2/Users/{subject}')
    async def get_user(subject: str,request: Request):
        if not authenticated(request): return error(401,'Integration authentication required')
        try: return user_response(await asyncio.to_thread(deprovisioner.get,subject))
        except (NotFound,ValueError): return error(404,'User not found')

    @app.patch('/scim/v2/Users/{subject}')
    async def disable_user(subject: str,request: Request):
        if not authenticated(request): return error(401,'Integration authentication required')
        if request.headers.get('content-type','').split(';')[0].strip().lower() not in ('application/scim+json','application/json'):
            return error(415,'SCIM JSON content type required')
        try:
            payload=json.loads(await request.body(),object_pairs_hook=_pairs)
            if (not isinstance(payload,dict) or set(payload)!={'schemas','Operations'} or payload['schemas']!=[_PATCH]
                    or not isinstance(payload['Operations'],list) or len(payload['Operations'])!=1):
                raise ValueError('unsupported patch')
            operation=payload['Operations'][0]
            if not isinstance(operation,dict) or not isinstance(operation.get('op'),str) or operation['op'].lower()!='replace':
                raise ValueError('unsupported operation')
            path=operation.get('path')
            if path is None:
                valid=set(operation)=={'op','value'} and operation['value']=={'active':False} and type(operation['value'].get('active')) is bool
            else:
                valid=(set(operation)=={'op','path','value'} and isinstance(path,str) and path.lower()=='active' and operation['value'] is False)
            if not valid: raise ValueError('only active=false supported')
            event_ids=request.headers.getlist('x-request-id')
            if len(event_ids)>1: raise ValueError('ambiguous event ID')
            await asyncio.to_thread(deprovisioner.disable,subject,event_id=event_ids[0] if event_ids else str(uuid4()))
            return user_response(await asyncio.to_thread(deprovisioner.get,subject))
        except (ValueError,UnicodeError,TypeError): return error(400,'Only a single replace active=false operation is supported')
        except NotFound: return error(404,'User not found')
        except Conflict: return error(409,'Lifecycle event ID already used')
    return app
