"""Signed n8n → approval-gated task submission for a fixed service principal."""
import asyncio
import hashlib
import hmac
import json
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .a2a_adapter import _unique
from .agent_registry import _capabilities
from .body_limit import BodyLimitMiddleware
from .context_store import AccessDenied, Conflict, NotFound, Principal, _identifier
from .task_store import TaskStore


def create_n8n_inbound_app(tasks, principal, *, project_id, agent_id, capabilities, signing_key):
    if not isinstance(tasks,TaskStore) or not isinstance(principal,Principal):
        raise TypeError('trusted task store and service principal required')
    if not isinstance(signing_key,bytes) or not 32 <= len(signing_key) <= 128:
        raise ValueError('private signing key must contain 32–128 bytes')
    _identifier(project_id,'project_id'); _identifier(agent_id,'agent_id'); capabilities = _capabilities(capabilities)
    app = FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    app.add_middleware(BodyLimitMiddleware,max_body_bytes=65536)

    @app.post('/n8n/events')
    async def inbound(request: Request):
        def response(status,content):
            return JSONResponse(content,status_code=status,headers={'Cache-Control':'no-store'})
        timestamps, signatures = request.headers.getlist('x-uaip-timestamp'),request.headers.getlist('x-uaip-signature')
        if len(timestamps)!=1 or len(signatures)!=1:
            return response(401,{'detail':'Invalid webhook authentication'})
        timestamp, signature = timestamps[0], signatures[0]
        if (len(timestamp)!=10 or not timestamp.isascii() or not timestamp.isdigit()
                or abs(time.time()-int(timestamp))>300 or len(signature)!=64
                or any(character not in "0123456789abcdef" for character in signature)):
            return response(401,{'detail':'Invalid webhook authentication'})
        raw = await request.body()
        expected = hmac.new(signing_key,timestamp.encode()+b'.'+raw,hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature,expected):
            return response(401,{'detail':'Invalid webhook authentication'})
        try:
            payload = json.loads(raw,object_pairs_hook=_unique)
            if not isinstance(payload,dict) or set(payload) != {'event_id','objective'}:
                raise ValueError('invalid webhook event')
            _identifier(payload['event_id'],'event_id')
            if len(payload['event_id'])>100:
                raise ValueError('event ID too long')
            task = await asyncio.to_thread(tasks.submit,principal,project_id,agent_id,payload['objective'],
                'n8n:'+payload['event_id'],capabilities,[])
            return response(202,{'task_id':task['envelope']['task_id'],'status':task['envelope']['status']})
        except (ValueError,UnicodeError):
            return response(422,{'detail':'Invalid webhook event'})
        except (AccessDenied,NotFound):
            return response(403,{'detail':'Webhook binding unavailable'})
        except Conflict:
            return response(409,{'detail':'Event ID already used for different content'})
    return app
