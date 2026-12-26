"""A2A 0.3.0 non-streaming text-task JSON-RPC adapter.

A fixed operator-configured project/agent is exposed. Authentication and state
changes go through the existing resource API; this is never a trust bypass.
"""
import json
from urllib.parse import quote, urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .agent_registry import _capabilities
from .body_limit import BodyLimitMiddleware
from .context_store import _identifier


class _RPCError(Exception):
    def __init__(self, code, message):
        self.code, self.message = code, message


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON field')
        result[key] = value
    return result


def _task(record):
    envelope = record['envelope']
    state = {'approval':'input-required', 'queued':'submitted', 'running':'working',
             'cancelled':'canceled', 'completed':'completed', 'failed':'failed'}[envelope['status']]
    result = {'kind':'task', 'id':envelope['task_id'], 'contextId':envelope['trace_id'],
              'status':{'state':state, 'timestamp':record['updated_at']},
              'metadata':{'revision':record['revision'], 'approvalRequired':envelope['status'] == 'approval'}}
    if envelope['status'] == 'completed' and record['result']:
        result['artifacts'] = [{'artifactId':envelope['task_id'] + '-result',
                               'parts':[{'kind':'text','text':record['result']['text']}]}]
    return result


def _endpoint(project_id, agent_id, capabilities, public_url):
    _identifier(project_id, 'project_id'); _identifier(agent_id, 'agent_id')
    capabilities = _capabilities(capabilities)
    if not isinstance(public_url,str) or len(public_url)>2048 or any(ord(c)<33 or ord(c)>126 for c in public_url):
        raise ValueError('canonical ASCII endpoint URL required')
    try:
        parsed = urlsplit(public_url)
        port = parsed.port
    except ValueError:
        raise ValueError('invalid canonical endpoint URL') from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError('invalid canonical endpoint port')
    if (parsed.scheme not in ('https','http') or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path != '/a2a'
            or (parsed.scheme == 'http' and parsed.hostname not in ('127.0.0.1','::1'))):
        raise ValueError('canonical HTTPS /a2a URL or literal loopback test URL required')
    return capabilities


def create_a2a_app(resource_app, *, project_id, agent_id, capabilities, public_url):
    """Trusted operator configuration; mount separately at its canonical origin.

    The URL must end in /a2a. Loopback HTTP is accepted only for local tests.
    It is advertised, never fetched. Clients cannot choose an upstream URL.
    """
    capabilities = _endpoint(project_id, agent_id, capabilities, public_url)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodyLimitMiddleware, max_body_bytes=65536)
    prefix = '/v1/projects/' + quote(project_id, safe='') + '/tasks'
    headers = {'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'}

    @app.get('/.well-known/agent-card.json')
    async def card():
        return JSONResponse({'protocolVersion':'0.3.0', 'name':agent_id,
            'description':'Approval-gated local text tasks. Approve and run through the authenticated hub.',
            'url':public_url, 'preferredTransport':'JSONRPC', 'version':'1.0.0',
            'capabilities':{'streaming':False,'pushNotifications':False,'stateTransitionHistory':False},
            'defaultInputModes':['text/plain'], 'defaultOutputModes':['text/plain'],
            'securitySchemes':{'hubBearer':{'type':'http','scheme':'bearer'}}, 'security':[{'hubBearer':[]}],
            'skills':[{'id':capability,'name':capability,'description':'Local text task: ' + capability,
                       'tags':['local','approval-required']} for capability in capabilities]}, headers=headers)

    @app.post('/a2a')
    async def rpc(request: Request):
        identifier = None
        def error(code, message, *, status=200, extra_headers=None):
            return JSONResponse({'jsonrpc':'2.0','id':identifier,'error':{'code':code,'message':message}},
                                status_code=status, headers={**headers, **(extra_headers or {})})
        try:
            if request.headers.get('content-type','').split(';')[0].strip().lower() != 'application/json':
                return error(-32600, 'JSON content type required', status=415)
            try:
                value = json.loads(await request.body(), object_pairs_hook=_unique,
                                   parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (ValueError, UnicodeError):
                return error(-32700, 'Invalid JSON payload')
            if (not isinstance(value, dict) or set(value) != {'jsonrpc','id','method','params'}
                    or value['jsonrpc'] != '2.0' or type(value['id']) not in (str,int)
                    or isinstance(value['id'], str) and len(value['id']) > 128):
                return error(-32600, 'Invalid JSON-RPC request')
            identifier = value['id']; params = value['params']; method = value['method']
            if not isinstance(params, dict):
                raise _RPCError(-32602, 'Invalid method parameters')
            auth = request.headers.getlist('authorization')
            if len(auth) != 1:
                return error(-32000, 'Authentication required', status=401, extra_headers={'WWW-Authenticate':'Bearer'})
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=resource_app),
                                         base_url='http://127.0.0.1', timeout=10) as client:
                async def call(verb, path, body=None):
                    response = await client.request(verb, path, json=body, headers={'Authorization':auth[0]})
                    if response.status_code in (401,403):
                        return response
                    if response.status_code == 404:
                        raise _RPCError(-32001, 'Task or agent not found')
                    if response.status_code == 409:
                        raise _RPCError(-32002 if method == 'tasks/cancel' else -32602, 'Task state changed or cannot be canceled')
                    if response.status_code == 422:
                        raise _RPCError(-32602, 'Invalid method parameters')
                    if response.status_code >= 400:
                        raise _RPCError(-32603, 'Task service unavailable')
                    return response
                if method == 'message/send':
                    if set(params) != {'message'}:
                        raise _RPCError(-32004, 'Only new non-streaming text tasks are supported')
                    message = params['message']
                    if (not isinstance(message, dict) or set(message) != {'kind','role','messageId','parts'}
                            or message['kind'] != 'message' or message['role'] != 'user'
                            or not isinstance(message['parts'], list) or not 1 <= len(message['parts']) <= 32):
                        raise _RPCError(-32602, 'Invalid text message')
                    parts = message['parts']
                    if any(not isinstance(part, dict) or set(part) != {'kind','text'}
                           or part['kind'] != 'text' or not isinstance(part['text'], str) for part in parts):
                        raise _RPCError(-32005, 'Only text parts are supported')
                    response = await call('POST', prefix, {'agent_id':agent_id, 'objective':'\n\n'.join(p['text'] for p in parts),
                        'idempotency_key':message['messageId'], 'capabilities':capabilities, 'context_refs':[]})
                elif method in ('tasks/get','tasks/cancel'):
                    if set(params) != {'id'}:
                        raise _RPCError(-32602, 'Task ID required')
                    try:
                        _identifier(params['id'], 'task id')
                    except ValueError:
                        raise _RPCError(-32602, 'Invalid task ID') from None
                    path = prefix + '/' + quote(params['id'], safe='')
                    response = await call('GET', path)
                    if response.status_code == 200 and response.json()['envelope']['target_agent'] != agent_id:
                        raise _RPCError(-32001, 'Task not found')
                    if response.status_code == 200 and method == 'tasks/cancel':
                        response = await call('POST', path + '/cancel', {'expected_revision':response.json()['revision']})
                elif isinstance(method, str) and method.startswith('tasks/pushNotificationConfig/'):
                    raise _RPCError(-32003, 'Push notifications are not supported')
                else:
                    raise _RPCError(-32601, 'Method not found')
                if response.status_code in (401,403):
                    return error(-32000, 'Authentication or scope rejected', status=response.status_code,
                                 extra_headers={'WWW-Authenticate':response.headers.get('www-authenticate','Bearer')})
                return JSONResponse({'jsonrpc':'2.0','id':identifier,'result':_task(response.json())}, headers=headers)
        except _RPCError as exc:
            return error(exc.code, exc.message)
        except Exception:
            return error(-32603, 'Internal server error')
    return app
