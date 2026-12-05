"""Trusted project-bound connector handlers; no credential or URL from a job."""
from .telemetry import observed, trace_headers

import json
import asyncio
import re
from urllib.parse import urlsplit

import httpx

from .context_store import _identifier, _text
from .egress import EgressTransport, networks


class ConnectorUnavailable(Exception):
    pass


@observed('connector.request')
async def _request(method, url, *, headers, payload=None, transport=None, allowed_networks=()):
    # No inherited proxies, redirects or automatic retries. A lost response may
    # represent a committed side effect; ApprovedActions retains unknown state.
    try:
        async with asyncio.timeout(20), httpx.AsyncClient(transport=transport or EgressTransport(url, allowed_networks=allowed_networks, allow_loopback_http=True), trust_env=False, follow_redirects=False, timeout=15) as client:
            async with client.stream(method,url,headers={**headers,**trace_headers(),'Accept-Encoding':'identity'},json=payload) as response:
                if response.headers.get('content-encoding','identity').lower() != 'identity':
                    raise ConnectorUnavailable('encoded connector response rejected')
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > 1048576:
                        raise ConnectorUnavailable('connector response exceeded limit')
                if not 200 <= response.status_code < 300:
                    raise ConnectorUnavailable('connector request rejected')
                result = json.loads(data)
                if not isinstance(result,dict):
                    raise ConnectorUnavailable('invalid connector response')
                return result
    except (httpx.HTTPError, ValueError, UnicodeError, TimeoutError):
        raise ConnectorUnavailable('connector request failed') from None


def _secret(value):
    if not isinstance(value,str) or not 16 <= len(value) <= 8192 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError('explicit connector credential required')
    return value


class GitHubConnector:
    """Create approved issues or draft PRs in one operator-selected repository."""
    def __init__(self, repository, token, *, transport=None):
        if not isinstance(repository,str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository):
            raise ValueError('owner/repository required')
        self.repository, self._token, self._transport = repository, _secret(token), transport

    @staticmethod
    def validate(payload):
        if not isinstance(payload,dict) or payload.get('operation') not in ('create_issue','create_draft_pr'):
            raise ValueError('unsupported GitHub action')
        expected = {'operation','title','body'}
        if payload['operation']=='create_draft_pr':
            expected |= {'head','base'}
        if set(payload) != expected:
            raise ValueError('unexpected GitHub fields')
        _text(payload['title'],'title',256)
        if not isinstance(payload['body'],str) or len(payload['body'].encode()) > 65536:
            raise ValueError('invalid issue/PR body')
        if payload['operation']=='create_draft_pr':
            for key in ('head','base'):
                _identifier(payload[key],key)
                if payload[key].startswith('-') or any(c.isspace() for c in payload[key]):
                    raise ValueError('invalid branch')

    async def execute(self,payload):
        self.validate(payload)
        pull = payload['operation']=='create_draft_pr'
        body = {key:payload[key] for key in ('title','body')}
        if pull: body.update(head=payload['head'],base=payload['base'],draft=True,maintainer_can_modify=False)
        result = await _request('POST','https://api.github.com/repos/'+self.repository+('/pulls' if pull else '/issues'),
            headers={'Authorization':'Bearer '+self._token,'Accept':'application/vnd.github+json',
                     'X-GitHub-Api-Version':'2026-03-10'}, payload=body, transport=self._transport)
        number = result.get('number')
        if type(number) is not int or number < 1:
            raise ConnectorUnavailable('invalid GitHub response')
        # Derive a stable URL; never trust a provider-supplied callback URL.
        return {'repository':self.repository,'number':number,'operation':payload['operation'],
                'url':'https://github.com/'+self.repository+('/pull/' if pull else '/issues/')+str(number),
                'trust_level':'untrusted'}


class N8nConnector:
    """POST an approved event to one configured authenticated n8n webhook."""
    def __init__(self, webhook_url, token, *, transport=None, allowed_networks=()):
        parsed = urlsplit(webhook_url)
        if (parsed.scheme not in ('https','http') or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment or not parsed.path.startswith('/webhook/')
                or (parsed.scheme=='http' and parsed.hostname not in ('127.0.0.1','::1'))):
            raise ValueError('fixed HTTPS production webhook URL or literal loopback required')
        self._url, self._token, self._transport = webhook_url, _secret(token), transport
        self._networks = tuple(str(value) for value in networks(allowed_networks))

    @staticmethod
    def validate(payload):
        if not isinstance(payload,dict) or set(payload) != {'event_id','data'}:
            raise ValueError('event_id and data required')
        _identifier(payload['event_id'],'event_id')
        if not isinstance(payload['data'],dict) or len(json.dumps(payload['data'],allow_nan=False).encode()) > 65536:
            raise ValueError('invalid workflow data')

    async def execute(self,payload):
        self.validate(payload)
        result = await _request('POST',self._url,headers={'Authorization':'Bearer '+self._token,
            'Idempotency-Key':payload['event_id']},payload=payload,transport=self._transport,allowed_networks=self._networks)
        # The workflow must explicitly acknowledge its own durable acceptance.
        if result.get('accepted') is not True or result.get('event_id') != payload['event_id']:
            raise ConnectorUnavailable('workflow did not acknowledge the event')
        return {'accepted':True,'event_id':payload['event_id'],'trust_level':'untrusted'}
