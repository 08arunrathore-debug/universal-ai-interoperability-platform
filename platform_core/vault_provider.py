"""Bounded read-only Vault KV v2 token provider; no plaintext credential storage."""
from .telemetry import observed, trace_headers

import asyncio
import json
import re

import httpx

from .credential_broker import CredentialMaterial,CredentialUnavailable
from .enterprise_sso import _https,_pairs
from .egress import EgressTransport, networks


def _segment(value):
    if not isinstance(value,str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',value) or value in ('.','..'):
        raise ValueError('invalid Vault path segment')
    return value


class VaultKVProvider:
    def __init__(self,origin,mount,token=None,*,prefix='uaip',transport=None,allowed_networks=(),session=None,ssl_context=None):
        _https(origin,origin=True); _segment(mount)
        if not isinstance(prefix,str) or not prefix: raise ValueError('fixed Vault prefix required')
        for segment in prefix.split('/'): _segment(segment)
        self._origin,self._mount,self._prefix=origin.rstrip('/'),mount,prefix+'/'
        self._transport=transport; self._generation=0
        self._networks=tuple(str(value) for value in networks(allowed_networks))
        self._session,self._ssl_context=session,ssl_context
        if session is not None:
            from .vault_session import VaultAppRoleSession
            if not isinstance(session,VaultAppRoleSession) or session.origin!=self._origin or token is not None:
                raise ValueError('matching-origin AppRole session or static token required')
            self._token=None
        else: self.replace_token(token)

    def replace_token(self,token):
        """Trusted operator token reload; no token value is returned or persisted."""
        if self._session is not None: raise ValueError('rotate AppRole credentials through the session')
        if not isinstance(token,str) or not 16<=len(token)<=8192 or any(ord(c)<33 or ord(c)>126 for c in token):
            raise ValueError('explicit private Vault token required')
        self._token=token; self._generation+=1

    def validate_reference(self,reference):
        if not isinstance(reference,str) or not reference.startswith(self._prefix):
            raise ValueError('credential reference outside configured Vault prefix')
        for segment in reference.split('/'): _segment(segment)

    @observed('vault.read')
    async def read(self,reference):
        if not isinstance(reference,str) or not reference.startswith(self._prefix):
            raise CredentialUnavailable('credential reference outside configured Vault prefix')
        try:
            self.validate_reference(reference)
            generation=self._generation
            grant=await self._session.acquire() if self._session is not None else None
            token=grant.token if grant is not None else self._token
            url=self._origin+'/v1/'+self._mount+'/data/'+reference
            async with asyncio.timeout(5), httpx.AsyncClient(transport=self._transport or EgressTransport(url,allowed_networks=self._networks,ssl_context=self._ssl_context),trust_env=False,follow_redirects=False,timeout=5) as client:
                async with client.stream('GET',url,
                                         headers={**trace_headers(),'X-Vault-Token':token,'Accept-Encoding':'identity'}) as response:
                    if response.headers.get('content-encoding','identity').lower()!='identity':
                        raise CredentialUnavailable('encoded Vault response rejected')
                    raw=bytearray()
                    async for chunk in response.aiter_bytes():
                        raw.extend(chunk)
                        if len(raw)>65536: raise CredentialUnavailable('Vault response exceeds limit')
                    if response.status_code!=200: raise CredentialUnavailable('Vault secret unavailable')
                    value=json.loads(raw,object_pairs_hook=_pairs)
            if self._session is not None and not self._session.valid(grant):
                raise CredentialUnavailable('Vault authorization expired or rotated during read')
            if generation!=self._generation: raise CredentialUnavailable('Vault authorization rotated during read')
            data=value['data']; metadata=data['metadata']
            if metadata.get('destroyed') is not False or metadata.get('deletion_time') not in ('',None):
                raise CredentialUnavailable('Vault secret version is unavailable')
            return CredentialMaterial(data['data']['token'],metadata['version'])
        except (httpx.HTTPError,ValueError,TypeError,KeyError,TimeoutError,UnicodeError):
            raise CredentialUnavailable('Vault secret unavailable') from None
