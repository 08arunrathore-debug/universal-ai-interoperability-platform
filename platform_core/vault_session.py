"""Lazy AppRole login/renewal for an explicitly configured Vault origin."""
import asyncio
from dataclasses import dataclass,field
import json
import re
import time

import httpx

from .credential_broker import CredentialUnavailable
from .egress import EgressTransport,networks
from .enterprise_sso import _https,_pairs


def _private(value):
    if not isinstance(value,str) or not 16<=len(value)<=8192 or any(ord(c)<33 or ord(c)>126 for c in value):
        raise ValueError('explicit private AppRole credential required')
    return value


@dataclass(frozen=True)
class VaultAuthorization:
    token: str=field(repr=False)
    expires_at: float
    generation: int
    renewable: bool


class VaultAppRoleSession:
    def __init__(self,origin,role_id,secret_id,*,mount='approle',allowed_networks=(),ssl_context=None,transport=None):
        _https(origin,origin=True)
        if not isinstance(mount,str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',mount): raise ValueError('explicit auth mount required')
        self.origin=origin.rstrip('/'); self.mount=mount
        self._networks=tuple(str(value) for value in networks(allowed_networks))
        self._ssl_context,self._transport=ssl_context,transport
        self._lock=asyncio.Lock(); self._generation=0; self._grant=None; self._renew_at=0
        self.replace_credentials(role_id,secret_id)

    def replace_credentials(self,role_id,secret_id):
        """Trusted credential rotation invalidates cached and in-flight grants."""
        role,secret=_private(role_id),_private(secret_id)
        self._role_id,self._secret_id=role,secret
        self._generation+=1; self._grant=None; self._renew_at=0

    def valid(self,grant):
        return (isinstance(grant,VaultAuthorization) and grant.generation==self._generation
                and time.monotonic()<grant.expires_at)

    async def _post(self,path,payload,token=None):
        url=self.origin+path
        transport=self._transport or EgressTransport(url,allowed_networks=self._networks,ssl_context=self._ssl_context)
        headers={'Accept-Encoding':'identity'}
        if token is not None: headers['X-Vault-Token']=token
        async with asyncio.timeout(5),httpx.AsyncClient(transport=transport,trust_env=False,follow_redirects=False,timeout=5) as client:
            async with client.stream('POST',url,json=payload,headers=headers) as response:
                if response.status_code!=200 or response.headers.get('content-encoding','identity').lower()!='identity':
                    raise CredentialUnavailable('Vault authentication unavailable')
                raw=bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw)>65536: raise CredentialUnavailable('Vault authentication response exceeds limit')
                return json.loads(raw,object_pairs_hook=_pairs)

    async def acquire(self):
        try:
            async with asyncio.timeout(9),self._lock:
                now=time.monotonic()
                if self.valid(self._grant) and now<self._renew_at: return self._grant
                generation=self._generation; previous=self._grant
                if self.valid(previous) and previous.renewable:
                    value=await self._post('/v1/auth/token/renew-self',{},previous.token)
                else:
                    value=await self._post('/v1/auth/'+self.mount+'/login',{'role_id':self._role_id,'secret_id':self._secret_id})
                if self._generation!=generation: raise CredentialUnavailable('Vault credentials rotated during authentication')
                auth=value['auth']; token=_private(auth['client_token']); ttl=auth['lease_duration']; renewable=auth['renewable']
                if type(ttl) is not int or not 1<=ttl<=2592000 or type(renewable) is not bool:
                    raise ValueError('invalid Vault token lifetime')
                expires=now+ttl
                if time.monotonic()>=expires: raise CredentialUnavailable('Vault authorization already expired')
                self._generation+=1
                grant=VaultAuthorization(token,expires,self._generation,renewable)
                self._grant=grant; self._renew_at=now+ttl*.75
                return grant
        except asyncio.CancelledError:
            # Login/renewal may have completed remotely. Do not reuse uncertain local state.
            self._generation+=1; self._grant=None
            raise
        except Exception:
            self._generation+=1; self._grant=None
            raise CredentialUnavailable('Vault authentication unavailable') from None
