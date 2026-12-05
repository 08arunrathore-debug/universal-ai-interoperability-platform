"""Restricted RFC 8693 acquisition for approved, principal-bound connector work."""
import asyncio
from dataclasses import dataclass
import json
import re
import time
from urllib.parse import quote_plus

import httpx
from .content_policy import check_content
from .context_store import AccessDenied,Principal,_identifier
from .credential_broker import ActionExecution,CredentialMaterial,CredentialUnavailable
from .egress import EgressTransport,networks
from .enterprise_sso import _https,_pairs
from .vault_session import _private
from .telemetry import observed,trace_headers

_ACCESS='urn:ietf:params:oauth:token-type:access_token'
_EXCHANGE='urn:ietf:params:oauth:grant-type:token-exchange'


@dataclass(frozen=True)
class ExchangeTarget:
    audience: str
    scopes: tuple[str,...]
    subject_reference: str

    def __post_init__(self):
        _https(self.audience,origin=True); _identifier(self.subject_reference,'subject reference')
        check_content(self.subject_reference)
        if (not isinstance(self.scopes,tuple) or not 1<=len(self.scopes)<=16
                or any(not isinstance(scope,str) or not re.fullmatch(r'[A-Za-z0-9._:/-]{1,128}',scope) for scope in self.scopes)
                or len(set(self.scopes))!=len(self.scopes)):
            raise ValueError('explicit distinct narrow scopes required')


@dataclass(frozen=True)
class SubjectCredential:
    principal: Principal
    material: CredentialMaterial


class VerifiedSubjectSource:
    """Resolve private material, introspect it and verify the active local identity."""
    def __init__(self,verifier,identities,resolver):
        from .token_verifier import TokenVerifier
        from .identity_map import IdentityMap
        if not isinstance(verifier,TokenVerifier) or not isinstance(identities,IdentityMap) or not callable(resolver):
            raise TypeError('trusted introspection, identity map and private token resolver required')
        self.verifier,self.identities,self.resolver=verifier,identities,resolver

    async def __call__(self,principal,reference):
        material=await self.resolver(principal,reference)
        if not isinstance(material,CredentialMaterial): raise CredentialUnavailable('subject material unavailable')
        claims=await self.verifier.verify(material.secret)
        mapped=await asyncio.to_thread(self.identities.resolve,claims.issuer,claims.subject)
        if mapped!=principal: raise AccessDenied('subject identity mismatch')
        deadline=time.monotonic()+(claims.expires_at-time.time())
        if material.expires_at is not None: deadline=min(deadline,material.expires_at)
        return SubjectCredential(principal,CredentialMaterial(material.secret,material.version,deadline))


class OAuthExchangeProvider:
    def __init__(self,endpoint,client_id,client_secret,targets,subject_source,*,allowed_networks=(),ssl_context=None,transport=None):
        _https(endpoint); _identifier(client_id,'client id')
        if not isinstance(targets,dict) or not 1<=len(targets)<=32 or not callable(subject_source):
            raise ValueError('bounded trusted exchange targets and subject source required')
        for reference,target in targets.items():
            _identifier(reference,'exchange reference')
            if not isinstance(target,ExchangeTarget): raise TypeError('typed exchange target required')
        self._endpoint,self._client_id=endpoint,client_id
        self._targets,self._source=dict(targets),subject_source
        self._networks=tuple(str(value) for value in networks(allowed_networks))
        self._ssl_context,self._transport=ssl_context,transport
        self._epoch,self._version=0,0; self.replace_client_secret(client_secret)

    def replace_client_secret(self,secret):
        self._secret=_private(secret); self._epoch+=1

    def validate_reference(self,reference):
        if reference not in self._targets: raise ValueError('unregistered token exchange target')

    async def read(self,reference):
        raise AccessDenied('approved principal-bound token exchange required')

    @observed('oauth.exchange')
    async def read_authorized(self,reference,execution):
        if not isinstance(execution,ActionExecution) or not isinstance(execution.principal,Principal):
            raise AccessDenied('approved action execution required')
        try:
            self.validate_reference(reference); target=self._targets[reference]
            epoch,secret=self._epoch,self._secret
            async with asyncio.timeout(7):
                subject=await self._source(execution.principal,target.subject_reference)
                if (not isinstance(subject,SubjectCredential) or subject.principal!=execution.principal
                        or not isinstance(subject.material,CredentialMaterial) or epoch!=self._epoch):
                    raise CredentialUnavailable('subject credential binding rejected')
                start=time.monotonic(); material=subject.material
                if material.expires_at is not None and start>=material.expires_at:
                    raise CredentialUnavailable('subject credential expired')
                payload={'grant_type':_EXCHANGE,'requested_token_type':_ACCESS,'subject_token_type':_ACCESS,
                         'subject_token':material.secret,'audience':target.audience,'scope':' '.join(sorted(target.scopes))}
                transport=self._transport or EgressTransport(self._endpoint,allowed_networks=self._networks,ssl_context=self._ssl_context)
                auth=httpx.BasicAuth(quote_plus(self._client_id),quote_plus(secret))
                async with httpx.AsyncClient(transport=transport,trust_env=False,follow_redirects=False,timeout=5) as client:
                    async with client.stream('POST',self._endpoint,auth=auth,data=payload,headers={**trace_headers(),'Accept-Encoding':'identity'}) as response:
                        if response.status_code!=200 or response.headers.get('content-encoding','identity').lower()!='identity':
                            raise CredentialUnavailable('token exchange unavailable')
                        raw=bytearray()
                        async for chunk in response.aiter_bytes():
                            raw.extend(chunk)
                            if len(raw)>65536: raise CredentialUnavailable('token exchange response exceeds limit')
                        value=json.loads(raw,object_pairs_hook=_pairs)
            fields={'access_token','issued_token_type','token_type','expires_in','scope'}
            scopes=value.get('scope','').split(' ') if isinstance(value,dict) and isinstance(value.get('scope'),str) else []
            if (not isinstance(value,dict) or set(value)!=fields or value['issued_token_type']!=_ACCESS
                    or value['token_type']!='Bearer' or type(value['expires_in']) is not int or not 1<=value['expires_in']<=3600
                    or len(scopes)!=len(set(scopes)) or set(scopes)!=set(target.scopes)
                    or epoch!=self._epoch):
                raise CredentialUnavailable('token exchange response rejected')
            deadline=start+value['expires_in']
            if material.expires_at is not None: deadline=min(deadline,material.expires_at)
            if time.monotonic()>=deadline: raise CredentialUnavailable('exchanged credential expired')
            self._version+=1
            return CredentialMaterial(value['access_token'],self._version,deadline)
        except Exception:
            raise CredentialUnavailable('token exchange unavailable') from None
