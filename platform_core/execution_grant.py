"""Short-lived, signed authorization for one already approved task revision.

This binds trusted API dispatch to a worker without placing user bearer tokens in
workflow history. It is not a substitute for current database authorization.
"""
import hashlib
import hmac
import json
import time
from .context_store import _identifier
from .telemetry import valid_traceparent

class InvalidExecutionGrant(Exception):
    """The dispatch grant is malformed, forged or expired."""
_FIELDS = {'tenant_id', 'project_id', 'user_id', 'task_id', 'revision', 'runtime_seconds'}
_OPTIONAL = {'traceparent'}

class ExecutionGrants:

    def __init__(self, key):
        if not isinstance(key, bytes) or not 32 <= len(key) <= 128:
            raise ValueError('execution signing key must contain 32 to 128 bytes')
        self._key = key

    @staticmethod
    def _validate(claims):
        if not isinstance(claims, dict) or not _FIELDS <= set(claims) <= _FIELDS | _OPTIONAL:
            raise ValueError('invalid dispatch fields')
        if 'traceparent' in claims and not valid_traceparent(claims['traceparent']):
            raise ValueError('invalid dispatch trace parent')
        for name in ('tenant_id', 'project_id', 'user_id', 'task_id'):
            _identifier(claims[name], name)
        if type(claims['revision']) is not int or not 1 <= claims['revision'] < 2 ** 63 - 1:
            raise ValueError('invalid dispatch revision')
        if type(claims['runtime_seconds']) is not int or not 1 <= claims['runtime_seconds'] <= 90:
            raise ValueError('invalid dispatch runtime')

    def _signature(self, claims):
        body = json.dumps(claims, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
        return hmac.new(self._key, body, hashlib.sha256).hexdigest()

    def issue(self, claims):
        self._validate(claims)
        signed = {**claims, 'issued_at': int(time.time()), 'version': 1}
        return {'claims': signed, 'signature': self._signature(signed)}

    def verify(self, ticket):
        try:
            if not isinstance(ticket, dict) or set(ticket) != {'claims', 'signature'}:
                raise ValueError()
            signed = ticket['claims']
            required = _FIELDS | {'issued_at', 'version'}
            if not isinstance(signed, dict) or not required <= set(signed) <= required | _OPTIONAL:
                raise ValueError()
            claims = {name: signed[name] for name in _FIELDS | _OPTIONAL if name in signed}
            self._validate(claims)
            signature = ticket['signature']
            if not isinstance(signature, str) or len(signature) != 64 or (not signature.isascii()):
                raise ValueError()
            issued = signed['issued_at']
            if type(issued) is not int or type(signed['version']) is not int or signed['version'] != 1 or (issued > time.time() + 30) or (issued < time.time() - 300):
                raise ValueError()
            if not hmac.compare_digest(signature, self._signature(signed)):
                raise ValueError()
            return claims
        except (ValueError, TypeError, KeyError, OverflowError, UnicodeError):
            raise InvalidExecutionGrant('Invalid or expired execution grant') from None
