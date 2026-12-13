"""Bounded mTLS transport for a separately hosted recovery checkpoint witness.

Trusted administrators configure certificates, exact peer certificate pins,
the independent checkpoint signing key, and external minimum pins. No
automatic retries, private signing keys, database grants or activation.
"""
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import re
import socket
import ssl

from .postgres_recovery_acceptance import _canonical
from .postgres_recovery_readiness import _digest
from .recovery import RecoveryError
from .recovery_acceptance_ledger import AcceptanceLedger
from .recovery_checkpoint_witness import CheckpointWitness
from .recovery_ledger_checkpoints import (
    SignedCheckpoint, CheckpointedAcceptanceLedger, _anchor, _MAX_BLOB,
    checkpoint_bytes, parse_checkpoint, verify_checkpoint,
)

_MEDIA="application/octet-stream"
_MINIMUM="X-Recovery-Minimum"
_ROUTES=("/v1/latest","/v1/publish","/v1/status")
_TIMEOUT=10
_STATES=("published_current","published_historical","not_published","conflict")


def server_context(*,certificate,key,client_ca):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.verify_mode=ssl.CERT_REQUIRED
    # A supervised service must not prompt for a private-key passphrase.
    context.load_cert_chain(certificate,key,password=lambda: b"")
    context.load_verify_locations(cafile=client_ca)
    return context


def client_context(*,certificate,key,server_ca):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=server_ca)
    context.load_cert_chain(certificate,key)
    return context


def _one(headers,name):
    values=headers.get_all(name)
    if values is None or len(values)!=1:
        raise ValueError("single required header missing")
    return values[0]


def _length(headers,limit):
    if headers.get_all("Transfer-Encoding") or headers.get_all("Content-Encoding"):
        raise ValueError("unsupported message encoding")
    raw=_one(headers,"Content-Length")
    if not re.fullmatch(r"[0-9]{1,8}",raw):
        raise ValueError("invalid message length")
    length=int(raw)
    if length>limit:
        raise ValueError("message exceeds bound")
    return length


def _pin(peer):
    certificate=peer.getpeercert(binary_form=True)
    if not certificate:
        raise RecoveryError("witness peer certificate unavailable")
    return hashlib.sha256(certificate).hexdigest()


class WitnessHTTPServer(HTTPServer):
    """Single-request-at-a-time private service, not an internet-facing gateway."""

    def __init__(self,address,*,witness,context,reader_pins,publisher_pins):
        if not isinstance(witness,CheckpointWitness):
            raise TypeError("authoritative local witness required")
        if (not isinstance(context,ssl.SSLContext) or context.protocol!=ssl.PROTOCOL_TLS_SERVER
                or context.verify_mode!=ssl.CERT_REQUIRED
                or context.minimum_version<ssl.TLSVersion.TLSv1_2):
            raise ValueError("mutually authenticated TLS server context required")
        for pins in (reader_pins,publisher_pins):
            if type(pins) not in (tuple,frozenset) or len(pins)>128:
                raise ValueError("bounded explicit certificate allowlist required")
            for pin in pins:
                _digest(pin)
        self.reader_pins=frozenset(reader_pins)
        self.publisher_pins=frozenset(publisher_pins)
        if not self.reader_pins and not self.publisher_pins:
            raise ValueError("at least one authorized peer required")
        self.witness=witness
        self.context=context
        super().__init__(address,_WitnessHandler)

    def get_request(self):
        raw,address=super().get_request()
        try:
            raw.settimeout(_TIMEOUT)
            secured=self.context.wrap_socket(raw,server_side=True)
            return secured,address
        except (OSError,ValueError):
            raw.close()
            raise

    def handle_error(self,request,client_address):
        # No raw headers, evidence, paths, exception strings or peer details.
        pass


class _WitnessHandler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    server_version="RecoveryWitness/1"
    sys_version=""

    def log_message(self,*args):
        pass

    def _reply(self,status,data=b""):
        self.close_connection=True
        self.send_response(status)
        self.send_header("Content-Type",_MEDIA)
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Connection","close")
        self.end_headers()
        if data:
            self.wfile.write(data)

    def do_POST(self):
        self.close_connection=True
        try:
            pin=_pin(self.connection)
            publisher=pin in self.server.publisher_pins
            if not publisher and pin not in self.server.reader_pins:
                self._reply(403)
                return
            if self.path not in _ROUTES:
                self._reply(404)
                return
            if self.path=="/v1/publish" and not publisher:
                self._reply(403)
                return
            minimum=_one(self.headers,_MINIMUM)
            _digest(minimum)
            if _one(self.headers,"Content-Type")!=_MEDIA:
                raise ValueError("invalid media type")
            length=_length(self.headers,0 if self.path=="/v1/latest" else _MAX_BLOB)
            data=self.rfile.read(length)
            if len(data)!=length:
                raise ValueError("incomplete body")
            if self.path=="/v1/latest":
                result=checkpoint_bytes(self.server.witness.latest(minimum_digest=minimum))
            else:
                anchor=parse_checkpoint(data)
                previous=anchor.checkpoint.previous_digest
                _digest(previous)
                if self.path=="/v1/publish":
                    result=checkpoint_bytes(self.server.witness.publish(anchor,
                        expected_previous_digest=previous,minimum_digest=minimum,consent=True))
                else:
                    result=_canonical(self.server.witness.publication_status(anchor,
                        expected_previous_digest=previous,minimum_digest=minimum))
            self._reply(200,result)
        except (ValueError,TypeError):
            self._reply(400)
        except RecoveryError:
            # This may represent an unknown commit outcome, not a safe retry.
            self._reply(409)
        except (OSError,http.client.HTTPException):
            self.close_connection=True
        except Exception:
            self._reply(500)


class RemoteWitness:
    """Pinned HTTPS client with fixed endpoints and no redirect/proxy/retry path."""

    def __init__(self,host,port,*,context,server_pin,ledger_id,public_key):
        if not isinstance(host,str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}",host):
            raise ValueError("explicit trusted DNS name or IPv4 address required")
        if type(port) is not int or not 1<=port<=65535:
            raise ValueError("valid witness port required")
        if (not isinstance(context,ssl.SSLContext) or context.protocol!=ssl.PROTOCOL_TLS_CLIENT
                or not context.check_hostname or context.verify_mode!=ssl.CERT_REQUIRED
                or context.minimum_version<ssl.TLSVersion.TLSv1_2):
            raise ValueError("verified TLS client context required")
        _digest(server_pin)
        _digest(ledger_id)
        if type(public_key) is not bytes or len(public_key)!=32:
            raise ValueError("trusted checkpoint public key required")
        self.host,self.port=host,port
        self.context=context
        self.server_pin=server_pin
        self.ledger_id=ledger_id
        self.public_key=public_key

    def _request(self,route,data,minimum,limit):
        _digest(minimum)
        if route not in _ROUTES or type(data) is not bytes or len(data)>_MAX_BLOB:
            raise ValueError("bounded witness request required")
        connection=http.client.HTTPSConnection(self.host,self.port,
            timeout=_TIMEOUT,context=self.context)
        try:
            connection.connect()
            # Pin the leaf certificate before sending any request bytes.
            if not hmac.compare_digest(_pin(connection.sock),self.server_pin):
                raise RecoveryError("remote witness certificate pin mismatch")
            connection.request("POST",route,body=data,headers={
                "Content-Type":_MEDIA,_MINIMUM:minimum,"Connection":"close"})
            response=connection.getresponse()
            if response.status!=200:
                raise RecoveryError("remote witness rejected request; inspect outcome")
            if _one(response.headers,"Content-Type")!=_MEDIA:
                raise ValueError("invalid response media type")
            length=_length(response.headers,limit)
            body=response.read(length)
            if len(body)!=length:
                raise ValueError("incomplete witness response")
            return body
        except RecoveryError:
            raise
        except (OSError,ValueError,http.client.HTTPException):
            raise RecoveryError("remote witness communication failed or outcome unknown") from None
        finally:
            connection.close()

    def _verified(self,data):
        anchor=parse_checkpoint(data)
        _anchor(anchor,ledger_id=self.ledger_id,public_key=self.public_key,
                expected_digest=anchor.fingerprint())
        return anchor

    def latest(self,*,minimum_digest):
        return self._verified(self._request("/v1/latest",b"",minimum_digest,_MAX_BLOB))

    def publish(self,successor,*,minimum_digest,consent=False):
        if consent is not True:
            raise ValueError("explicit remote publication consent required")
        data=self._proposal(successor)
        anchor=self._verified(self._request("/v1/publish",data,minimum_digest,_MAX_BLOB))
        if anchor.fingerprint()!=successor.fingerprint():
            raise RecoveryError("remote witness publication receipt differs from proposal")
        return anchor

    def _proposal(self,successor):
        if not isinstance(successor,SignedCheckpoint) or successor.checkpoint.sequence==0:
            raise ValueError("signed successor required")
        data=checkpoint_bytes(successor)
        self._verified(data)
        return data

    def publication_status(self,successor,*,minimum_digest):
        body=self._request("/v1/status",self._proposal(successor),minimum_digest,4096)
        try:
            state=json.loads(body.decode("ascii"))
            if (type(state) is not dict or set(state)!={"state","proposal_digest",
                    "latest_digest","latest_sequence","activation_allowed"}
                    or state["state"] not in _STATES or state["activation_allowed"] is not False
                    or state["proposal_digest"]!=successor.fingerprint()
                    or type(state["latest_sequence"]) is not int
                    or not 0<=state["latest_sequence"]<=2**63-1
                    or _canonical(state)!=body):
                raise ValueError("invalid publication status")
            _digest(state["latest_digest"])
            if (state["state"]=="published_current")!=(state["latest_digest"]==successor.fingerprint()):
                raise ValueError("inconsistent publication status")
            return state
        except (ValueError,TypeError,RecursionError):
            raise RecoveryError("invalid remote witness status") from None

    def open_guarded(self,ledger,*,minimum_digest):
        if not isinstance(ledger,AcceptanceLedger):
            raise TypeError("trusted acceptance ledger required")
        head=self.latest(minimum_digest=minimum_digest)
        verify_checkpoint(ledger,head,ledger_id=self.ledger_id,public_key=self.public_key,
                          expected_digest=head.fingerprint())
        return CheckpointedAcceptanceLedger(ledger.path,anchor=head,ledger_id=self.ledger_id,
                    public_key=self.public_key,expected_digest=head.fingerprint())

    def publish_verified(self,ledger,successor,*,minimum_digest,consent=False):
        if consent is not True:
            raise ValueError("explicit remote publication consent required")
        digest=successor.fingerprint()
        verify_checkpoint(ledger,successor,ledger_id=self.ledger_id,public_key=self.public_key,
                          expected_digest=digest)
        self.publish(successor,minimum_digest=minimum_digest,consent=True)
        head=self.latest(minimum_digest=digest)
        if head.fingerprint()!=digest:
            raise RecoveryError("remote witness advanced; inspect ledger and history")
        result=verify_checkpoint(ledger,head,ledger_id=self.ledger_id,public_key=self.public_key,
                                 expected_digest=digest)
        return {**result,"witness_published":True,"cross_store_atomic":False}
