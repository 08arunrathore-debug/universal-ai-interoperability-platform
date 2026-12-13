"""Private, supervised witness service entry point.

The config and trust anchors are provisioned independently of recovered data.
No automatic database creation, trust enrollment, certificate rotation or
activation is performed by this service.
"""
import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import signal
import sys

from cryptography import x509

from .identity_cli import _existing_private_path
from .postgres_recovery_readiness import _digest
from .recovery import RecoveryError
from .recovery_checkpoint_witness import CheckpointWitness
from .recovery_witness_transport import WitnessHTTPServer, server_context

_MAX_CONFIG=32768
_FIELDS=frozenset(("version","bind","port","witness_path","ledger_id",
    "checkpoint_public_key","baseline_digest","minimum_digest","certificate",
    "key","client_ca","reader_pins","publisher_pins"))
_NETWORKS=tuple(ipaddress.IPv4Network(network) for network in (
    "127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))


def _pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate configuration field")
        result[key]=value
    return result


def _private(value):
    if not isinstance(value,str) or not Path(value).is_absolute():
        raise ValueError("absolute private file path required")
    return _existing_private_path(value)


def _pins(value):
    if type(value) is not list or len(value)>128:
        raise ValueError("bounded certificate allowlist required")
    for pin in value:
        _digest(pin)
    if len(set(value))!=len(value):
        raise ValueError("duplicate certificate pin")
    return tuple(value)


@dataclass(frozen=True)
class WitnessServiceConfig:
    bind: str
    port: int
    witness_path: Path
    ledger_id: str
    public_key: bytes
    baseline_digest: str
    minimum_digest: str
    certificate: Path
    key: Path
    client_ca: Path
    reader_pins: tuple
    publisher_pins: tuple


def load_config(path):
    """Strictly parse a bounded, owner-private JSON config; no environment overrides."""
    try:
        source=_private(str(path))
        with source.open("rb") as stream:
            data=stream.read(_MAX_CONFIG+1)
        if not 1<=len(data)<=_MAX_CONFIG:
            raise ValueError("configuration exceeds bound")
        obj=json.loads(data.decode("utf-8"),object_pairs_hook=_pairs)
        if type(obj) is not dict or set(obj)!=_FIELDS or type(obj["version"]) is not int or obj["version"]!=1:
            raise ValueError("unsupported configuration fields or version")
        if not isinstance(obj["bind"],str):
            raise ValueError("explicit private IPv4 bind required")
        address=ipaddress.IPv4Address(obj["bind"])
        if not any(address in network for network in _NETWORKS):
            raise ValueError("explicit private IPv4 bind required")
        if type(obj["port"]) is not int or not 1024<=obj["port"]<=65535:
            raise ValueError("unprivileged service port required")
        for field in ("ledger_id","checkpoint_public_key","baseline_digest","minimum_digest"):
            _digest(obj[field])
        paths=tuple(_private(obj[name]) for name in ("witness_path","certificate","key","client_ca"))
        if len(set((source,*paths)))!=5:
            raise ValueError("distinct configuration and service files required")
        readers,publishers=_pins(obj["reader_pins"]),_pins(obj["publisher_pins"])
        if not (readers or publishers) or set(readers).intersection(publishers):
            raise ValueError("distinct explicit reader and publisher allowlists required")
        return WitnessServiceConfig(str(address),obj["port"],paths[0],obj["ledger_id"],
            bytes.fromhex(obj["checkpoint_public_key"]),obj["baseline_digest"],
            obj["minimum_digest"],*paths[1:],readers,publishers)
    except Exception:
        raise RecoveryError("invalid or unavailable private witness service configuration") from None


def prepare(config):
    """Check independent startup minimum and TLS credentials before binding."""
    if not isinstance(config,WitnessServiceConfig):
        raise TypeError("validated witness service configuration required")
    witness=CheckpointWitness(config.witness_path,ledger_id=config.ledger_id,
        public_key=config.public_key,expected_baseline_digest=config.baseline_digest)
    witness.latest(minimum_digest=config.minimum_digest)
    try:
        with config.certificate.open("rb") as stream:
            pem=stream.read(1024*1024+1)
        if len(pem)>1024*1024:
            raise ValueError("certificate chain exceeds bound")
        certificate=x509.load_pem_x509_certificate(pem)
        now=datetime.now(timezone.utc)
        if not certificate.not_valid_before_utc<=now<=certificate.not_valid_after_utc:
            raise ValueError("server certificate not currently valid")
        context=server_context(certificate=config.certificate,key=config.key,client_ca=config.client_ca)
    except (OSError,ValueError):
        raise RecoveryError("witness TLS configuration failed") from None
    return witness,context


def serve(config):
    """Run in the main thread until SIGTERM/SIGINT, finishing the current request.

    The transport's inactivity timeout is not a total request deadline.
    A supervisor must enforce a finite stop deadline independently.
    """
    witness,context=prepare(config)
    stopping=False

    def stop(signum,frame):
        nonlocal stopping
        stopping=True

    with WitnessHTTPServer((config.bind,config.port),witness=witness,context=context,
                           reader_pins=config.reader_pins,publisher_pins=config.publisher_pins) as service:
        service.timeout=0.25
        old_term=signal.signal(signal.SIGTERM,stop)
        try:
            old_int=signal.signal(signal.SIGINT,stop)
            try:
                print("witness service ready",flush=True)
                while not stopping:
                    service.handle_request()
            finally:
                signal.signal(signal.SIGINT,old_int)
        finally:
            signal.signal(signal.SIGTERM,old_term)


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private recovery witness service")
    parser.add_argument("command",choices=("check","serve"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=load_config(args.config)
        if args.command=="check":
            prepare(config)
            print("witness configuration verified",flush=True)
        else:
            serve(config)
        return 0
    except (RecoveryError,OSError,ValueError):
        # No paths, private configuration, TLS details or database exceptions.
        print("witness service refused or stopped with an error",file=sys.stderr,flush=True)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
