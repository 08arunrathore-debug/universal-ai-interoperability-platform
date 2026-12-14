"""Operator-invoked, one-shot durable native event consumer.

No database credentials, automatic polling, callbacks, dispatch or retry.
"""
import argparse
import asyncio
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import ssl

import httpx

from .context_store import _identifier
from .native_content_service import _private, _read, _pairs, _secret
from .native_event_consumer import NativeEventInbox, consume_once
from .event_delivery import DeliveryUnavailable


@dataclass(frozen=True)
class ConsumerConfig:
    origin:str
    tenant:str
    project:str
    inbox:Path
    ca:Path
    certificate:Path
    key:Path
    token_file:Path=field(repr=False)


def load_config(path):
    try:
        source=_private(str(path))
        obj=json.loads(_read(source,32768).decode("utf-8"),object_pairs_hook=_pairs)
        if type(obj) is not dict or set(obj)!={"version","origin","tenant","project","inbox","ca","certificate","key","token_file"} or type(obj["version"]) is not int or obj["version"]!=1:
            raise ValueError("fixed consumer configuration required")
        # This launcher matches the private loopback-only outbox listener.
        origin=obj["origin"]
        match=re.fullmatch(r"https://127[.]0[.]0[.]1:([1-9][0-9]{0,4})",origin)
        if not match or not 1024<=int(match[1])<=65535:
            raise ValueError("explicit loopback HTTPS origin required")
        for name in ("tenant","project"):
            _identifier(obj[name],name)
        paths=tuple(_private(obj[name]) for name in ("inbox","ca","certificate","key","token_file"))
        if len(set((source,*paths)))!=6:
            raise ValueError("distinct private consumer files required")
        return ConsumerConfig(origin,obj["tenant"],obj["project"],*paths)
    except Exception:
        raise DeliveryUnavailable("invalid private consumer configuration") from None


def prepare(config):
    if type(config) is not ConsumerConfig:
        raise ValueError("validated consumer configuration required")
    # Revalidate private files when running; token never appears in argv.
    paths=tuple(_private(str(path)) for path in (config.inbox,config.ca,config.certificate,config.key,config.token_file))
    token=_secret(paths[4])
    if not token.isascii() or len(token)>2048 or any(ord(c)<=32 or ord(c)==127 for c in token):
        raise ValueError("invalid private access token")
    tls=ssl.create_default_context(cafile=str(paths[1]))
    tls.minimum_version=ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(str(paths[2]),str(paths[3]),password="")
    inbox=NativeEventInbox(paths[0],config.tenant,config.project)
    return inbox,tls,token


async def run_once(config):
    inbox,tls,token=prepare(config)
    async with httpx.AsyncClient(base_url=config.origin,verify=tls,trust_env=False,
            follow_redirects=False,timeout=8,headers={"Authorization":"Bearer "+token}) as client:
        return await consume_once(client,inbox)


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private one-shot native event consumer")
    parser.add_argument("command",choices=("check","once"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=load_config(args.config)
        if args.command=="check":
            prepare(config)
            print("native consumer local preflight passed",flush=True)
        else:
            result=asyncio.run(run_once(config))
            print("native event acknowledged" if result is not None else "no available native event",flush=True)
    except Exception:
        parser.exit(2,"Native consumer unavailable or outcome uncertain; inspect before another invocation\n")


if __name__=="__main__":
    main()
