"""Private, operator-provisioned health sampling; no service-control authority."""
import argparse
import asyncio
from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import ssl
import sys
import time

import httpx

from .native_content_service import _private, _read, _pairs

LEGACY_SERVICES=("content","workload","task-human","task-worker","action-human",
                 "action-worker","outbox","mcp-human","mcp-worker")
ADMIN_SERVICES=("project-admin","membership-admin","application-admin","identity-admin",
                "policy-admin","policy-expansion","document-governance","management-dashboard")
SERVICES=LEGACY_SERVICES+ADMIN_SERVICES


def _inventory(version):
    if type(version) is not int or version not in (1,2):
        raise MonitorError("unsupported monitoring inventory version")
    return LEGACY_SERVICES if version==1 else SERVICES
WORKLOADS=frozenset(("workload","task-worker","action-worker","outbox","mcp-worker"))
_STATUSES=frozenset(("ready","not-ready","denied","unreachable","invalid"))


class MonitorError(Exception):
    pass


@dataclass(frozen=True)
class Target:
    name:str
    port:int
    ca:Path
    certificate:Path | None=None
    key:Path | None=None


@dataclass(frozen=True)
class Config:
    targets:tuple
    state:Path
    threshold:int
    binding:str
    version:int=2


@dataclass(frozen=True)
class Sample:
    status:str
    latency_ms:int


def load_config(path):
    try:
        source=_private(str(path))
        obj=json.loads(_read(source,65536).decode("utf-8"),object_pairs_hook=_pairs)
        if type(obj) is not dict or set(obj)!={"version","state","failure_threshold","services"}:
            raise ValueError("exact monitor configuration required")
        version=obj["version"]
        inventory=_inventory(version)
        threshold=obj["failure_threshold"]
        if type(threshold) is not int or not 1<=threshold<=5:
            raise ValueError("bounded threshold required")
        state=_private(obj["state"])
        rows=obj["services"]
        if type(rows) is not dict or set(rows)!=set(inventory):
            raise ValueError("complete fixed service inventory required")
        targets=[]
        exclusive={source,state}
        cas=set()
        ports=set()
        for name in inventory:
            row=rows[name]
            expected={"port","ca"} | ({"certificate","key"} if name in WORKLOADS else set())
            if type(row) is not dict or set(row)!=expected:
                raise ValueError("fixed TLS probe configuration required")
            port=row["port"]
            if type(port) is not int or not 1024<=port<=65535 or port in ports:
                raise ValueError("distinct loopback ports required")
            ports.add(port)
            ca=_private(row["ca"])
            if ca in exclusive:
                raise ValueError("distinct private files required")
            cas.add(ca)
            cert=key=None
            if name in WORKLOADS:
                cert,key=(_private(row[n]) for n in ("certificate","key"))
                if cert==key or {cert,key}&(exclusive|cas):
                    raise ValueError("distinct dedicated probe credentials required")
                exclusive.update((cert,key))
            targets.append(Target(name,port,ca,cert,key))
        # Pin the monitoring inventory and threshold, not secret bytes.
        binding=hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        return Config(tuple(targets),state,threshold,binding,version)
    except Exception:
        raise MonitorError("invalid private monitoring configuration") from None


async def probe(target):
    started=time.monotonic()
    status="unreachable"
    try:
        if (type(target) is not Target or target.name not in SERVICES
                or type(target.port) is not int or not 1024<=target.port<=65535
                or (target.name in WORKLOADS)!=(target.certificate is not None and target.key is not None)
                or (target.certificate is None)!=(target.key is None)):
            raise ValueError("fixed target required")
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version=ssl.TLSVersion.TLSv1_3
        tls.load_verify_locations(cafile=str(_private(str(target.ca))))
        if target.certificate is not None:
            tls.load_cert_chain(str(_private(str(target.certificate))),str(_private(str(target.key))),password="")
        async with asyncio.timeout(5),httpx.AsyncClient(verify=tls,trust_env=False,
                follow_redirects=False,timeout=4) as client:
            async with client.stream("GET",f"https://127.0.0.1:{target.port}/readyz",
                    headers={"Accept":"application/json","Accept-Encoding":"identity"}) as response:
                if response.status_code in (401,403):
                    status="denied"
                elif response.status_code in (200,503):
                    status="invalid"
                    if (response.headers.get("content-encoding","identity").lower()=="identity"
                            and response.headers.get("content-type","").split(";",1)[0].strip().lower()=="application/json"):
                        raw=bytearray()
                        async for chunk in response.aiter_bytes():
                            if len(raw)+len(chunk)>1024:
                                raise ValueError("oversized health response")
                            raw.extend(chunk)
                        value=json.loads(raw,object_pairs_hook=_pairs)
                        if response.status_code==200 and value=={"status":"ready"}:
                            status="ready"
                        elif response.status_code==503 and value=={"status":"not-ready"}:
                            status="not-ready"
                else:
                    status="invalid"
    except (httpx.HTTPError,TimeoutError,OSError):
        status="unreachable"
    except Exception:
        status="invalid"
    return Sample(status,max(0,int((time.monotonic()-started)*1000)))


@contextmanager
def _exclusive_state(path):
    # Linux systemd launcher. No concurrent samplers or out-of-order rounds.
    import fcntl
    path=_private(str(path))
    fd=os.open(path,os.O_RDONLY | getattr(os,"O_NOFOLLOW",0))
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _open_state(config):
    db=sqlite3.connect(str(config.state),timeout=5)
    try:
        db.execute("PRAGMA synchronous=FULL")
        db.executescript("""CREATE TABLE IF NOT EXISTS monitor_binding(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS monitor_samples(
            service TEXT PRIMARY KEY, status TEXT NOT NULL, latency_ms INTEGER NOT NULL,
            checked_at INTEGER NOT NULL, samples INTEGER NOT NULL, successes INTEGER NOT NULL,
            failure_streak INTEGER NOT NULL, alert INTEGER NOT NULL CHECK(alert IN (0,1)));""")
        with db:
            db.execute("INSERT OR IGNORE INTO monitor_binding VALUES (1,?)",(config.binding,))
            if db.execute("SELECT binding FROM monitor_binding").fetchone()!=(config.binding,):
                raise MonitorError("monitor inventory changed; use separately reviewed state")
        return db
    except BaseException:
        db.close()
        raise


def _record(db,config,samples):
    inventory=_inventory(config.version)
    if set(samples)!=set(inventory):
        raise MonitorError("incomplete health sampling")
    alerts=[]
    metrics={}
    now=int(time.time())
    with db:
        db.execute("BEGIN IMMEDIATE")
        for name in inventory:
            sample=samples[name]
            if type(sample) is not Sample or sample.status not in _STATUSES or type(sample.latency_ms) is not int or sample.latency_ms<0:
                raise MonitorError("invalid health sample")
            old=db.execute("SELECT samples,successes,failure_streak,alert FROM monitor_samples WHERE service=?",(name,)).fetchone()
            count,successes,streak,active=old or (0,0,0,0)
            ready=sample.status=="ready"
            count+=1
            successes+=int(ready)
            streak=0 if ready else streak+1
            alert=int(streak>=config.threshold)
            if active!=alert:
                alerts.append({"service":name,"transition":"failure" if alert else "recovery"})
            db.execute("""INSERT INTO monitor_samples VALUES (?,?,?,?,?,?,?,?)
                ON CONFLICT(service) DO UPDATE SET status=excluded.status,latency_ms=excluded.latency_ms,
                checked_at=excluded.checked_at,samples=excluded.samples,successes=excluded.successes,
                failure_streak=excluded.failure_streak,alert=excluded.alert""",
                (name,sample.status,sample.latency_ms,now,count,successes,streak,alert))
            metrics[name]={"status":sample.status,"latency_ms":sample.latency_ms,
                "samples":count,"successful_samples":successes,"consecutive_failures":streak,
                "alert_active":bool(alert)}
    return {"inventory_version":config.version,"monitored_services":len(inventory),
            "complete_inventory":config.version==2,"checked_at":now,"all_ready":all(v["status"]=="ready" for v in metrics.values()),
            "services":metrics,"transitions":alerts}


async def run_cycle(config):
    if type(config) is not Config:
        raise MonitorError("complete fixed monitoring inventory required")
    inventory=_inventory(config.version)
    if tuple(t.name for t in config.targets)!=inventory:
        raise MonitorError("complete fixed monitoring inventory required")
    with _exclusive_state(config.state),closing(_open_state(config)) as db:
        results=await asyncio.gather(*(probe(target) for target in config.targets))
        return _record(db,config,dict(zip(inventory,results,strict=True)))


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private native service health monitor")
    parser.add_argument("command",choices=("check","once","snapshot"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=load_config(args.config)
        if args.command=="check":
            with _exclusive_state(config.state),closing(_open_state(config)):
                pass
            print("native monitoring local preflight passed",flush=True)
            return
        if args.command=="snapshot":
            from .native_monitor_snapshot import export_snapshot
            print(json.dumps(export_snapshot(config),separators=(",",":")),flush=True)
            return
        result=asyncio.run(run_cycle(config))
        print(json.dumps(result,separators=(",",":")),flush=True)
    except Exception:
        parser.exit(2,"Native monitor unavailable; inspect configuration and sampler state\n")
    if not result["all_ready"]:
        parser.exit(1)


if __name__=="__main__":
    from .native_health_monitor import main as entrypoint
    entrypoint()

