"""Strict, sanitized readiness export and read-only dashboard import.

The dashboard never opens the sampler database, config or probe credentials.
"""
from contextlib import closing
import json
import sqlite3
import time

from .native_content_service import _private, _read, _pairs
from .native_health_monitor import Config, MonitorError, _inventory, _STATUSES

MAX_SNAPSHOT_BYTES = 16384
STALE_AFTER_SECONDS = 180
_COUNTER_MAX = 2**63-1


def _integer(value, low=0, high=_COUNTER_MAX):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid readiness integer")
    return value


def validate_snapshot(data, *, now):
    """Reject partial, malformed or contradictory reports; derive coverage/health."""
    if type(data) is not dict or set(data) != {"inventory_version","failure_threshold","checked_at","services"}:
        raise ValueError("invalid snapshot fields")
    version = data["inventory_version"]
    inventory = _inventory(version)
    threshold = _integer(data["failure_threshold"],1,5)
    checked = _integer(data["checked_at"],1,now+5)
    rows = data["services"]
    if type(rows) is not dict or set(rows) != set(inventory):
        raise ValueError("incomplete snapshot inventory")
    result = {}
    counts = set()
    for name in inventory:
        row = rows[name]
        if type(row) is not dict or set(row) != {"status","latency_ms","samples","successful_samples",
                                                "consecutive_failures","alert_active"}:
            raise ValueError("invalid service snapshot")
        status = row["status"]
        if type(status) is not str or status not in _STATUSES:
            raise ValueError("invalid readiness state")
        latency = _integer(row["latency_ms"])
        count = _integer(row["samples"],1)
        successes = _integer(row["successful_samples"],0,count)
        streak = _integer(row["consecutive_failures"],0,count-successes)
        alert = row["alert_active"]
        if (type(alert) is not bool or alert != (streak>=threshold)
                or (status=="ready") != (streak==0) or (status=="ready" and successes==0)):
            raise ValueError("contradictory readiness state")
        counts.add(count)
        result[name] = {"status":status,"latency_ms":latency,"samples":count,
            "successful_samples":successes,"consecutive_failures":streak,"alert_active":alert}
    if len(counts)!=1:
        raise ValueError("incomplete sampling round")
    return {"inventory_version":version,"failure_threshold":threshold,"checked_at":checked,"services":result}


def export_snapshot(config):
    """Read a single committed sampler round without initializing or updating state."""
    try:
        if type(config) is not Config or tuple(t.name for t in config.targets)!=_inventory(config.version):
            raise ValueError("fixed monitor configuration required")
        path = _private(str(config.state))
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True, timeout=1)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            if db.execute("SELECT singleton,binding FROM monitor_binding LIMIT 2").fetchall()!=[(1,config.binding)]:
                raise ValueError("monitor binding changed")
            rows=db.execute("""SELECT service,status,latency_ms,checked_at,samples,successes,failure_streak,alert
                FROM monitor_samples LIMIT 18""").fetchall()
            if len(rows)!=len(_inventory(config.version)) or len({r[3] for r in rows})!=1:
                raise ValueError("no complete committed sampling round")
            services={}
            for name,status,latency,checked,count,successes,streak,alert in rows:
                if name in services or type(alert) is not int or alert not in (0,1):
                    raise ValueError("invalid persisted sample")
                services[name]={"status":status,"latency_ms":latency,"samples":count,"successful_samples":successes,
                    "consecutive_failures":streak,"alert_active":bool(alert)}
            result=validate_snapshot({"inventory_version":config.version,"failure_threshold":config.threshold,
                "checked_at":rows[0][3],"services":services},now=int(time.time()))
        return result
    except Exception:
        raise MonitorError("No valid committed monitor snapshot") from None


class MonitorSnapshot:
    """Only an explicitly provisioned private sanitized JSON file is readable."""
    def __init__(self, path):
        self.path = _private(str(path))

    def read(self, *, now=None):
        now = int(time.time()) if now is None else now
        try:
            data=json.loads(_read(_private(str(self.path)),MAX_SNAPSHOT_BYTES).decode("utf-8"),object_pairs_hook=_pairs)
            result=validate_snapshot(data,now=now)
            rows=result["services"]
            age=max(0,now-result["checked_at"])
            # Stale readiness is historical evidence, never current health.
            ready=sum(row["status"]=="ready" for row in rows.values())
            alerts=sum(row["alert_active"] for row in rows.values())
            return {"inventory_version":result["inventory_version"],"monitored_services":len(rows),
                "complete_inventory":result["inventory_version"]==2,"checked_at":result["checked_at"],
                "age_seconds":age,"stale_after_seconds":STALE_AFTER_SECONDS,"stale":age>STALE_AFTER_SECONDS,
                "failure_threshold":result["failure_threshold"],"ready_services":ready,"active_alerts":alerts,
                "all_ready":None if age>STALE_AFTER_SECONDS else ready==len(rows),
                "services":{name:{key:(str(value) if type(value) is int else value) for key,value in row.items()}
                            for name,row in rows.items()}}
        except Exception:
            raise MonitorError("No valid monitor snapshot") from None
