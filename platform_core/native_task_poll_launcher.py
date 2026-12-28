"""Private operator-invoked background task polling; never a dispatch daemon."""
import argparse
import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
import signal
import ssl

from .native_content_service import _pairs, _private, _read
from .native_task_claim_journal import NativeTaskClaimJournal
from .native_task_claim_poller import _validate_run, TaskClaimPollError
from .native_task_claim_reconciliation import TaskPollReviewPin
from .native_task_poll_supervisor import NativeTaskPollSupervisor

_FIELDS={"version","port","project","task_ids","max_rounds","interval_seconds",
         "max_batches","batch_interval_seconds","ca","certificate","key","token_file",
         "history_file","review_pin"}


@dataclass(frozen=True)
class TaskPollLaunchConfig:
    port:int
    project:str
    task_ids:tuple
    max_rounds:int
    interval_seconds:float
    max_batches:int
    batch_interval_seconds:float
    ca:Path
    certificate:Path
    key:Path
    token_file:Path
    history_file:Path
    review_pin:TaskPollReviewPin
    server_guarded_batch:bool=False
    server_guarded_run:bool=False


def load_config(path):
    source=_private(str(path))
    obj=json.loads(_read(source,65536).decode("utf-8"),object_pairs_hook=_pairs)
    if (type(obj) is not dict or type(obj.get("version")) is not int or obj["version"] not in (1,2,3)
            or set(obj)!=(_FIELDS if obj["version"]==1 else _FIELDS|
                ({"server_guarded_batch"} if obj["version"]==2 else {"server_guarded_run"}))
            or (obj["version"]==2 and type(obj["server_guarded_batch"]) is not bool)
            or (obj["version"]==3 and obj["server_guarded_run"] is not True)
            or type(obj["task_ids"]) is not list or type(obj["review_pin"]) is not dict
            or set(obj["review_pin"])!={"poll_digest","digest"}):
        raise ValueError("explicit private task poll configuration required")
    ca,cert,key,token,history=(_private(obj[name]) for name in ("ca","certificate","key","token_file","history_file"))
    if len({source,ca,cert,key,token,history})!=6:
        raise ValueError("distinct private files required")
    return TaskPollLaunchConfig(obj["port"],obj["project"],tuple(obj["task_ids"]),obj["max_rounds"],
        obj["interval_seconds"],obj["max_batches"],obj["batch_interval_seconds"],ca,cert,key,token,
        history,TaskPollReviewPin(**obj["review_pin"]),obj.get("server_guarded_batch",False),obj.get("server_guarded_run",False))


def prepare(config):
    if type(config) is not TaskPollLaunchConfig:
        raise ValueError("validated private configuration required")
    # Load the independently enrolled mTLS certificate and bearer token once.
    # No ambient proxy, credential refresh or database access is introduced.
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version=ssl.TLSVersion.TLSv1_3
    tls.load_verify_locations(cafile=str(_private(str(config.ca))))
    tls.load_cert_chain(str(_private(str(config.certificate))),str(_private(str(config.key))),password="")
    token=_read(_private(str(config.token_file)),4097).decode("utf-8").removesuffix("\n")
    _validate_run(token,None)
    journal=NativeTaskClaimJournal(config.history_file)
    supervisor=NativeTaskPollSupervisor(port=config.port,tls=tls,project=config.project,
        task_ids=list(config.task_ids),max_rounds=config.max_rounds,interval_seconds=config.interval_seconds,
        journal=journal,review_pin=config.review_pin,max_batches=config.max_batches,
        batch_interval_seconds=config.batch_interval_seconds,server_guarded_batch=config.server_guarded_batch,
        server_guarded_run=config.server_guarded_run)
    return supervisor,journal,token


def check(config):
    """Only local TLS/configuration and journal startup gate, no network call."""
    _,journal,_=prepare(config)
    with journal.supervision():
        return dict(configuration_valid=True,startup_gate_clear=True,native_authorization_checked=False,
                    dispatch_enabled=False)


async def serve(config):
    supervisor,_,token=prepare(config)
    stop=asyncio.Event()
    loop=asyncio.get_running_loop()
    installed=[]
    try:
        for sig in (signal.SIGTERM,signal.SIGINT):
            loop.add_signal_handler(sig,stop.set)
            installed.append(sig)
        try:
            await supervisor.run(token,stop=stop)
        except TaskClaimPollError:
            # Aggregate state is safe for host logs. Detailed native evidence
            # stays in the private review path, not in stdout.
            pass
        return supervisor.status()
    finally:
        for sig in installed:
            loop.remove_signal_handler(sig)


def main(argv=None):
    parser=argparse.ArgumentParser(description="Private bounded native task poll supervisor")
    parser.add_argument("command",choices=("check","run"))
    parser.add_argument("--config",required=True)
    args=parser.parse_args(argv)
    try:
        config=load_config(args.config)
        result=check(config) if args.command=="check" else asyncio.run(serve(config))
        print(json.dumps(result,separators=(",",":")),flush=True)
        return 0 if args.command=="check" or result["state"] in ("stopped","batch_limit") else 2
    except Exception:
        # Do not echo paths, tokens, project or remote response text.
        parser.exit(2,"Native task poll configuration or startup failed; inspect private journal\n")


if __name__=="__main__":
    raise SystemExit(main())
