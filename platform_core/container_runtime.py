"""Optional local Docker coding isolation with aggregate cgroup resource limits."""
import asyncio
from contextvars import ContextVar
import json
import os
from pathlib import Path
import re
import signal
import tempfile
from uuid import uuid4

from .coding_runtime import IsolatedCodingRuntime,RuntimeUnavailable

_job=ContextVar('uaip_container_job',default=None)


class ContainerCodingRuntime(IsolatedCodingRuntime):
    def __init__(self,image,*,docker='/usr/bin/docker'):
        super().__init__()
        if (not isinstance(image,str) or not re.fullmatch(r'(?:[A-Za-z0-9._:/-]+@)?sha256:[a-f0-9]{64}',image)
                or not Path(docker).is_absolute()):
            raise ValueError('explicit immutable image digest and absolute Docker binary required')
        self.image,self.docker=image,docker
        self.helper=Path(__file__).with_name('coding_worker.py').resolve()
        if ',' in str(self.helper): raise ValueError('runtime helper path cannot contain commas')

    def _docker(self,configuration):
        return [self.docker,'--host','unix:///var/run/docker.sock','--config',configuration]

    async def _control(self,args,*,allow_missing=False):
        process=None
        readers=[]
        try:
            async with asyncio.timeout(10):
                process=await asyncio.create_subprocess_exec(*args,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
                    start_new_session=True,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                async def bounded(stream):
                    chunks,total=[],0
                    while chunk := await stream.read(65536):
                        total += len(chunk)
                        if total > 1048576:
                            raise RuntimeUnavailable('container control output rejected')
                        chunks.append(chunk)
                    return b''.join(chunks)
                readers=[asyncio.create_task(bounded(process.stdout)),asyncio.create_task(bounded(process.stderr))]
                stdout,stderr=await asyncio.gather(*readers)
                await process.wait()
                if process.returncode and not (allow_missing and b'No such container' in stderr):
                    raise RuntimeUnavailable('local container control unavailable')
                return stdout
        except (OSError,TimeoutError):
            raise RuntimeUnavailable('local container control unavailable') from None
        finally:
            if process is not None and process.returncode is None:
                try: os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError: pass
            for reader in readers:
                if not reader.done(): reader.cancel()
            if readers: await asyncio.gather(*readers,return_exceptions=True)
            if process is not None:
                await process.communicate()

    async def _check(self,configuration):
        raw=await self._control([*self._docker(configuration),'info','--format','{{json .}}'])
        try:
            value=json.loads(raw)
            if (value.get('OSType')!='linux' or value.get('CgroupVersion')!='2'
                    or any(value.get(key) is not True for key in ('MemoryLimit','SwapLimit','CpuCfsQuota','PidsLimit'))
                    or not any('name=seccomp' in item and 'profile=builtin' in item for item in value.get('SecurityOptions',[]))):
                raise ValueError('required isolation controls unavailable')
        except (ValueError,TypeError,AttributeError):
            raise RuntimeUnavailable('local cgroup v2, resource limits and default seccomp are required') from None

    def _create_command(self,seconds):
        job=_job.get()
        if job is None: raise RuntimeUnavailable('container job context missing')
        return [*self._docker(job['configuration']),'create','--pull=never','--name',job['name'],'-i',
            '--network=none','--read-only','--user','65534:65534','--cap-drop=ALL',
            '--security-opt=no-new-privileges','--pids-limit=64','--memory=512m','--memory-swap=512m','--cpus=1',
            '--ulimit','nofile=64:64','--ulimit','fsize=1048576:1048576','--ulimit','core=0:0',
            '--ulimit',f'cpu={seconds}:{seconds}',
            '--tmpfs','/work:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=65534,gid=65534',
            '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=4m,mode=0700,uid=65534,gid=65534',
            '--tmpfs','/home:rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=65534,gid=65534',
            '--workdir','/work','--env','HOME=/home','--env','LANG=C.UTF-8',
            '--mount',f'type=bind,src={self.helper},dst=/runner.py,readonly',
            '--entrypoint','/usr/local/bin/python3',self.image,'-I','-B','/runner.py']

    async def _prepare(self,seconds):
        job=_job.get()
        if job is None: raise RuntimeUnavailable('container job context missing')
        # Caller cancellation must not interrupt a daemon-side create request.
        # Await bounded create settlement even on deadline/cancellation, then
        # the outer run finally removes the generated name.
        raw=await self._settle(self._control(self._create_command(seconds)))
        container_id=raw.strip()
        if not re.fullmatch(rb'[a-f0-9]{64}',container_id):
            raise RuntimeUnavailable('invalid created container identity')
        job['id']=container_id.decode('ascii')

    def _command(self,seconds):
        job=_job.get()
        if job is None or 'id' not in job:
            raise RuntimeUnavailable('prepared container identity required')
        # Starting an already-created container cannot create another job
        # after cleanup observes the name absent.
        return [*self._docker(job['configuration']),'start','--attach','--interactive',job['id']]

    async def _cleanup_job(self,job):
        """Remove only the generated job name and verify the daemon inventory."""
        command=self._docker(job['configuration'])
        name=job['name']
        # Explicit cleanup owns removal instead of racing Docker's --rm.
        # A killed start client may leave the already-created container running.
        absent=0
        for attempt in range(6):
            await self._control([*command,'container','rm','--force',name],allow_missing=True)
            remaining=await self._control([*command,'container','ls','--all',
                '--format','{{.Names}}'])
            # Compare exact names locally rather than relying on daemon regex
            # filtering. Require two observations separated by a quiet interval.
            if name.encode() not in remaining.splitlines():
                absent += 1
                if absent == 2:
                    return
            else:
                absent = 0
            if attempt<5:
                await asyncio.sleep(0.25)
        raise RuntimeUnavailable('local container cleanup not verified')

    @staticmethod
    async def _settle(operation):
        # Keep daemon mutation and its configuration alive until completion,
        # including repeated caller cancellation.
        task=asyncio.create_task(operation)
        cancelled=False
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled=True
        result=task.result()
        if cancelled:
            raise asyncio.CancelledError
        return result

    async def _finish_cleanup(self,job):
        await self._settle(self._cleanup_job(job))

    async def run(self,files,argv,*,stdin='',timeout_seconds=30):
        with tempfile.TemporaryDirectory(prefix='uaip-docker-config-') as configuration:
            job={'configuration':configuration,'name':'uaip-code-'+str(uuid4())}; token=_job.set(job)
            checked=False
            try:
                await self._check(configuration)
                checked=True
                return await super().run(files,argv,stdin=stdin,timeout_seconds=timeout_seconds)
            finally:
                try:
                    if checked: await self._finish_cleanup(job)
                finally: _job.reset(token)
