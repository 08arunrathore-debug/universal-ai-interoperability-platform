import asyncio
import os
import unittest
from unittest.mock import AsyncMock
from platform_core.container_runtime import ContainerCodingRuntime
from platform_core.coding_runtime import RuntimeUnavailable


class ContainerValidationTests(unittest.IsolatedAsyncioTestCase):
    def test_requires_immutable_image(self):
        for image in ('python:latest', 'python:3.13', '', 'sha256:bad'):
            with self.assertRaises(ValueError): ContainerCodingRuntime(image)

    async def test_missing_controls_fail_closed(self):
        runtime = ContainerCodingRuntime('sha256:' + 'a'*64)
        runtime._control = AsyncMock(return_value=b'{}')
        with self.assertRaises(RuntimeUnavailable): await runtime.run({}, ['true'])


@unittest.skipUnless(os.environ.get('UAIP_RUN_CONTAINER_TESTS') == '1', 'requires local Docker; opt in')
class RealContainerTests(unittest.IsolatedAsyncioTestCase):
    def runtime(self):
        return ContainerCodingRuntime(os.environ['UAIP_CONTAINER_IMAGE'])

    async def test_real_job_and_kernel_controls(self):
        code = '''import os,socket
from pathlib import Path
assert os.getuid() == 65534
assert Path('/sys/fs/cgroup/memory.max').read_text().strip() == '536870912'
assert Path('/sys/fs/cgroup/pids.max').read_text().strip() == '64'
assert Path('/sys/fs/cgroup/cpu.max').read_text().strip() == '100000 100000'
assert 'NoNewPrivs:\\t1' in Path('/proc/self/status').read_text()
assert 'Seccomp:\\t2' in Path('/proc/self/status').read_text()
assert not Path('/var/run/docker.sock').exists()
assert not Path('/home/arun').exists()
try: Path('/escape').write_text('no')
except OSError: pass
else: raise AssertionError('writable root')
try: socket.create_connection(('1.1.1.1',443),timeout=.1)
except OSError: pass
else: raise AssertionError('network escaped')
Path('result.txt').write_text('READY')
print('READY')
'''
        result = await self.runtime().run({'job.py': code}, ['/usr/local/bin/python3','-I','-B','job.py'])
        self.assertEqual(result['exit_code'], 0, result['stderr'])
        self.assertEqual(result['files']['result.txt'], 'READY')

    async def test_deadline_and_cancellation_cleanup(self):
        from platform_core.container_runtime import _job
        class Recording(ContainerCodingRuntime):
            def _command(self, seconds):
                self.name = _job.get()['name']
                return super()._command(seconds)
        runtime = Recording(os.environ['UAIP_CONTAINER_IMAGE'])
        args = ['/usr/local/bin/python3','-c','import time; time.sleep(60)']
        with self.assertRaises(RuntimeUnavailable): await runtime.run({}, args, timeout_seconds=1)
        task = asyncio.create_task(runtime.run({}, args))
        await asyncio.sleep(1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        process = await asyncio.create_subprocess_exec('/usr/bin/docker','--host','unix:///var/run/docker.sock',
            'container','inspect',runtime.name, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        self.assertNotEqual(await process.wait(), 0)
