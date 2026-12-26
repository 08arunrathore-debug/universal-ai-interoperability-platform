import asyncio
import os
import unittest
from unittest.mock import AsyncMock, Mock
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


    async def test_cleanup_verifies_inventory_and_retries_only_remaining_job(self):
        runtime = ContainerCodingRuntime('sha256:' + 'a'*64)
        runtime._control = AsyncMock(side_effect=[b'', b'uaip-code-fixture\n', b'', b'other-job\n', b'', b''])
        job = dict(configuration='/tmp/fixture',name='uaip-code-fixture')
        await runtime._cleanup_job(job)
        calls = runtime._control.await_args_list
        self.assertEqual(len(calls),6)
        self.assertEqual(calls[0].args[0][-4:],['container','rm','--force',job['name']])
        self.assertEqual(calls[1].args[0][-2:],['--format','{{.Names}}'])

    async def test_cleanup_remaining_container_fails_closed(self):
        runtime = ContainerCodingRuntime('sha256:' + 'a'*64)
        runtime._control = AsyncMock(side_effect=[b'',b'uaip-code-fixture']*6)
        with self.assertRaisesRegex(RuntimeUnavailable,'cleanup not verified'):
            await runtime._cleanup_job(dict(configuration='/tmp/fixture',name='uaip-code-fixture'))
        self.assertEqual(runtime._control.await_count,12)

    async def test_create_settles_before_cleanup_on_repeated_cancellation(self):
        runtime = ContainerCodingRuntime('sha256:' + 'a'*64)
        runtime._check = AsyncMock()
        started, release, created, cleaned = (asyncio.Event() for _ in range(4))
        async def control(args):
            self.assertIn('create', args)
            started.set()
            await release.wait()
            created.set()
            return b'a'*64+b'\n'
        async def cleanup(job):
            self.assertTrue(created.is_set())
            self.assertTrue(job['name'].startswith('uaip-code-'))
            cleaned.set()
        runtime._control = control
        runtime._cleanup_job = cleanup
        runtime._command = Mock(side_effect=AssertionError('cancelled create started a container'))
        task = asyncio.create_task(runtime.run({}, ['true']))
        await started.wait()
        task.cancel()
        await asyncio.sleep(0)
        task.cancel()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        self.assertFalse(cleaned.is_set())
        release.set()
        with self.assertRaises(asyncio.CancelledError): await task
        self.assertTrue(cleaned.is_set())
        runtime._command.assert_not_called()

    async def test_start_uses_only_precreated_identity(self):
        from platform_core.container_runtime import _job
        runtime = ContainerCodingRuntime('sha256:' + 'a'*64)
        job = dict(configuration='/tmp/fixture', name='uaip-code-fixture')
        token = _job.set(job)
        try:
            runtime._control = AsyncMock(return_value=b'b'*64+b'\n')
            with self.assertRaises(RuntimeUnavailable): runtime._command(30)
            await runtime._prepare(30)
            create = runtime._control.await_args.args[0]
            self.assertIn('create', create)
            self.assertIn('--network=none', create)
            self.assertIn('--read-only', create)
            self.assertEqual(runtime._command(30)[-4:],
                ['start','--attach','--interactive','b'*64])
        finally:
            _job.reset(token)

    async def test_invalid_input_does_not_create_container(self):
        runtime = ContainerCodingRuntime('sha256:' + 'a'*64)
        runtime._check = AsyncMock()
        runtime._prepare = AsyncMock()
        runtime._cleanup_job = AsyncMock()
        with self.assertRaises(ValueError): await runtime.run({}, [])
        runtime._prepare.assert_not_awaited()

    async def test_repeated_cancellation_waits_for_cleanup(self):
        runtime = ContainerCodingRuntime('sha256:' + 'a'*64)
        started, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()
        async def cleanup(job):
            started.set()
            await release.wait()
            finished.set()
        runtime._cleanup_job = cleanup
        task = asyncio.create_task(runtime._finish_cleanup({}))
        await started.wait()
        task.cancel()
        await asyncio.sleep(0)
        task.cancel()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        release.set()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(finished.is_set())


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
        await self.assert_no_jobs()

    async def assert_no_jobs(self):
        process = await asyncio.create_subprocess_exec('/usr/bin/docker','--host','unix:///var/run/docker.sock',
            'container','ls','--all','--quiet','--filter','name=^/uaip-code-',
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        stdout,stderr = await process.communicate()
        self.assertEqual(process.returncode,0,stderr.decode(errors='replace'))
        self.assertEqual(stdout.strip(),b'')


    async def test_deadline_and_cancellation_cleanup(self):
        from platform_core.container_runtime import _job
        class Recording(ContainerCodingRuntime):
            def _command(self, seconds):
                self.name = _job.get()['name']
                return super()._command(seconds)
        runtime = Recording(os.environ['UAIP_CONTAINER_IMAGE'])
        args = ['/usr/local/bin/python3','-c','import time; time.sleep(60)']
        with self.assertRaises(RuntimeUnavailable): await runtime.run({}, args, timeout_seconds=1)
        await self.assert_no_jobs()
        task = asyncio.create_task(runtime.run({}, args))
        await asyncio.sleep(1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        process = await asyncio.create_subprocess_exec('/usr/bin/docker','--host','unix:///var/run/docker.sock',
            'container','inspect',runtime.name, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        self.assertNotEqual(await process.wait(), 0)
        await self.assert_no_jobs()

    async def test_cancel_during_real_create_settlement(self):
        runtime = self.runtime()
        original = runtime._control
        created, release = asyncio.Event(), asyncio.Event()
        async def control(args, **kwargs):
            result = await original(args, **kwargs)
            if 'create' in args:
                created.set()
                await release.wait()
            return result
        runtime._control = control
        task = asyncio.create_task(runtime.run({}, ['/usr/local/bin/python3','-c','pass']))
        try:
            await asyncio.wait_for(created.wait(), 10)
            task.cancel()
            await asyncio.sleep(0)
            self.assertFalse(task.done())
        finally:
            release.set()
            if not task.done(): task.cancel()
            with self.assertRaises(asyncio.CancelledError): await task
        await self.assert_no_jobs()

    async def test_native_approved_coding_real_container(self):
        """Exercise the native lifecycle against a SQL fixture and real Docker."""
        from platform_core.context_store import AccessDenied, Conflict
        from platform_core.postgres_coding_actions import PostgresCodingActions, KIND
        from test_postgres_approved_actions import ExternalActionTests

        fixture = ExternalActionTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        images = {("t", "p"): os.environ["UAIP_CONTAINER_IMAGE"]}
        review = PostgresCodingActions(fixture.db, images)
        worker = PostgresCodingActions(fixture.db, images, execution_enabled=True)
        payload = {"files": {"job.py": "from pathlib import Path\nPath('result.txt').write_text('READY')\n"},
                   "argv": ["/usr/local/bin/python3", "-I", "-B", "job.py"],
                   "stdin": "", "timeout_seconds": 15}
        ident = review.submit(fixture.a, "p", KIND, payload, "native-real")["action_id"]
        binding = review.preview(fixture.r, "p", ident, "worker")["approval_binding"]
        with self.assertRaises(AccessDenied):
            await worker.run(fixture.w, "p", ident, approval_binding=binding)
        await self.assert_no_jobs()
        review.decide(fixture.r, "p", ident, "worker", approval_binding=binding, approved=True)
        result = await worker.run(fixture.w, "p", ident, approval_binding=binding)
        self.assertEqual(result["result"]["exit_code"], 0)
        self.assertEqual(result["result"]["files"]["result.txt"], "READY")
        self.assertEqual(result["result"]["network"], "disabled")
        self.assertEqual(result["trust_level"], "untrusted")
        self.assertEqual(review.get(fixture.a, "p", ident)["status"], "completed")
        with self.assertRaises(Conflict):
            await worker.run(fixture.w, "p", ident, approval_binding=binding)
        await self.assert_no_jobs()
