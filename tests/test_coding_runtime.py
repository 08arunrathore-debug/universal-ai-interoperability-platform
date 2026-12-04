import asyncio
import os
from pathlib import Path
import tempfile
import unittest

from platform_core.coding_runtime import IsolatedCodingRuntime, RuntimeUnavailable


class RuntimeValidationTests(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_paths_and_missing_runtime_fail_closed(self):
        runtime = IsolatedCodingRuntime(bwrap='/missing/uaip-bwrap')
        for path in ('../host', '/etc/passwd', 'a/../b', 'a//b', 'a\\b'):
            with self.assertRaises(ValueError): await runtime.run({path:'x'}, ['true'])
        for timeout in (True, 0, 91):
            with self.assertRaises(ValueError): await runtime.run({}, ['true'], timeout_seconds=timeout)
        with self.assertRaises(RuntimeUnavailable):
            await runtime.run({}, ['/bin/true'])


@unittest.skipUnless(os.environ.get('UAIP_RUN_SANDBOX_TESTS') == '1', 'requires Linux Bubblewrap namespaces; opt in')
class RealRuntimeTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_coding_and_containment(self):
        runtime = IsolatedCodingRuntime()
        with tempfile.TemporaryDirectory() as directory:
            sentinel = Path(directory) / 'private.txt'; sentinel.write_text('host-secret')
            code = """import os,socket
from pathlib import Path
assert not Path(HOST_SENTINEL).exists()
assert 'UAIP_HOST_SECRET' not in os.environ
try:
    Path('/escape.txt').write_text('no')
except OSError:
    pass
else:
    raise AssertionError('root filesystem writable')
try:
    socket.create_connection(('1.1.1.1',443),timeout=.1)
except OSError:
    pass
else:
    raise AssertionError('network escaped')
Path('result.txt').write_text('READY')
print('READY')
""".replace('HOST_SENTINEL', repr(str(sentinel)))
            os.environ['UAIP_HOST_SECRET'] = 'must-not-cross'
            try:
                result = await runtime.run({'job.py':code}, ['/usr/bin/python3','-I','-B','job.py'])
            finally:
                del os.environ['UAIP_HOST_SECRET']
        self.assertEqual(result['exit_code'],0, result['stderr'])
        self.assertEqual(result['files']['result.txt'],'READY')
        self.assertEqual(result['stdout'].strip(),'READY')

    async def test_symlink_output_and_deadline_are_rejected(self):
        runtime = IsolatedCodingRuntime()
        with self.assertRaises(RuntimeUnavailable):
            await runtime.run({}, ['/bin/sh','-c','ln -s /usr/bin/true escape'])
        with self.assertRaises(RuntimeUnavailable):
            await runtime.run({}, ['/usr/bin/python3','-c','import time; time.sleep(30)'], timeout_seconds=1)

    async def test_output_limit_and_cancellation_reap_process(self):
        runtime = IsolatedCodingRuntime()
        with self.assertRaises(RuntimeUnavailable):
            await runtime.run({}, ['/usr/bin/python3','-c', 'print("x"*2000000)'])
        task = asyncio.create_task(runtime.run({}, ['/usr/bin/python3','-c','import time; time.sleep(30)']))
        await asyncio.sleep(.1); task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task

    async def test_workspace_has_a_real_storage_limit(self):
        with self.assertRaises(RuntimeUnavailable):
            await IsolatedCodingRuntime().run({}, ['/usr/bin/python3', '-c',
                "from pathlib import Path; [(Path(str(i)).write_bytes(b'x'*1000000)) for i in range(32)]"])
