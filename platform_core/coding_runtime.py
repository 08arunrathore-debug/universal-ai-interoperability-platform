"""Linux Bubblewrap coding runtime for trusted, explicitly approved jobs.

This runner has no provider credentials, network, host checkout or HTTP endpoint.
It is an initial OS boundary, not a hardened multi-tenant production sandbox.
"""
import asyncio
import os
import json
from pathlib import Path, PurePosixPath
import signal

from .content_policy import check_content


class RuntimeUnavailable(Exception):
    pass


def _relative(name):
    if (not isinstance(name, str) or not name or len(name) > 256 or '\\' in name
            or '\x00' in name or any(ord(c) < 32 for c in name)):
        raise ValueError('invalid workspace path')
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ('', '.', '..') for part in name.split('/')):
        raise ValueError('workspace paths must be relative and normalized')
    return path


class IsolatedCodingRuntime:
    def __init__(self, *, bwrap='/usr/bin/bwrap', prlimit='/usr/bin/prlimit'):
        # Binary paths are trusted operator configuration, never request fields.
        self.bwrap, self.prlimit = bwrap, prlimit
        for binary in (bwrap, prlimit):
            if not Path(binary).is_absolute():
                raise ValueError('runtime binaries must have absolute paths')

    def _command(self, seconds):
        return [self.bwrap, '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
            '--clearenv', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
            '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
            '--proc', '/proc', '--dev', '/dev', '--remount-ro', '/dev',
            '--size', '4194304', '--tmpfs', '/tmp', '--size', '1048576', '--tmpfs', '/home',
            '--size', '16777216', '--tmpfs', '/work', '--chdir', '/work',
            '--ro-bind', str(Path(__file__).with_name('coding_worker.py').resolve()), '/runner.py',
            '--remount-ro', '/', '--setenv', 'PATH', '/usr/bin:/bin', '--setenv', 'HOME', '/home',
            '--setenv', 'LANG', 'C.UTF-8', '--setenv', 'PYTHONIOENCODING', 'utf-8',
            '--', self.prlimit, '--as=536870912', '--cpu=' + str(seconds), '--nproc=64',
            '--fsize=1048576', '--nofile=64', '--core=0', '--', '/usr/bin/python3', '-I', '-B', '/runner.py']

    async def _prepare(self, seconds):
        """Optional setup after request validation, within the runtime deadline."""

    async def run(self, files, argv, *, stdin='', timeout_seconds=30):
        """Run one approved command in a fresh workspace; return untrusted text.

        Authorization and approval belong to the calling workflow. This method
        intentionally cannot mount a caller-chosen host path or enable network.
        """
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 90:
            raise ValueError('invalid runtime timeout')
        if (not isinstance(argv, list) or not 1 <= len(argv) <= 32
                or any(not isinstance(arg, str) or '\x00' in arg or len(arg.encode()) > 8192 for arg in argv)
                or not argv[0]):
            raise ValueError('invalid command arguments')
        if not isinstance(stdin, str) or len(stdin.encode()) > 65536:
            raise ValueError('invalid standard input')
        if not isinstance(files, dict) or len(files) > 64:
            raise ValueError('at most 64 input files are supported')
        size = 0
        for name, content in files.items():
            _relative(name)
            if not isinstance(content, str):
                raise ValueError('input files must be UTF-8 text')
            size += len(content.encode())
            check_content(name, content)
        if size > 1048576:
            raise ValueError('input workspace exceeds 1 MiB')
        check_content(stdin)
        process = None
        readers = []
        try:
            async with asyncio.timeout(timeout_seconds + 2):
                await self._prepare(timeout_seconds)
                process = await asyncio.create_subprocess_exec(
                    *self._command(timeout_seconds),
                    env={'PATH':'/usr/bin:/bin', 'LANG':'C.UTF-8'}, start_new_session=True,
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                async def read(stream):
                    chunks, total = [], 0
                    while chunk := await stream.read(65536):
                        total += len(chunk)
                        if total > 12000000:
                            raise RuntimeUnavailable('runtime output limit exceeded')
                        chunks.append(chunk)
                    return b''.join(chunks).decode('utf-8', errors='replace')
                async def write():
                    try:
                        process.stdin.write(json.dumps({"files":files, "argv":argv, "stdin":stdin}, ensure_ascii=False).encode())
                        await process.stdin.drain()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    finally:
                        process.stdin.close()
                readers = [asyncio.create_task(read(process.stdout)), asyncio.create_task(read(process.stderr)),
                           asyncio.create_task(write())]
                stdout, stderr, _ = await asyncio.gather(*readers)
                code = await process.wait()
                if code != 0:
                    raise RuntimeUnavailable('sandbox job or output rejected')
                try:
                    result = json.loads(stdout)
                    if (not isinstance(result, dict) or set(result) != {'exit_code','stdout','stderr','files'}
                            or type(result['exit_code']) is not int or not isinstance(result['files'], dict)
                            or len(result['files']) > 64):
                        raise ValueError('invalid runtime result')
                    total = 0
                    for name, content in result['files'].items():
                        _relative(name)
                        if not isinstance(content, str):
                            raise ValueError('invalid runtime result')
                        total += len(content.encode())
                        check_content(name, content)
                    for name in ('stdout','stderr'):
                        if not isinstance(result[name], str) or len(result[name].encode()) > 1048576:
                            raise ValueError('invalid runtime result')
                        check_content(result[name])
                    if total > 1048576:
                        raise ValueError('invalid runtime result')
                except (ValueError, TypeError, KeyError):
                    raise RuntimeUnavailable('sandbox output rejected') from None
                return {**result, 'trust_level':'untrusted', 'network':'disabled'}
        except TimeoutError:
            raise RuntimeUnavailable('runtime deadline exceeded') from None
        except (OSError, UnicodeError):
            raise RuntimeUnavailable('isolated runtime unavailable') from None
        finally:
            if process is not None and process.returncode is None:
                # Kill the namespace launcher and any descendants sharing its group.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            for reader in readers:
                if not reader.done():
                    reader.cancel()
            if readers:
                await asyncio.gather(*readers, return_exceptions=True)
            if process is not None:
                async def discard(stream):
                    while await stream.read(65536):
                        pass
                await asyncio.gather(discard(process.stdout), discard(process.stderr))
                await process.wait()
