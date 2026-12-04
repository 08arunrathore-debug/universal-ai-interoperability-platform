"""Payload-bound adapter from approved coding actions to the isolated runtime."""
from .coding_runtime import IsolatedCodingRuntime, _relative


class CodingAction:
    def __init__(self, runtime):
        if not isinstance(runtime, IsolatedCodingRuntime):
            raise TypeError('an isolated coding runtime is required')
        self.runtime = runtime

    def validate(self, payload):
        if set(payload) != {'files','argv','stdin','timeout_seconds'}:
            raise ValueError('exact coding payload required')
        if not isinstance(payload['files'], dict) or len(payload['files']) > 64:
            raise ValueError('invalid coding files')
        total = 0
        for name, text in payload['files'].items():
            _relative(name)
            if not isinstance(text, str):
                raise ValueError('text files required')
            total += len(text.encode())
        if total > 1048576:
            raise ValueError('coding files too large')
        args = payload['argv']
        if (not isinstance(args,list) or not 1 <= len(args) <= 32 or not args[0]
                or any(not isinstance(arg,str) or '\x00' in arg or len(arg.encode()) > 8192 for arg in args)):
            raise ValueError('invalid coding command')
        if not isinstance(payload['stdin'],str) or len(payload['stdin'].encode()) > 65536:
            raise ValueError('invalid coding input')
        if type(payload['timeout_seconds']) is not int or not 1 <= payload['timeout_seconds'] <= 85:
            raise ValueError('invalid coding deadline')

    async def execute(self, payload):
        self.validate(payload)
        return await self.runtime.run(payload['files'],payload['argv'],stdin=payload['stdin'],
                                      timeout_seconds=payload['timeout_seconds'])
