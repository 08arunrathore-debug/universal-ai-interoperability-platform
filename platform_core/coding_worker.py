"""Internal sandbox helper. Executed only inside a bounded Bubblewrap namespace."""
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys


def main():
    request = json.loads(sys.stdin.buffer.read(8000000))
    for name, content in request['files'].items():
        path = Path('/work') / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
    # A regular input file avoids deadlocking on a child that never reads stdin.
    with open('/tmp/job-input', 'w+b') as input_file:
        input_file.write(request['stdin'].encode()); input_file.seek(0)
        child = subprocess.Popen(request['argv'], stdin=input_file, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        selector = selectors.DefaultSelector()
        selector.register(child.stdout, selectors.EVENT_READ, 'stdout')
        selector.register(child.stderr, selectors.EVENT_READ, 'stderr')
        output = {'stdout':bytearray(), 'stderr':bytearray()}
        while selector.get_map():
            for key, _ in selector.select(1):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj); key.fileobj.close(); continue
                output[key.data].extend(chunk)
                if len(output[key.data]) > 1048576:
                    raise ValueError('output limit')
        code = child.wait()
    files, total, entries = {}, 0, 0
    stack = [Path('/work')]
    while stack:
        parent = stack.pop()
        for path in parent.iterdir():
            entries += 1
            if entries > 128 or path.is_symlink():
                raise ValueError('unsafe workspace output')
            if path.is_dir():
                stack.append(path); continue
            if not path.is_file() or path.stat().st_nlink != 1:
                raise ValueError('unsafe workspace output')
            total += path.stat().st_size
            if total > 1048576 or len(files) >= 64:
                raise ValueError('workspace output limit')
            files[path.relative_to('/work').as_posix()] = path.read_text(encoding='utf-8')
    print(json.dumps({'exit_code':code, 'stdout':output['stdout'].decode('utf-8', errors='replace'),
                      'stderr':output['stderr'].decode('utf-8', errors='replace'), 'files':files}, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Input, source and subprocess diagnostics never appear in helper errors.
        print('Sandbox job or output rejected', file=sys.stderr)
        sys.exit(125)
