"""Explicitly regenerate hash locks with an operator-installed uv binary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

_ROOT=Path(__file__).resolve().parents[1]
_TARGETS={'dev.txt':['requirements-dev.txt'],
          'orchestration.txt':['requirements-dev.txt','requirements-orchestration.txt'],
          'audit.txt':['dependency-locks/audit.in']}


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs(root):
    return sorted([*root.glob('requirements-*.txt'),root/'dependency-locks/audit.in',root/'scripts/refresh_dependency_locks.py'])


def refresh(binary):
    binary=Path(binary).resolve()
    if not binary.is_file(): raise ValueError('absolute uv binary required')
    with tempfile.TemporaryDirectory(prefix='uaip-lock-') as temporary:
        environment={'PATH':os.defpath,'HOME':temporary,'UV_CACHE_DIR':temporary+'/cache'}
        version=subprocess.check_output([str(binary),'--version'],env=environment,text=True).strip()
        # Work in a temporary output directory. Publish only after all resolutions succeed.
        generated={}
        for name,sources in _TARGETS.items():
            output=Path(temporary)/name
            subprocess.run([str(binary),'pip','compile','--universal','--python-version','3.11','--python',sys.executable,'--no-python-downloads','--no-build',
                '--generate-hashes','--no-header','--no-annotate','--default-index','https://pypi.org/simple',
                '--output-file',str(output),*sources],cwd=_ROOT,env=environment,check=True,stdout=subprocess.DEVNULL)
            generated[name]=output.read_bytes()
        manifest={'schema':'uaip.dependency-locks.v1','generator':version,
                  'inputs':{str(path.relative_to(_ROOT)):digest(path) for path in inputs(_ROOT)},
                  'outputs':{name:hashlib.sha256(raw).hexdigest() for name,raw in generated.items()}}
        for name,raw in generated.items(): (_ROOT/'dependency-locks'/name).write_bytes(raw)
        (_ROOT/'dependency-locks/manifest.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--uv',required=True,type=Path)
    refresh(parser.parse_args().uv)
