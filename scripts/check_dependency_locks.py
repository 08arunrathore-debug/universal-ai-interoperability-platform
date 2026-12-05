"""Fail when reviewed lock hashes or their declared inputs have changed."""
import json
from pathlib import Path
from refresh_dependency_locks import digest,inputs


def check(root):
    manifest=json.loads((root/'dependency-locks/manifest.json').read_text())
    expected={'schema','generator','inputs','outputs'}
    if set(manifest)!=expected or manifest['schema']!='uaip.dependency-locks.v1':
        raise ValueError('invalid dependency lock manifest')
    actual={str(path.relative_to(root)):digest(path) for path in inputs(root)}
    if actual!=manifest['inputs']: raise ValueError('dependency inputs changed; regenerate and review locks')
    if set(manifest['outputs'])!={'dev.txt','orchestration.txt','audit.txt'}: raise ValueError('missing dependency locks')
    for name,expected_hash in manifest['outputs'].items():
        if digest(root/'dependency-locks'/name)!=expected_hash: raise ValueError('dependency lock changed; regenerate manifest')


if __name__=='__main__':
    check(Path(__file__).resolve().parents[1]); print('Dependency lock inputs and hashes match.')
