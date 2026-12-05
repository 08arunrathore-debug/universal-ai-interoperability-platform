"""Build a reproducible source bundle from the current committed Git tree."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess


def build(root, destination):
    root=Path(root).resolve(); destination=Path(destination)
    commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    # Git archive includes tracked committed files only, excluding .git and
    # untracked runtime files. Committed files still require secret review.
    destination.mkdir(mode=0o700,parents=True,exist_ok=True)
    output=destination/'uaip-source.tar.gz'
    try:
        with output.open('xb') as file:
            with gzip.GzipFile(filename='',mode='wb',fileobj=file,mtime=0) as compressed:
                process=subprocess.Popen(['git','archive','--format=tar',commit],cwd=root,stdout=subprocess.PIPE)
                try:
                    while chunk:=process.stdout.read(65536): compressed.write(chunk)
                    if process.wait()!=0: raise RuntimeError('source archive unavailable')
                finally:
                    if process.poll() is None: process.kill()
                    process.wait(); process.stdout.close()
        digest=hashlib.sha256(output.read_bytes()).hexdigest()
        manifest={'schema':'uaip.release.v1','commit':commit,'artifact':output.name,'sha256':digest}
        with (destination/'release-manifest.json').open('x') as file:
            json.dump(manifest,file,sort_keys=True); file.write('\n')
        return manifest
    except Exception:
        # Leave any existing files untouched; an incomplete new bundle must not
        # be mistaken for a successful release. Caller uses a fresh destination.
        raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True,type=Path)
    arguments=parser.parse_args()
    build(Path(__file__).resolve().parents[1],arguments.output)
