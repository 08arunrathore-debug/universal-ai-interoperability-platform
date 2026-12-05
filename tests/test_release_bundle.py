import importlib.util
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

_spec=importlib.util.spec_from_file_location('uaip_build_release',Path(__file__).resolve().parents[1]/'scripts/build_release.py')
_module=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_module)


class ReleaseBundleTests(unittest.TestCase):
    def test_reproducible_committed_source_excludes_runtime_and_dirty_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'source'; root.mkdir()
            def git(*args):
                return subprocess.check_output(['git',*args],cwd=root,stderr=subprocess.DEVNULL)
            git('init'); git('config','user.email','fixture@example.org'); git('config','user.name','Fixture')
            (root/'app.py').write_text('committed')
            git('add','app.py'); git('commit','-m','fixture')
            (root/'app.py').write_text('dirty')
            (root/'private.sqlite').write_text('private-runtime-data')
            first=_module.build(root,Path(directory)/'one')
            second=_module.build(root,Path(directory)/'two')
            self.assertEqual(first,second)
            self.assertEqual((Path(directory)/'one/uaip-source.tar.gz').read_bytes(),(Path(directory)/'two/uaip-source.tar.gz').read_bytes())
            with tarfile.open(Path(directory)/'one/uaip-source.tar.gz') as archive:
                self.assertEqual(archive.getnames(),['app.py'])
                self.assertEqual(archive.extractfile('app.py').read(),b'committed')
            self.assertEqual(json.loads((Path(directory)/'one/release-manifest.json').read_text()),first)
            with self.assertRaises(FileExistsError): _module.build(root,Path(directory)/'one')
