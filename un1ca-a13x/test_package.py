import tempfile, unittest, zipfile
from pathlib import Path
from package import NAMES, check, publish_parts

class PackagingTest(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path=Path(d.name)

    def fixture(self, model='SM-A136B', missing=None):
        z=zipfile.ZipFile(self.path/'source.zip','w')
        self.addCleanup(z.close)
        z.writestr('build_info.txt',f'model={model}\ndevice=a13x\nos_version=16\nsuper_partition_size=6777995264\nsuper_partition_group=main\nsuper_main_group_size=6773800960\n')
        for part in NAMES:
            if part!=missing:
                z.writestr(part+'.img',b'')
        return z

    def test_metadata(self):
        check(self.fixture())

    def test_wrong_model(self):
        with self.assertRaisesRegex(ValueError,'model'):
            check(self.fixture('SM-A146P'))

    def test_missing_partition(self):
        with self.assertRaisesRegex(ValueError,'vendor'):
            check(self.fixture(missing='vendor'))

    def test_split(self):
        path=self.path/'test.zip'
        data=bytes(range(256))*5
        path.write_bytes(data)
        out=self.path/'out'
        out.mkdir()
        publish_parts(path,out,120)
        self.assertEqual(b''.join(x.read_bytes() for x in sorted(out.iterdir())),data)
