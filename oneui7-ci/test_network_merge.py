import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import network_merge as n
class TestNetwork(unittest.TestCase):
 def test_patch(self):
  self.assertEqual(len(n.load_patch()),10)
 def test_deps(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); a=p/'system';b=p/'apex';w=p/'work';w.mkdir()
   for x in (a,b):(x/'lib64').mkdir(parents=True)
   f={'bin/bpfloader':b'\x7fELFtest'}
   with patch.object(n,'needed',return_value=['libbpf.so','libc.so']):
    with self.assertRaisesRegex(RuntimeError,'libbpf.so'):n.check_dependencies(f,a,b,w)
    self.assertEqual(json.loads((w/'dependency-report.json').read_text())['missing'],{'bin/bpfloader':['libbpf.so']})
    (a/'lib64/libbpf.so').touch()
    self.assertEqual(n.check_dependencies(f,a,b,w),{'bin/bpfloader':['libbpf.so','libc.so']})
 def test_preserve_mode(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d); f=p/'x';f.write_bytes(b'original');f.chmod(0o755)
   n.replace(p,'x',b'new');self.assertEqual(f.read_bytes(),b'new');self.assertEqual(f.stat().st_mode&0o777,0o755)
if __name__=='__main__':unittest.main()
