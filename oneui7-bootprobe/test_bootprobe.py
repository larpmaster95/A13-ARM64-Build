import unittest, pathlib, hashlib
from bootprobe_patch import patch_rc,ROOT,DIRECTIVE
class Test(unittest.TestCase):
 def setUp(self):self.original=(ROOT/'reference-netbpfload.rc').read_bytes()
 def test_real_rc(self):
  self.assertEqual(hashlib.sha256(self.original).hexdigest(),'9081b63987fa6740c6d723688e03b7e2afb7090568230ee2904b4b0b2ed6ffc3')
  new=patch_rc(self.original)
  a,b=self.original.splitlines(),new.splitlines();self.assertEqual(len(a),len(b));diff=[(x,y) for x,y in zip(a,b) if x!=y];self.assertEqual(len(diff),1);self.assertEqual(diff[0][0],DIRECTIVE);self.assertTrue(diff[0][1].startswith(b'    # A13 diagnostic: '));self.assertIn(b'service bpfloader /system/bin/bpfloader',new)
 def test_reject_wrong_revision(self):
  with self.assertRaises(ValueError):patch_rc(self.original+b'\n')
 def test_reject_already_patched(self):
  with self.assertRaises(ValueError):patch_rc(patch_rc(self.original))
if __name__=='__main__':unittest.main()
