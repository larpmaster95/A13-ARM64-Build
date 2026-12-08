import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import usb_restore as u
class Tests(unittest.TestCase):
    def test_reference(self):
        b=u.reference(); self.assertEqual(len(b),5674); self.assertEqual(u.sha(b),u.REFERENCE_SHA)
        self.assertNotIn(b'functions/mtp.gs0',b); self.assertNotIn(b'functions/ptp.gs1',b)
        self.assertIn(b'rm /config/usb_gadget/g1/configs/b.1/f5',b)
        self.assertEqual(u.sha(b+b'\n'*(7690-len(b))),'bc4c0c7c1493c3a7b3e497fe52504be7cfa4d0ee966c46025dc858d3240af262')
    def test_restore(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); p=root/u.TARGET; p.parent.mkdir(parents=True); p.write_bytes(b'donor config'); c=root/u.COMPANION; c.write_bytes(b'donor USB init'); p.chmod(0o640)
            result=u.restore(root); self.assertEqual(p.read_bytes(),u.reference()); self.assertEqual(c.read_bytes(),b'donor USB init'); self.assertEqual(p.stat().st_mode&0o777,0o640); self.assertFalse(result['companion_changed'])
            self.assertEqual(u.restore(root)['before_sha256'],u.REFERENCE_SHA)
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); p=root/u.TARGET; p.parent.mkdir(parents=True); target=root/'unrelated'; target.write_bytes(b'unchanged'); p.symlink_to(target); (root/u.COMPANION).write_bytes(b'other')
            self.assertRaises(RuntimeError,u.restore,root); self.assertEqual(target.read_bytes(),b'unchanged')
    def test_invalid_reference(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'bad';p.write_bytes(b'wrong')
            with patch.object(u,'REFERENCE',p): self.assertRaises(RuntimeError,u.reference)
if __name__=='__main__':unittest.main()
