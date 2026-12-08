import tempfile,unittest,pathlib,hashlib
from odm_patch import patch,props,VALUES,PART_SIZE,FS_SIZE
from ext_reader import Ext4
from incremental import footer_descriptor
from alpha64_sign import I,index,descriptors
ROOT=pathlib.Path(__file__).resolve().parent
class ODMTests(unittest.TestCase):
    def test_actual_odm(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst=pathlib.Path(tmp)/'odm.fs.img';r=patch(ROOT/'odm-reference.img',dst)
            self.assertEqual(r['retained_entries'],37)
            self.assertEqual(dst.stat().st_size,FS_SIZE)
            self.assertEqual(r['new_filesystem_sha256'],'c9855e32e69be6cb9888f1ae9b4ec9ba6bda693bc86f512a921ed9f41c6fafaa')
            with Ext4(dst) as e:self.assertTrue(all(props(b''.join(e.data(e.lookup('/etc/build.prop'))))[k]==v for k,v in VALUES.items()))
    def test_original_footer(self):
        self.assertEqual(footer_descriptor(ROOT/'odm-reference.img','odm'),index(descriptors((I/'vbmeta.stock.bin').read_bytes()))[(1,'odm')])
    def test_wrong_source_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'wrong';p.write_bytes(b'wrong');out=p.with_suffix('.out')
            with self.assertRaises(RuntimeError):patch(p,out)
            self.assertFalse(out.exists())
if __name__=='__main__':unittest.main()
