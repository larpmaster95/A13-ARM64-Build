import unittest, hashlib, json
from alpha63_integrate import I, patch_fstab, TARGETS
from alpha62_super import capacity
class Tests(unittest.TestCase):
    def test_fstab(self):
        for name in ('emmc','mt6833'):
            with self.subTest(name=name):
                data=(I/f'vendor-fstab.{name}.txt').read_bytes().split(b'\n',1)[1]
                new=patch_fstab(data)
                self.assertEqual(len(data),len(new))
                for row in data.splitlines():
                    f=row.split()
                    if f and f[0] in TARGETS:
                        self.assertIn(row.replace(b' ext4 ',b' erofs ',1),new.splitlines())
                    elif row.strip(): self.assertIn(row,new.splitlines())
    def test_reject_unknown(self):
        with self.assertRaises(RuntimeError): patch_fstab(b'system /system ext4 ro wait\n')
    def test_boot(self):
        r=json.loads((I/'boot-draft-report.json').read_text()); b=(I/'boot-OFFLINE-NOT-FLASHABLE.bin').read_bytes()
        self.assertEqual(hashlib.sha256(b).hexdigest(),r['draft_boot_sha256'])
    def test_capacity(self):
        r=json.loads((I/'assembly-report.json').read_text()); self.assertEqual(capacity({n:v['bytes'] for n,v in r['partitions'].items()}),r['aligned_allocation'])
if __name__=='__main__': unittest.main(verbosity=2)
