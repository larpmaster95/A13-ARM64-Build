import unittest, sys, csv, gzip, struct, tempfile, re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import mtk, check_system

class Device(unittest.TestCase):
    def test_layout(self):
        with (ROOT/'reference/layout.csv').open() as f:
            parts={r['Partition']:r for r in csv.DictReader(f)}
        fstab=(ROOT/'rootdir/fstab.mt8121').read_text()
        mounts={l.split()[1]:l.split()[0] for l in fstab.splitlines() if l.startswith('/')}
        self.assertEqual(mounts,{m:parts[p]['ADB mapping'] for m,p in
            [('/system','ANDROID'),('/data','USRDATA'),('/cache','CACHE')]})
        b=(ROOT/'BoardConfig.mk').read_text()
        for android,mt in [('SYSTEM','ANDROID'),('BOOT','BOOTIMG'),('RECOVERY','RECOVERY')]:
            limit=int(re.search('BOARD_'+android+'IMAGE_PARTITION_SIZE := ([0-9]+)',b)[1])
            self.assertEqual(limit,int(parts[mt]['ADB bytes']))
            self.assertEqual(limit,check_system.LIMIT if android=='SYSTEM' else mtk.LIMIT)
        self.assertNotIn('formattable',fstab)
    def test_mtk(self):
        h=bytearray(2048)
        struct.pack_into('<8s8I',h,0,b'ANDROID!',0,0x10008000,0,0x11000000,0,0x10f00000,0x10000100,2048)
        k=mtk.header(b'KERNEL',b'test')+b'test'
        r=gzip.compress(b'070701'+bytes(200))
        image=mtk.pack(h,k,mtk.header(b'ROOTFS',r),r)
        self.assertEqual(image,mtk.pack(*mtk.split(image)))
        with self.assertRaises(ValueError):
            mtk.split(image[:4050])
        with self.assertRaises(ValueError):
            mtk.pack(h,k,mtk.header(b'RECOVERY',r),r)
    def test_sparse(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'sparse'
            p.write_bytes(struct.pack('<IHHHHIIII',0xed26ff3a,1,0,28,12,4096,400000,1,0))
            self.assertGreater(check_system.expanded(p),check_system.LIMIT)
    def test_reference(self):
        with (ROOT/'reference/graphics.csv').open() as f:
            rows=list(csv.reader(f))[1:]
        self.assertEqual(len({r[1] for r in rows}),631)
        self.assertEqual(len(rows),907)

class Providers(unittest.TestCase):
    def test_names(self):
        from provider_names import valid
        with (ROOT/'reference/graphics.csv').open() as f:
            names={p for row in list(csv.reader(f))[1:] for p in row[3].split(' | ')}
        self.assertIn('libstdc++.so',names)
        self.assertTrue(all(map(valid,names)))
        self.assertFalse(valid('lib/../x.so'))
