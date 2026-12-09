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
# Use virtual sparse images to exercise multi-GiB bounds without allocating GiBs.
import struct, io
from audit_ap import Sparse, View
from lp_reader import parse_metadata
SUPER=6777995264

def metadata(size, physical=1048576, device=SUPER, kind=0):
    g=bytearray(4096)
    struct.pack_into('<II',g,0,0x616c4467,52)
    struct.pack_into('<III',g,40,65536,2,4096)
    g[8:40]=hashlib.sha256(g[:52]).digest()
    partition=struct.pack('<36sIIII',b'system',1,0,1,0)
    extent=struct.pack('<QIQI',size//512,kind,physical//512 if kind==0 else 0,0)
    group=struct.pack('<36sIQ',b'main',0,6773800960)
    dev=struct.pack('<QIIQ36sI',2048,1048576,0,device,b'super',0)
    tables=partition+extent+group+dev
    m=bytearray(128)
    struct.pack_into('<IHHI',m,0,0x414c5030,10,0,128)
    struct.pack_into('<I',m,44,len(tables));m[48:80]=hashlib.sha256(tables).digest()
    offset=0
    for pos,table in zip((80,92,104,116),(partition,extent,group,dev)):
        struct.pack_into('<III',m,pos,offset,1,len(table));offset+=len(table)
    m[12:44]=hashlib.sha256(m).digest()
    slot=(m+tables).ljust(65536,b'\0')
    return bytes(4096)+g+g+slot*4

def virtual(size, **kwargs):
    prefix=metadata(size,**kwargs)
    def read(off,n):return prefix[off:off+n].ljust(n,b'\0')
    return View(SUPER,read)

class TestLargePartitions(unittest.TestCase):
 def test_system_larger_than_2gib(self):
  size=3*1024**3+4096
  _,n,ranges=parse_metadata(virtual(size),'system')
  self.assertEqual(n,size);self.assertEqual(ranges,[(1048576,0,size)])
 def test_large_sparse_random_read(self):
  size=3*1024**3+4096;prefix=metadata(size).ljust(1048576,b'\0');blocks=SUPER//4096
  raw=struct.pack('<I4H4I',0xed26ff3a,1,0,28,12,4096,blocks,2,0)
  raw+=struct.pack('<HHII',0xcac1,0,len(prefix)//4096,12+len(prefix))+prefix
  raw+=struct.pack('<HHII',0xcac2,0,blocks-len(prefix)//4096,16)+b'ABCD'
  p=Sparse(io.BytesIO(raw),len(raw)).partition('system')
  self.assertEqual(p.length,size);p.seek(2*1024**3+3);self.assertEqual(p.read(9),b'DABCDABCD')
  p.seek(-4,2);self.assertEqual(p.read(),b'ABCD')
 def test_extent_outside_super_rejected(self):
  with self.assertRaisesRegex(ValueError,'out-of-bounds'):
   parse_metadata(virtual(SUPER),'system')
 def test_declared_size_mismatch_rejected(self):
  with self.assertRaisesRegex(ValueError,'does not match'):
   parse_metadata(virtual(3*1024**3,device=SUPER+4096),'system')
 def test_oversize_zero_extent_rejected(self):
  with self.assertRaisesRegex(ValueError,'exceeds super'):
   parse_metadata(virtual(SUPER+4096,kind=1),'system')

if __name__=='__main__':unittest.main()
