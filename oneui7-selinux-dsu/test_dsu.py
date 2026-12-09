import io,hashlib,pathlib,tempfile,unittest,zipfile,struct
from dsu_pack import write_entry,verify_zip,footer
from unittest.mock import patch, MagicMock
import transplant
class TestDSU(unittest.TestCase):
 def test_kernel_allowlist(self):
  t=MagicMock();t.getnames.return_value=transplant.MEMBERS;t.getmembers.return_value=[]
  m=MagicMock();m.desc={(1,n):(0,b'desc') for n in transplant.PARTS};m.desc[(2,'boot')]=(0,b'boot')
  with patch.object(transplant,'member',return_value=b'fixture'),patch.object(transplant,'parse_boot',return_value=(None,[b'kernel'],None)),patch.object(transplant,'Meta',return_value=m),patch.object(transplant,'sha') as digest:
   for known in (transplant.V06,transplant.V08):
    digest.return_value=known
    transplant.parse_ap(t,(transplant.V06,transplant.V08))
   digest.return_value='unknown'
   with self.assertRaisesRegex(ValueError,'Unexpected kernel'):transplant.parse_ap(t,(transplant.V06,transplant.V08))
   digest.return_value=transplant.V06
   with self.assertRaisesRegex(ValueError,'Unexpected kernel'):transplant.parse_ap(t,transplant.V08)
 def test_roundtrip(self):
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'test.zip'; data={'system':b'A'*8192,'product':b'B'*4096,'system_ext':b'C'*4096,'odm':b'D'*4096};entries={}
   with zipfile.ZipFile(p,'w') as z:
    for n,b in data.items():entries[n]={'bytes':len(b),'sha256':write_entry(z,n,io.BytesIO(b),len(b))}
   verify_zip(p,entries)
   with zipfile.ZipFile(p) as z:self.assertEqual(z.namelist(),[n+'.img' for n in data]);self.assertEqual(z.read('odm.img'),data['odm'])
 def test_zip64_local_header(self):
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'test.zip';b=b'abc'*4096;old=zipfile.ZIP64_LIMIT
   try:
    zipfile.ZIP64_LIMIT=1024
    with zipfile.ZipFile(p,'w') as z:h=write_entry(z,'system',io.BytesIO(b),len(b))
    verify_zip(p,{'system':{'bytes':len(b),'sha256':h}})
    header=p.read_bytes()[:30];self.assertEqual(struct.unpack_from('<I',header,22)[0],0xffffffff);self.assertFalse(struct.unpack_from('<H',header,6)[0]&8)
   finally:zipfile.ZIP64_LIMIT=old
 def test_reject_short(self):
  with tempfile.TemporaryDirectory() as t:
   with zipfile.ZipFile(pathlib.Path(t)/'test.zip','w') as z:
    with self.assertRaisesRegex(RuntimeError,'Short read'):write_entry(z,'system',io.BytesIO(b'a'),20)
 def test_reject_invalid_footer(self):
  with self.assertRaisesRegex(RuntimeError,'Missing AVB footer'):footer(io.BytesIO(bytes(4096)),4096,'system')
 def test_reject_bad_digest(self):
  with tempfile.TemporaryDirectory() as t:
   p=pathlib.Path(t)/'test.zip'
   with zipfile.ZipFile(p,'w') as z:write_entry(z,'system',io.BytesIO(b'abc'),3)
   with self.assertRaisesRegex(RuntimeError,'ZIP readback mismatch'):verify_zip(p,{'system':{'bytes':3,'sha256':'bad'}})
if __name__=='__main__':unittest.main()
