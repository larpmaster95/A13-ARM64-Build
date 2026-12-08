import json, pathlib, tempfile, unittest, struct, io, zipfile, subprocess, hashlib, stat
import network_merge as n
P=pathlib.Path

def der(tag,b):
 l=len(b); length=bytes([l]) if l<128 else bytes([0x80+(l.bit_length()+7)//8])+l.to_bytes((l.bit_length()+7)//8,'big')
 return bytes([tag])+length+b

def integer(b):
 b=b.lstrip(b'\0') or b'\0'
 return der(2,(b'\0' if b[0]&128 else b'')+b)

class Network(unittest.TestCase):
 def setUp(self):
  self.files=n.load_patch();self.payload,self.module=n.validate_apex(self.files[n.APEX])
 def test_archive_and_module(self):
  self.assertEqual(len(self.files),8);self.assertEqual(self.module,'com.android.tethering')
  self.assertIn(b'service bpfloader /system/bin/bpfloader',self.files['etc/init/netbpfload.rc'])
 def test_actual_payload_signature(self):
  b=self.payload;off=struct.unpack_from('>Q',b,len(b)-44)[0];h=b[off:off+256];auth,aux=struct.unpack_from('>QQ',h,12);ho,hl,so,sl,ko,kl=struct.unpack_from('>6Q',h,32)
  msg=h+b[off+256+auth:off+256+auth+aux];key=b[off+256+auth+ko:off+256+auth+ko+kl];bits=struct.unpack_from('>I',key)[0]
  self.assertEqual(hashlib.sha256(msg).digest(),b[off+256+ho:off+256+ho+hl]); self.assertEqual(bits,4096)
  with tempfile.TemporaryDirectory() as d:
   w=P(d);(w/'key.der').write_bytes(der(48,integer(key[8:8+bits//8])+integer(b'\x01\x00\x01')));(w/'msg').write_bytes(msg);(w/'sig').write_bytes(b[off+256+so:off+256+so+sl]);subprocess.run(['openssl','dgst','-sha256','-keyform','DER','-verify',str(w/'key.der'),'-signature',str(w/'sig'),str(w/'msg')],check=True)
 def test_real_elfs_against_donor_inventory(self):
  with tempfile.TemporaryDirectory() as d:
   w=P(d);p=w/'p.img';p.write_bytes(self.payload);payload=n.read_payload_files(p);self.assertEqual(len(payload),20)
   platform={k:set(v) for k,v in json.loads((n.ROOT/'donor-library-names.json').read_text()).items()};platform['lib64']|={P(x).name for x in n.SYSTEM if x.startswith('lib64/')}
   apex={a:{P(x).name for x in payload if x.startswith(a+'/')} for a in ('lib','lib64')};r=n.dependency_audit(self.files,payload,platform,apex,{'lib':set(),'lib64':set()},w)
   self.assertEqual(len(r['dependencies']),26); self.assertEqual({x for l in r['missing'].values() for x in l},{'libnativehelper.so'})
   # Model a provider only for the purpose of testing the checker. CI mounts ART.
   r=n.dependency_audit(self.files,payload,platform,apex,{a:{'libnativehelper.so'} for a in ('lib','lib64')},w);self.assertFalse(r['missing'])
 def test_new_library_metadata(self):
  with tempfile.TemporaryDirectory() as d:
   p=P(d);(p/'lib64').mkdir();(p/'lib64/template.so').write_bytes(b'old');m={'lib64/template.so':{'mode':stat.S_IFREG|0o644,'uid':0,'gid':0,'xattrs':{'security.selinux':b'u:object_r:system_lib_file:s0\0'.hex()}}};n.replace(p,'lib64/new.so',b'new',m,'lib64/template.so');self.assertEqual(m['lib64/new.so'],m['lib64/template.so']); self.assertEqual((p/'lib64/new.so').read_bytes(),b'new')
   n.replace(p,'lib64/new.so',b'new2',m);self.assertEqual((p/'lib64/new.so').read_bytes(),b'new2')
if __name__=='__main__':unittest.main()
