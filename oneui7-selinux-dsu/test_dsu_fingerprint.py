import copy, hashlib, io, struct, unittest, zipfile, tempfile
from pathlib import Path
from dsu_fingerprint import fingerprint_stream, original_size, match_filesystems, EXPECTED_EXT, NAMES, validate_reference

def fake(payload, signature=b'x'):
    off=len(payload)+128;size=off+256+64
    foot=b'AVBf'+struct.pack('>IIQQQ',1,0,len(payload),off,256)+bytes(28)
    return payload+bytes(128)+signature*256+foot

def fingerprint(b):return fingerprint_stream(io.BytesIO(b),len(b))

class FingerprintTests(unittest.TestCase):
    def setUp(self):
        self.a={n:fingerprint(fake(n.encode()*128)) for n in NAMES}
        self.ref=copy.deepcopy(self.a);self.ref['system_ext']['sha256']=EXPECTED_EXT
    def test_payload_hash(self):
        p=b'abc'*1000;f=fingerprint(fake(p));self.assertEqual(f['fs_sha256'],hashlib.sha256(p).hexdigest());self.assertEqual(f['fs_bytes'],len(p))
    def test_signature_difference(self):
        a=fingerprint(fake(b'payload',b'a'));b=fingerprint(fake(b'payload',b'b'));self.assertNotEqual(a['sha256'],b['sha256']);self.assertEqual(a['fs_sha256'],b['fs_sha256'])
    def test_same_fs(self):
        self.assertEqual(match_filesystems(self.a,self.ref),self.ref)
    def test_different_filesystem(self):
        self.a['system']['fs_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'Filesystem differs: system'):match_filesystems(self.a,self.ref)
    def test_wrong_reference(self):
        self.ref['system_ext']['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'original DSU'):validate_reference(self.ref)
    def test_bad_footer(self):
        with self.assertRaises(ValueError):fingerprint(b'a'*500)
    def test_missing_partition(self):
        self.ref.pop('odm')
        with self.assertRaises(ValueError):validate_reference(self.ref)
    def test_zip_stream(self):
        data=fake(b'a'*1000);zbuf=io.BytesIO()
        with zipfile.ZipFile(zbuf,'w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr('system.img',data)
        with zipfile.ZipFile(zbuf) as z:
            with z.open('system.img') as f:self.assertEqual(fingerprint_stream(f,len(data)),fingerprint(data))
if __name__=='__main__':unittest.main()
