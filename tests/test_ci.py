import io, json, pathlib, tempfile, unittest, zipfile, hashlib
import build_alpha5 as b
import input_assets as a
class Tests(unittest.TestCase):
    def test_stream(self):
        x=b'abc'*100;out=io.BytesIO();self.assertEqual(b.stream(io.BytesIO(x),out),(len(x),hashlib.sha256(x).hexdigest()));self.assertEqual(out.getvalue(),x)
    def test_pinned_inputs(self):
        self.assertEqual(len(b.E['stock']),29);self.assertEqual(set(b.APEX),set(b.E['apex']));self.assertEqual(len(b.E['input_system']),64)
    def test_runtime_reject_unknown_member(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);z=p/'bad.zip'
            with zipfile.ZipFile(z,'w') as f:f.writestr('../bad',b'x')
            with self.assertRaises(ValueError):a.unpack_runtime(z,p/'out')
    def test_runtime_reject_hash(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);z=p/'bad.zip'
            with zipfile.ZipFile(z,'w') as f:
                for n in a.E['apex']:f.writestr(n,b'wrong')
            with self.assertRaises(ValueError):a.unpack_runtime(z,p/'out')
    def test_rc(self):self.assertEqual(b.rc_lines(b'service a b # comment\n  user root\n'),b.rc_lines(b'service a b\n user root\n'))
if __name__=='__main__':unittest.main()
