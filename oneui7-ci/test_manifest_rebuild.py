import io, os, stat, tarfile, tempfile, unittest
from pathlib import Path
from legacy_inventory import inventory
from manifest_rebuild import stage_with_manifest, expected_inventory, write_tar

class ManifestTests(unittest.TestCase):
    def test_roundtrip_tar_preserves_source_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); src=root/'src'; src.mkdir(); f=src/'data'; f.write_bytes(b'original'); f.chmod(0o751)
            os.setxattr(f,'user.binary',b'\x00\xff\x01'); os.link(f,src/'link'); (src/'sym').symlink_to('data'); (src/'optional').write_text('remove')
            dst=root/'dst'; orig=stage_with_manifest(src,dst,root/'copy.json')
            # Deliberately different staging permissions and absent xattr.
            (dst/'data').chmod(0o600); (dst/'optional').unlink(); (dst/'data').write_bytes(b'changed')
            self.assertEqual(orig['data']['xattrs']['user.binary'],'00ff01')
            exp=expected_inventory(dst,orig); buf=io.BytesIO(); write_tar(dst,exp,buf);buf.seek(0)
            with tarfile.open(fileobj=buf,mode='r:',encoding='utf-8',errors='surrogateescape') as t:
                a=t.getmember('data'); self.assertEqual(a.mode,0o751); self.assertEqual(a.pax_headers['SCHILY.xattr.user.binary'].encode('utf-8','surrogateescape'),b'\x00\xff\x01'); self.assertEqual(t.extractfile(a).read(),b'changed'); self.assertEqual(t.getmember('link').linkname,'data'); self.assertEqual(t.getmember('sym').linkname,'data'); self.assertNotIn('optional',t.getnames())
            (dst/'new').touch()
            with self.assertRaisesRegex(RuntimeError,'Unexpected new inode'): expected_inventory(dst,orig)

if __name__=='__main__': unittest.main()
