import io, os, stat, tarfile, tempfile, unittest, subprocess
from unittest.mock import patch
from pathlib import Path
from legacy_inventory import inventory
from manifest_rebuild import stage_with_manifest, expected_inventory, write_tar, rebuild_from_manifest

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

    def test_mkfs_source_has_resolvable_filename_and_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); tree=root/'tree'; tree.mkdir(); (tree/'data').write_bytes(b'test')
            expected=inventory(tree); image=root/'out.img'; seen=[]
            def fake_mkfs(cmd, **kw):
                self.assertTrue(kw['check'])
                if cmd[0]=='fsck.erofs': return
                self.assertEqual(cmd[0],'mkfs.erofs')
                source=Path(cmd[-1]); self.assertTrue(source.resolve(strict=True).is_file()); seen.append(source)
                with tarfile.open(source) as t: self.assertEqual(t.extractfile('data').read(),b'test')
            with patch('manifest_rebuild.subprocess.run',side_effect=fake_mkfs), patch('manifest_rebuild.features'):
                self.assertEqual(rebuild_from_manifest(tree,expected,image),expected)
            self.assertFalse(seen[0].exists())
            def fail_mkfs(cmd, **kw):
                seen.append(Path(cmd[-1])); raise subprocess.CalledProcessError(1,cmd)
            with patch('manifest_rebuild.subprocess.run',side_effect=fail_mkfs):
                with self.assertRaises(subprocess.CalledProcessError): rebuild_from_manifest(tree,expected,image)
            self.assertFalse(seen[-1].exists())

    def test_fsck_failure_retries_legacy_on_same_archive(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); tree=root/'tree'; tree.mkdir(); (tree/'data').write_bytes(b'test')
            expected=inventory(tree); image=root/'out.img'; calls=[]
            def fake(cmd, **kw):
                calls.append(cmd)
                if cmd[0]=='mkfs.erofs':
                    image.write_bytes(b'candidate')
                elif len(calls)==2:
                    raise subprocess.CalledProcessError(1,cmd)
            with patch('manifest_rebuild.subprocess.run',side_effect=fake), patch('manifest_rebuild.features'):
                self.assertEqual(rebuild_from_manifest(tree,expected,image),expected)
            self.assertEqual(calls[0][-1],calls[2][-1]); self.assertIn('-Elegacy-compress',calls[2]); self.assertEqual(len(calls),4)

if __name__=='__main__': unittest.main()
