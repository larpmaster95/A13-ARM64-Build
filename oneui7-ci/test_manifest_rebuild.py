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

    def test_named_archive_and_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); tree=root/'tree'; tree.mkdir(); (tree/'data').write_bytes(b'test')
            expected=inventory(tree); image=root/'out.img'; seen=[]
            def fake(cmd):
                self.assertEqual(cmd[0],'mkfs.erofs')
                source=Path(cmd[-1]); self.assertTrue(source.resolve(strict=True).is_file()); seen.append(source)
                with tarfile.open(source) as t: self.assertEqual(t.extractfile('data').read(),b'test')
                Path(cmd[-2]).write_bytes(b'candidate')
            with patch('manifest_rebuild.run_checked',side_effect=fake), patch('manifest_rebuild.validate_image') as validator:
                self.assertEqual(rebuild_from_manifest(tree,expected,image,profiles=('direct',)),expected)
                validator.assert_called_once()
            self.assertFalse(seen[0].exists())

    def test_kernel_read_error_retries_after_successful_fsck(self):
        import errno
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); tree=root/'tree'; tree.mkdir(); (tree/'data').write_bytes(b'test')
            expected=inventory(tree); image=root/'out.img'; builds=[]; checks=[]
            def fake(cmd):
                builds.append(cmd); Path(cmd[-2]).write_bytes(b'candidate')
            def validate(path, expected, mountpoint, report):
                checks.append(report.name)
                if len(checks)==1: raise OSError(errno.EUCLEAN,'Structure needs cleaning')
            with patch('manifest_rebuild.run_checked',side_effect=fake), patch('manifest_rebuild.validate_image',side_effect=validate):
                self.assertEqual(rebuild_from_manifest(tree,expected,image,profiles=('direct','two-stage')),expected)
            self.assertEqual(len(builds),3)
            self.assertIn('--clean=data',builds[-1]); self.assertEqual(len(checks),3)
            self.assertTrue(image.exists())

    def test_all_fail_no_output(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); tree=root/'tree'; tree.mkdir(); (tree/'data').write_bytes(b'test')
            expected=inventory(tree); image=root/'out.img'
            def fake(cmd): Path(cmd[-2]).write_bytes(b'candidate')
            with patch('manifest_rebuild.run_checked',side_effect=fake), patch('manifest_rebuild.validate_image',side_effect=RuntimeError('bad metadata')):
                with self.assertRaisesRegex(RuntimeError,'All EROFS encoding profiles failed'):
                    rebuild_from_manifest(tree,expected,image)
            self.assertFalse(image.exists())

    def test_validate_unmounts_on_read_failure(self):
        from manifest_rebuild import validate_image
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); calls=[]
            with patch('manifest_rebuild.features'), patch('manifest_rebuild.run_checked',side_effect=lambda args:calls.append(args)), patch('manifest_rebuild.verify_roundtrip',side_effect=OSError(117,'Structure needs cleaning')):
                with self.assertRaises(OSError): validate_image(root/'img',{},root/'mount',root/'report')
            self.assertEqual([c[0] for c in calls],['fsck.erofs','mount','umount'])
            self.assertIn('--extract',calls[0])

if __name__=='__main__': unittest.main()
