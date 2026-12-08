"""Runner-only test: roundtrip real EROFS before downloading multi-GiB inputs."""
import os, tempfile, subprocess
from pathlib import Path
from legacy_inventory import inventory, features
from manifest_rebuild import rebuild_from_manifest
from verified_copy import verify_roundtrip

def main():
    with tempfile.TemporaryDirectory() as d:
        p=Path(d); tree=p/'tree'; tree.mkdir(); f=tree/'file'; f.write_bytes(b'ABCD'*4096); f.chmod(0o751)
        os.link(f,tree/'link'); (tree/'symlink').symlink_to('file'); (tree/'dir').mkdir(); os.setxattr(f,'user.binary',b'\x00\xff\x01')
        expected=inventory(tree)
        # Test exact binary Android label preservation without modifying host policy.
        label=b'u:object_r:system_file:s0\x00'.hex()
        for key in ('.','file','link','dir','symlink'): expected[key]['xattrs']['security.selinux']=label
        # Verify both encodings before consuming the firmware download.
        # Include mixed compressed/incompressible clusters and awkward tails.
        import random
        rng=random.Random(136)
        mixed=tree/'mixed'; mixed.write_bytes(b'A'*16384 + rng.randbytes(4096*37+13) + b'B'*12345)
        expected.update({ 'mixed': inventory(tree)['mixed'] })
        expected['mixed']['xattrs']['security.selinux']=label
        m=p/'mount'; m.mkdir()
        for idx, profile in enumerate(((), ('-Elegacy-compress',))):
            img=p/f'test-{idx}.img'
            rebuilt=rebuild_from_manifest(tree,expected,img,profiles=(profile,))
            features(img)
            subprocess.run(['mount','-t','erofs','-o','loop,ro,nosuid,nodev,noexec',str(img),str(m)],check=True)
            try: verify_roundtrip(rebuilt,m,p/f'roundtrip-{idx}.json')
            finally: subprocess.run(['umount',str(m)],check=True)
    print('PASS: actual EROFS roundtrip preserved source metadata and binary xattrs',flush=True)
if __name__=='__main__':main()
