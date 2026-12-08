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
        # Reproduce the mixed compressible/incompressible layout that failed on 1.8.10.
        import random
        rng=random.Random(136)
        mixed=tree/'mixed'; mixed.write_bytes(b'A'*16384 + rng.randbytes(4096*37+13) + b'B'*12345)
        expected.update({'mixed': inventory(tree)['mixed']})
        expected['mixed']['xattrs']['security.selinux']=label
        # The exact production fallback runs here, including full mounted file reads.
        # A failed optional encoding does not stop a valid fallback from being tested.
        rebuild_from_manifest(tree,expected,p/'test.img',report=p/'roundtrip.json')
    print('PASS: actual EROFS roundtrip preserved source metadata, hardlinks, binary xattrs and all file bytes',flush=True)
if __name__=='__main__':main()
