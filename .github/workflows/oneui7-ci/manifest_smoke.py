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
        img=p/'test.img'; m=p/'mount'; m.mkdir()
        rebuilt=rebuild_from_manifest(tree,expected,img)
        features(img); subprocess.run(['fsck.erofs',str(img)],check=True)
        subprocess.run(['mount','-t','erofs','-o','loop,ro,nosuid,nodev,noexec',str(img),str(m)],check=True)
        try: verify_roundtrip(rebuilt,m,p/'roundtrip.json')
        finally: subprocess.run(['umount',str(m)],check=True)
    print('PASS: actual EROFS roundtrip preserved source metadata and binary xattrs',flush=True)
if __name__=='__main__':main()
