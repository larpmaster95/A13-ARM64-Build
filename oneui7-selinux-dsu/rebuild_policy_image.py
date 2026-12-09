"""Modify only a disposable copy; preserve file modes, ownership and xattrs."""
import argparse, json, os, pathlib, stat, subprocess, tempfile
from manifest_rebuild import stage_with_manifest,rebuild_from_manifest
from legacy_inventory import inventory
from policy_patch import MAP,VENDOR,patch
P=pathlib.Path
def run(*args):subprocess.run([str(x) for x in args],check=True)
def change_file(tree,rel):
    p=tree/rel
    if p.is_symlink() or not stat.S_ISREG(p.stat().st_mode) or p.stat().st_nlink!=1:raise ValueError('Unexpected policy inode')
    p.write_bytes(patch(rel,p.read_bytes()))
def only_change(a,b,rel):
    if a.keys()!=b.keys() or [k for k in a if a[k]!=b[k]]!=[rel] or any(a[rel].get(k)!=b[rel].get(k) for k in set(a[rel])|set(b[rel]) if k not in ('size','sha256')):raise ValueError('Unexpected inode or metadata changes')
def main():
    ap=argparse.ArgumentParser();ap.add_argument('part',choices=('system_ext','vendor'));ap.add_argument('source',type=P);ap.add_argument('dest',type=P);ap.add_argument('--uid',type=int,required=True);ap.add_argument('--gid',type=int,required=True);a=ap.parse_args();src=a.source.resolve();dst=a.dest.resolve()
    if not src.is_file() or dst.exists() or src==dst:raise ValueError('Invalid source/destination')
    with tempfile.TemporaryDirectory(dir=dst.parent,prefix='policy-rebuild-') as tmp:
        t=P(tmp);m=t/'mount';m.mkdir()
        if a.part=='system_ext':
            run('mount','-t','erofs','-o','loop,ro,nosuid,nodev,noexec',src,m)
            try:
                patch(MAP,(m/MAP).read_bytes());orig=stage_with_manifest(m,t/'tree',t/'copy.json')
            finally:run('umount',m)
            change_file(t/'tree',MAP)
            exp=rebuild_from_manifest(t/'tree',orig,dst,report=t/'roundtrip.json')
            only_change(orig,exp,MAP)
        else:
            import shutil
            shutil.copyfile(src,dst);run('e2fsck','-fn',dst)
            run('mount','-t','ext4','-o','loop,rw,nosuid,nodev,noexec',dst,m)
            try:
                orig=inventory(m);change_file(m,VENDOR);exp=inventory(m);only_change(orig,exp,VENDOR)
            finally:run('umount',m)
            run('e2fsck','-fn',dst)
            run('mount','-t','ext4','-o','loop,ro,noload,nosuid,nodev,noexec',dst,m)
            try:only_change(orig,inventory(m),VENDOR)
            finally:run('umount',m)
        os.chown(dst,a.uid,a.gid)
    print('Verified only intended policy file changed in '+a.part,flush=True)
if __name__=='__main__':main()
