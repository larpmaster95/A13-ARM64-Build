"""Carry exact source inode metadata through a PAX tar, without relying on host xattrs.
The caller must compare the mounted output to the returned expected inventory.
"""
import os, stat, subprocess, tarfile, tempfile
from pathlib import Path
from legacy_inventory import inventory, features
from verified_copy import report_diff, METADATA


def stage_with_manifest(source, target, report):
    source, target, report = map(Path, (source, target, report))
    if target.exists() or target.is_symlink():
        raise RuntimeError('Staging target already exists')
    original = inventory(source)
    # The staging tree is temporary file data, not the authority for Android metadata.
    subprocess.run(['cp','-a','--no-preserve=xattr,context','--',str(source),str(target)],check=True)
    actual = inventory(target)
    for d in report_diff(original, actual, report, 'data-copy-with-source-metadata-manifest'):
        a,b=d['expected'],d['actual']
        if a is None or b is None or set(d['fields']) - METADATA or stat.S_IFMT(a['mode']) != stat.S_IFMT(b['mode']):
            raise RuntimeError('Staging content/topology mismatch: '+d['path'])
    return original


def expected_inventory(root, original):
    actual = inventory(root)
    for rel,item in actual.items():
        if rel not in original:
            raise RuntimeError('Unexpected new inode: '+rel)
        prior=original[rel]
        if stat.S_IFMT(item['mode']) != stat.S_IFMT(prior['mode']):
            raise RuntimeError('Inode type changed: '+rel)
        # Content, link targets and current retained hardlink groups come from the
        # modified staging tree. Every retained inode's metadata comes from source.
        for k in METADATA: item[k]=prior[k]
    return actual


def write_tar(root, expected, fileobj):
    root=Path(root)
    with tarfile.open(fileobj=fileobj,mode='w|',format=tarfile.PAX_FORMAT,encoding='utf-8',errors='surrogateescape') as tar:
        for rel,item in expected.items():
            p=root/rel; m=item['mode']; t=tarfile.TarInfo(rel)
            t.mode=stat.S_IMODE(m); t.uid=item['uid']; t.gid=item['gid']; t.mtime=int(p.lstat().st_mtime)
            # SCHILY xattrs support arbitrary bytes, including NUL and non-UTF8.
            t.pax_headers={ 'SCHILY.xattr.'+k:bytes.fromhex(v).decode('utf-8','surrogateescape') for k,v in item['xattrs'].items() }
            first=item.get('hardlink_first',rel)
            if first!=rel:
                t.type=tarfile.LNKTYPE; t.linkname=first
            elif stat.S_ISDIR(m): t.type=tarfile.DIRTYPE
            elif stat.S_ISLNK(m): t.type=tarfile.SYMTYPE; t.linkname=item['target']
            elif stat.S_ISREG(m):
                t.type=tarfile.REGTYPE; t.size=item['size']
                with p.open('rb') as f: tar.addfile(t,f)
                continue
            elif stat.S_ISFIFO(m): t.type=tarfile.FIFOTYPE
            elif stat.S_ISCHR(m) or stat.S_ISBLK(m):
                t.type=tarfile.CHRTYPE if stat.S_ISCHR(m) else tarfile.BLKTYPE
                t.devmajor=os.major(item['rdev']); t.devminor=os.minor(item['rdev'])
            else: raise RuntimeError('Unsupported tar inode: '+rel)
            tar.addfile(t)


def rebuild_from_manifest(root, original, destination, profiles=((), ("-Elegacy-compress",))):
    destination=Path(destination); expected=expected_inventory(root,original)
    # EROFS 1.7.1 resolves SOURCE with realpath(). Anonymous TemporaryFile
    # descriptors have no pathname, so use a named, closed, seekable archive.
    # Keep it on the output filesystem and clean it even if mkfs fails.
    with tempfile.TemporaryDirectory(dir=destination.parent,prefix='erofs-tar-') as tmp:
        archive=Path(tmp)/'source.tar'
        with archive.open('wb') as f:
            write_tar(root,expected,f)
        # Reuse the same exact manifest TAR for a second encoding if needed.
        # Never accept a candidate solely because mkfs returned success.
        for i, profile in enumerate(profiles):
            destination.unlink(missing_ok=True)
            cmd=['mkfs.erofs','--tar=f','-zlz4hc,12','-C4096',*profile,str(destination),str(archive.resolve())]
            print('+', *cmd,flush=True)
            try:
                subprocess.run(cmd,check=True)
                features(destination)
                subprocess.run(['fsck.erofs',str(destination)],check=True)
                print('EROFS structural check passed: '+ (' '.join(profile) or 'default compact indexes'),flush=True)
                break
            except (subprocess.CalledProcessError, ValueError) as e:
                destination.unlink(missing_ok=True)
                if i == len(profiles)-1: raise
                print(f'EROFS encoding rejected ({e}); retrying the same archive with full legacy indexes',flush=True)
    return expected
