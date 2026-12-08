"""Carry exact source inode metadata through a PAX tar, without relying on host xattrs.
The caller must compare the mounted output to the returned expected inventory.
"""
import os, stat, subprocess, tarfile, tempfile
from pathlib import Path
from legacy_inventory import inventory, features
from verified_copy import report_diff, METADATA, verify_roundtrip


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


# Every fallback must pass real kernel reads, not merely fsck's metadata walk.
PROFILES = ('direct', 'two-stage', 'full-index', 'plain')
COMPRESS = ['-zlz4hc,12', '-C4096', '--workers=1']


def run_checked(args):
    cmd = [str(x) for x in args]
    print('+', *cmd, flush=True)
    subprocess.run(cmd, check=True)


def validate_image(image, expected, mountpoint, report):
    features(image)
    run_checked(['fsck.erofs', '--extract', image])
    mountpoint.mkdir(exist_ok=True)
    run_checked(['mount', '-t', 'erofs', '-o', 'loop,ro,nosuid,nodev,noexec', image, mountpoint])
    try:
        verify_roundtrip(expected, mountpoint, report)
    finally:
        # An unmount failure is fatal, not an encoding retry: do not unlink a mounted image.
        try:
            run_checked(['umount', mountpoint])
        except subprocess.CalledProcessError as exc:
            raise SystemExit('EROFS unmount failed; aborting rather than retrying') from exc


def rebuild_from_manifest(root, original, destination, *, report=None, profiles=PROFILES):
    destination=Path(destination).resolve(); expected=expected_inventory(root,original)
    report=Path(report) if report else destination.with_suffix('.roundtrip.json')
    errors=[]
    with tempfile.TemporaryDirectory(dir=destination.parent,prefix='erofs-tar-') as tmp:
        tmp=Path(tmp); archive=tmp/'source.tar'; plain=tmp/'plain.img'; mountpoint=tmp/'mount'
        with archive.open('wb') as f:
            write_tar(root,expected,f)
        for profile in profiles:
            destination.unlink(missing_ok=True)
            try:
                if profile == 'two-stage':
                    # First build a plain metadata-preserving image, then compress using
                    # full-data EROFS rebuild mode (not the TAR compression path).
                    run_checked(['mkfs.erofs','--tar=f','--workers=1',plain,archive])
                    validate_image(plain,expected,mountpoint,report.with_name(report.stem+'-intermediate.json'))
                    run_checked(['mkfs.erofs','--clean=data',*COMPRESS,destination,plain])
                elif profile == 'direct':
                    run_checked(['mkfs.erofs','--tar=f',*COMPRESS,destination,archive])
                elif profile == 'full-index':
                    # v1.9.4 keeps zero padding even with full indexes; older releases did not.
                    run_checked(['mkfs.erofs','--tar=f',*COMPRESS,'-Elegacy-compress',destination,archive])
                elif profile == 'plain':
                    run_checked(['mkfs.erofs','--tar=f','--workers=1',destination,archive])
                else:
                    raise ValueError('Unknown encoding '+profile)
                validate_image(destination,expected,mountpoint,report.with_name(report.stem+'-'+profile+'.json'))
                print(f'EROFS FULL ROUNDTRIP PASSED: {profile}; {destination.stat().st_size} bytes',flush=True)
                return expected
            except (subprocess.CalledProcessError, OSError, ValueError, RuntimeError) as e:
                errors.append(f'{profile}: {e}')
                print('EROFS encoding rejected (including kernel read/metadata errors): '+errors[-1],flush=True)
                destination.unlink(missing_ok=True)
            finally:
                plain.unlink(missing_ok=True)
    raise RuntimeError('All EROFS encoding profiles failed: '+'; '.join(errors))
