"""Package UN1CA target files as raw DSU and a super-only AP candidate."""
import hashlib, os, shutil, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path
from port import capacity, GROUP

NAMES = ('system','system_ext','product','vendor','odm')
SUPER = 6777995264
LIMIT = 1800 * 1024**2

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def check(z):
    files = z.namelist()
    for name in ['build_info.txt']+[n+'.img' for n in NAMES]:
        if files.count(name)!=1:
            raise ValueError('Missing or duplicate '+name)
    info = dict(l.split('=',1) for l in z.read('build_info.txt').decode().splitlines() if '=' in l)
    for k,v in dict(model='SM-A136B',device='a13x',os_version='16',super_partition_size=str(SUPER),
                    super_partition_group='main',super_main_group_size=str(GROUP)).items():
        if info.get(k)!=v:
            raise ValueError('Unexpected '+k)
    if any(n.endswith('_dlkm.img') for n in files):
        raise ValueError('Review extra dynamic partitions')

def publish_parts(p, out, limit=LIMIT):
    if p.stat().st_size <= limit:
        p.rename(out/p.name)
        return
    subprocess.run(['split','-d','-a','3','-b',str(limit),p,out/(p.name+'.part-')],check=True)
    h=hashlib.sha256()
    for part in sorted(out.glob(p.name+'.part-*')):
        with part.open('rb') as f:
            while chunk:=f.read(2**20):
                h.update(chunk)
    if h.hexdigest()!=digest(p):
        raise ValueError('Part mismatch')
    p.unlink()

def package(src,out):
    out.mkdir()
    with tempfile.TemporaryDirectory(dir=out.parent) as folder:
        d=Path(folder)
        with zipfile.ZipFile(src) as z:
            check(z)
            (out/'build_info.txt').write_bytes(z.read('build_info.txt'))
            for name in NAMES:
                raw=d/(name+'.img')
                with z.open(raw.name) as f, raw.open('wb') as dest:
                    shutil.copyfileobj(f,dest,2**20)
                with raw.open('rb') as f:
                    sparse=f.read(4)==bytes.fromhex('3aff26ed')
                if sparse:
                    subprocess.run(['simg2img',raw,d/'expanded'],check=True)
                    (d/'expanded').replace(raw)
                with raw.open('rb') as f:
                    f.seek(1080)
                    if f.read(2)!=b'\x53\xef':
                        raise ValueError('Expected ext4 '+name)
                subprocess.run(['e2fsck','-fn',raw],check=True)
        dsu=d/'UN1CA-A136B-DSU.zip'
        with zipfile.ZipFile(dsu,'w',zipfile.ZIP_DEFLATED,compresslevel=3,allowZip64=True) as z:
            for name in NAMES:
                z.write(d/(name+'.img'),name+'.img')
        with zipfile.ZipFile(dsu) as z:
            if z.testzip() is not None: raise ValueError('DSU CRC')
        with (out/'REASSEMBLED.sha256').open('w') as sums:
            print(digest(dsu),dsu.name,sep='  ',file=sums)
            publish_parts(dsu,out)
            try:
                capacity(d)
            except ValueError as e:
                if not str(e).startswith('Native main group exceeded'): raise
                (out/'AP-OMITTED.txt').write_text(str(e)+'\nDSU only. No partitions trimmed.\n')
                return
            cmd=['lpmake','--metadata-size','65536','--metadata-slots','2','--super-name','super',
                 '--device',f'super:{SUPER}','--group',f'main:{GROUP}','--sparse','--output','super.img']
            for name in NAMES:
                size=(d/(name+'.img')).stat().st_size
                cmd.extend(['--partition',f'{name}:readonly:{size}:main','--image',f'{name}={name}.img'])
            subprocess.run(cmd,cwd=d,check=True)
            subprocess.run(['simg2img','super.img','super.raw'],cwd=d,check=True)
            if (d/'super.raw').stat().st_size!=SUPER: raise ValueError('Super size')
            (d/'verify').mkdir()
            subprocess.run(['lpunpack','super.raw','verify'],cwd=d,check=True)
            for n in NAMES:
                if digest(d/(n+'.img'))!=digest(d/'verify'/(n+'.img')):
                    raise ValueError('Super round trip '+n)
            ap=d/'AP_UN1CA_A136B_SUPER_ONLY.tar'
            with tarfile.open(ap,'w',format=tarfile.GNU_FORMAT) as t:
                t.add(d/'super.img',arcname='super.img')
            with tarfile.open(ap) as t:
                if t.getnames()!=['super.img'] or hashlib.file_digest(t.extractfile('super.img'),'sha256').hexdigest()!=digest(d/'super.img'):
                    raise ValueError('AP archive mismatch')
            print(digest(ap),ap.name,sep='  ',file=sums)
            publish_parts(ap,out)

if __name__=='__main__':
    package(Path(sys.argv[1]),Path(sys.argv[2]).resolve())
