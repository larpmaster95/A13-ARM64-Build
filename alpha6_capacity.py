#!/usr/bin/env python3
"""Offline filesystem conversion and capacity audit; never writes device partitions."""
import argparse, hashlib, json, os, pathlib, stat, struct, subprocess, tempfile, zipfile
P = pathlib.Path
SOURCE = '3cd49631cec60b9814dcfefadb660e2fb5f4312a48171844ea0a2721ba5cdb72'
EXPECTED = {
 'system.img': (5500829696,'3fd39993fc753567704a6d22aae98555a8516681512a4ab40cd35c91f318a2be'),
 'product.img': (1967128576,'b28a3aad1b4316360f1253d8854059ded7999632d22836b706bd2336e4191ba0'),
 'system_ext.img': (567279616,'bbd4675785f090f6ded7027431d4aa3bb7938d31deb2c147c55bdfc74bd57072'),
 'vendor.img': (725614592,'ac90358359af7bda504780582d5f46cd2b02d3da011772cf9c7fb626716a4b8d'),
}
GROUP=6773800960
ODM=8496*512
ALIGN=1048576
RESERVE=64*ALIGN

def sha(p):
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def run(*args):
    print('+',*args,flush=True); subprocess.run(args,check=True)
def rounded(n): return (n+ALIGN-1)//ALIGN*ALIGN

def capacity(sizes):
    total=sum(rounded(x) for x in [*sizes,ODM])+RESERVE
    return {'group_max_bytes':GROUP,'odm_bytes':ODM,'conservative_reserve_bytes':RESERVE,'aligned_total_with_reserve':total,'remaining_bytes':GROUP-total,'fits':total<=GROUP}

def inventory(root):
    result={}; links={}
    def walk(path, rel):
        st=path.lstat(); m=st.st_mode
        item={'mode':m,'uid':st.st_uid,'gid':st.st_gid,'xattrs':{n:os.getxattr(path,n,follow_symlinks=False).hex() for n in sorted(os.listxattr(path,follow_symlinks=False))}}
        if stat.S_ISREG(m):
            item.update(size=st.st_size,sha256=sha(path))
        elif stat.S_ISLNK(m): item['target']=os.readlink(path)
        elif stat.S_ISCHR(m) or stat.S_ISBLK(m): item['rdev']=st.st_rdev
        elif not (stat.S_ISDIR(m) or stat.S_ISFIFO(m)): raise ValueError(f'Unsupported inode: {rel}')
        if not stat.S_ISDIR(m) and st.st_nlink>1:
            item['hardlink_first']=links.setdefault((st.st_dev,st.st_ino),rel)
            item['nlink']=st.st_nlink
        result[rel]=item
        if stat.S_ISDIR(m):
            for child in sorted(path.iterdir(),key=lambda p:p.name): walk(child,rel+'/'+child.name if rel!='.' else child.name)
    walk(root,'.'); return result

def features(path):
    with open(path,'rb') as f: f.seek(1024); sb=f.read(128)
    if len(sb)!=128 or struct.unpack_from('<I',sb)[0]!=0xe0f5e1e2: raise ValueError('Not an EROFS superblock')
    incompatible=struct.unpack_from('<I',sb,80)[0]
    if sb[12]!=12 or incompatible & ~1: raise ValueError(f'Unsupported EROFS block size or feature bits: {sb[12]}, {incompatible:#x}')
    return {'block_size':1<<sb[12],'feature_incompat':hex(incompatible)}

def convert(src,dst,base):
    a=base/'ext4'; b=base/'erofs'; a.mkdir(); b.mkdir()
    run('e2fsck','-fn',str(src))
    run('mount','-t','ext4','-o','loop,ro,noload',str(src),str(a))
    try:
        original=inventory(a)
        run('mkfs.erofs','-zlz4hc,12','-C4096','-Elegacy-compress',str(dst),str(a))
        info=features(dst)
        run('fsck.erofs',str(dst))
        run('mount','-t','erofs','-o','loop,ro',str(dst),str(b))
        try: rebuilt=inventory(b)
        finally: run('umount',str(b))
        diff=sorted(k for k in original.keys()|rebuilt.keys() if original.get(k)!=rebuilt.get(k))
        if diff: raise ValueError(f'Filesystem content/metadata mismatch ({len(diff)}): {diff[:30]}')
        info['verified_entries']=len(original)
        return info
    finally: run('umount',str(a))

def main():
    p=argparse.ArgumentParser(); p.add_argument('archive',type=P); p.add_argument('out',type=P); args=p.parse_args()
    archive=args.archive.resolve(); out=args.out.resolve(); out.mkdir(parents=True,exist_ok=True)
    report={'status':'OFFLINE ONLY - NOT FLASHABLE','input_archive_sha256':SOURCE,'images':{},'limitations':['No AVB or first-stage mount configuration modifications','No device runtime validation','No storage-authentication changes','Timestamp and physical extent equality not required; content and security metadata compared for converted filesystems']}
    def save(): (out/'capacity-report.json').write_text(json.dumps(report,indent=2)+'\n')
    save()
    try:
        if sha(archive)!=SOURCE: raise ValueError('Input archive SHA-256 does not match successful Alpha 5 CI run')
        with zipfile.ZipFile(archive) as z:
            if sorted(z.namelist())!=sorted(EXPECTED): raise ValueError('Unexpected ZIP members')
            with tempfile.TemporaryDirectory(prefix='alpha6-',dir=out) as tmp:
                base=P(tmp)
                for name,(length,digest) in EXPECTED.items():
                    if z.getinfo(name).file_size!=length: raise ValueError(f'Unexpected length: {name}')
                    src=base/name
                    with z.open(name) as r,src.open('wb') as w:
                        import shutil; shutil.copyfileobj(r,w,1024*1024)
                    if sha(src)!=digest: raise ValueError(f'Input hash mismatch: {name}')
                    if name=='vendor.img':
                        entry={'format':'ext4 (unchanged)','input_bytes':length,'output_bytes':length,'sha256':digest}
                    else:
                        dst=out/(name.removesuffix('.img')+'.erofs.img')
                        work=base/(name+'.mounts'); work.mkdir()
                        entry=convert(src,dst,work); entry.update(format='erofs',input_bytes=length,output_bytes=dst.stat().st_size,sha256=sha(dst))
                    if sha(src)!=digest: raise ValueError('Source image changed')
                    src.unlink(); report['images'][name]=entry; save()
        report['capacity']=capacity([i['output_bytes'] for i in report['images'].values()]); report['status']='OFFLINE CAPACITY AUDIT COMPLETE - NOT FLASHABLE'; save()
        print(json.dumps(report['capacity'],indent=2))
        if not report['capacity']['fits']: raise ValueError('Images exceed conservative super capacity')
    except Exception as e:
        report['error']=str(e); report['status']='FAILED OFFLINE AUDIT - NOT FLASHABLE'; save(); raise
if __name__=='__main__': main()
