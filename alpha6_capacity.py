#!/usr/bin/env python3
"""Offline filesystem conversion and capacity audit; never writes device partitions."""
import argparse, hashlib, json, os, pathlib, stat, struct, subprocess, tempfile, zipfile, time, datetime, shlex, shutil, errno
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

MIB = 1024**2
INTERVAL = 10
CHUNK = 4*MIB
START = time.monotonic()

def log(message):
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M:%S UTC')
    print(f'[{stamp} | +{time.monotonic()-START:.1f}s] {message}', flush=True)

class Progress:
    def __init__(self, label, total):
        self.label, self.total = label, total
        self.start = self.last = time.monotonic()
        log(f'START {label}: {total/MIB:.1f} MiB')
    def update(self, done, final=False):
        now = time.monotonic()
        if not final and now-self.last < INTERVAL:
            return
        elapsed = max(now-self.start, 0.001)
        speed = done/elapsed
        percent = 100*done/self.total if self.total else 100
        eta = f', ETA {max(0, self.total-done)/speed:.0f}s' if speed and not final else ''
        log(f'{"DONE" if final else "PROGRESS"} {self.label}: {done/MIB:.1f}/{self.total/MIB:.1f} MiB ({percent:.1f}%), {speed/MIB:.1f} MiB/s, elapsed {elapsed:.1f}s{eta}')
        self.last = now

def sha(p, label=None):
    # Avoid logging every tiny file in the filesystem inventory.
    if label is None:
        with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
    progress = Progress(label, p.stat().st_size)
    h = hashlib.sha256(); done = 0
    with open(p,'rb') as f:
        while chunk := f.read(CHUNK):
            h.update(chunk); done += len(chunk); progress.update(done)
    progress.update(done, final=True)
    return h.hexdigest()

def extract(z, name, dst, length):
    progress = Progress(f'Extract and hash {name}', length); done = 0; h=hashlib.sha256()
    with z.open(name) as r, dst.open('wb') as w:
        while chunk := r.read(CHUNK):
            w.write(chunk); h.update(chunk); done += len(chunk); progress.update(done)
    progress.update(done, final=True)
    if done != length: raise ValueError(f'Extracted length mismatch: {name}')
    return h.hexdigest()

def run(*args):
    cmd = shlex.join(args)
    log(f'COMMAND START: {cmd}')
    start = time.monotonic()
    with subprocess.Popen(args) as proc:
        while True:
            try:
                code = proc.wait(timeout=INTERVAL)
                break
            except subprocess.TimeoutExpired:
                log(f'COMMAND STILL RUNNING: {args[0]}, PID {proc.pid}, elapsed {time.monotonic()-start:.0f}s (heartbeat, not percentage)')
        log(f'COMMAND END: {args[0]}, exit={code}, elapsed {time.monotonic()-start:.1f}s')
        if code: raise subprocess.CalledProcessError(code,args)
def rounded(n): return (n+ALIGN-1)//ALIGN*ALIGN

def capacity(sizes):
    total=sum(rounded(x) for x in [*sizes,ODM])+RESERVE
    return {'group_max_bytes':GROUP,'odm_bytes':ODM,'conservative_reserve_bytes':RESERVE,'aligned_total_with_reserve':total,'remaining_bytes':GROUP-total,'fits':total<=GROUP}

def inventory(root, *, read_data=False, full=False):
    result={}; links={}
    start=last=time.monotonic(); bytes_read=0
    log(f'START inventory: {root}')
    def walk(path, rel):
        nonlocal last, bytes_read
        st=path.lstat(); m=st.st_mode
        item={'mode':m,'uid':st.st_uid,'gid':st.st_gid,'xattrs':{n:os.getxattr(path,n,follow_symlinks=False).hex() for n in sorted(os.listxattr(path,follow_symlinks=False))}}
        if stat.S_ISREG(m):
            item['size']=st.st_size
            if read_data or full:
                try:
                    if full:
                        item['sha256']=sha(path)
                    else:
                        with path.open('rb') as f:
                            while f.read(CHUNK): pass
                except OSError as e:
                    log(f'FILE READ ERROR: {rel!r}: errno={e.errno}, {e.strerror}')
                    raise OSError(e.errno, f'{e.strerror}; file={rel}', str(path)) from e
                bytes_read+=st.st_size
        elif stat.S_ISLNK(m): item['target']=os.readlink(path)
        elif stat.S_ISCHR(m) or stat.S_ISBLK(m): item['rdev']=st.st_rdev
        elif not (stat.S_ISDIR(m) or stat.S_ISFIFO(m)): raise ValueError(f'Unsupported inode: {rel}')
        if not stat.S_ISDIR(m) and st.st_nlink>1:
            item['hardlink_first']=links.setdefault((st.st_dev,st.st_ino),rel)
            item['nlink']=st.st_nlink
        result[rel]=item
        now=time.monotonic()
        if now-last>=INTERVAL:
            log(f'Inventory: {len(result):,} entries, {bytes_read/MIB:.1f} MiB read, elapsed {now-start:.1f}s')
            last=now
        if stat.S_ISDIR(m):
            for child in sorted(path.iterdir(),key=lambda p:p.name): walk(child,rel+'/'+child.name if rel!='.' else child.name)
    walk(root,'.')
    log(f'DONE inventory: {len(result):,} entries, {bytes_read/MIB:.1f} MiB read, elapsed {time.monotonic()-start:.1f}s')
    return result

def features(path):
    with open(path,'rb') as f: f.seek(1024); sb=f.read(128)
    if len(sb)!=128 or struct.unpack_from('<I',sb)[0]!=0xe0f5e1e2: raise ValueError('Not an EROFS superblock')
    incompatible=struct.unpack_from('<I',sb,80)[0]
    if sb[12]!=12 or incompatible & ~1: raise ValueError(f'Unsupported EROFS block size or feature bits: {sb[12]}, {incompatible:#x}')
    return {'block_size':1<<sb[12],'feature_incompat':hex(incompatible)}

def convert(src,dst,base,full=False):
    a=base/'ext4'; b=base/'erofs'; a.mkdir(); b.mkdir()
    run('e2fsck','-fn',str(src))
    run('mount','-t','ext4','-o','loop,ro,noload',str(src),str(a))
    try:
        original=inventory(a,full=full)
        # Samsung's backported driver supports compacted LZ4 indexes.
        # Do not use legacy-compress (disables compacted indexes and zero padding).
        for compressor in ('lz4hc,9','lz4'):
            log(f'Building {dst.name} with {compressor}, compacted 4 KiB clusters')
            dst.unlink(missing_ok=True)
            try:
                run('mkfs.erofs','-z'+compressor,'-C4096',str(dst),str(a))
                info=features(dst)
                run('fsck.erofs',str(dst))
                run('mount','-t','erofs','-o','loop,ro',str(dst),str(b))
                try:
                    rebuilt=inventory(b,read_data=True,full=full)
                finally:
                    run('umount',str(b))
            except (OSError, subprocess.CalledProcessError) as e:
                log(f'EROFS build/read failed using {compressor}: {e}')
                try:
                    result=subprocess.run(['dmesg'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace',check=False)
                    log('Recent kernel messages:\n'+'\n'.join(result.stdout.splitlines()[-45:]))
                except OSError as err: log(f'Kernel log unavailable: {err}')
                if compressor=='lz4hc,9' and (isinstance(e,subprocess.CalledProcessError) or e.errno in (errno.EUCLEAN,errno.EIO)):
                    log('Retrying once with regular LZ4; no invalid image will be accepted.')
                    continue
                raise
            log('Comparing original and rebuilt metadata' + (' and content hashes' if full else ''))
            diff=sorted(k for k in original.keys()|rebuilt.keys() if original.get(k)!=rebuilt.get(k))
            if diff: raise ValueError(f'Filesystem content/metadata mismatch ({len(diff)}): {diff[:30]}')
            info.update(verified_entries=len(original),compression=compressor,output_all_regular_files_read=True,content_hash_comparison=full)
            log(f'Passed: {len(original):,} entries; all output regular files readable')
            return info
        raise RuntimeError('No readable EROFS candidate produced')
    finally: run('umount',str(a))

def main():
    p=argparse.ArgumentParser(); p.add_argument('archive',type=P); p.add_argument('out',type=P); p.add_argument('--full-verify',action='store_true',help='Also compare every input/output file SHA-256'); args=p.parse_args()
    archive=args.archive.resolve(); out=args.out.resolve(); out.mkdir(parents=True,exist_ok=True)
    report={'status':'OFFLINE ONLY - NOT FLASHABLE','input_archive_sha256':SOURCE,'full_file_hash_comparison':args.full_verify,'images':{},'limitations':['No AVB or first-stage mount configuration modifications','No device runtime validation','No storage-authentication changes','Timestamp and physical extent equality not required; metadata compared and output files read; content hashes compared only with --full-verify']}
    def save(): (out/'capacity-report.json').write_text(json.dumps(report,indent=2)+'\n')
    save()
    log(f'Alpha 6 offline conversion started; input={archive}; output={out}')
    try:
        log(f'Free disk: {shutil.disk_usage(out).free/1024**3:.2f} GiB')
        if sha(archive, 'Verify Alpha 5 archive')!=SOURCE: raise ValueError('Input archive SHA-256 does not match successful Alpha 5 CI run')
        with zipfile.ZipFile(archive) as z:
            if sorted(z.namelist())!=sorted(EXPECTED): raise ValueError('Unexpected ZIP members')
            with tempfile.TemporaryDirectory(prefix='alpha6-',dir=out) as tmp:
                base=P(tmp)
                for index,(name,(length,digest)) in enumerate(EXPECTED.items(),1):
                    log(f'PARTITION {index}/{len(EXPECTED)}: {name}; free disk {shutil.disk_usage(out).free/1024**3:.2f} GiB')
                    if z.getinfo(name).file_size!=length: raise ValueError(f'Unexpected length: {name}')
                    src=base/name
                    if extract(z,name,src,length)!=digest: raise ValueError(f'Input hash mismatch: {name}')
                    if name=='vendor.img':
                        entry={'format':'ext4 (unchanged)','input_bytes':length,'output_bytes':length,'sha256':digest}
                    else:
                        dst=out/(name.removesuffix('.img')+'.erofs.img')
                        work=base/(name+'.mounts'); work.mkdir()
                        entry=convert(src,dst,work,full=args.full_verify); entry.update(format='erofs',input_bytes=length,output_bytes=dst.stat().st_size,sha256=sha(dst, f'Hash output {dst.name}'))
                    if args.full_verify and sha(src, f'Recheck unchanged {name}')!=digest: raise ValueError('Source image changed')
                    src.unlink(); report['images'][name]=entry; save()
                    log(f'PARTITION DONE: {name}; output {entry["output_bytes"]/MIB:.1f} MiB')
        report['capacity']=capacity([i['output_bytes'] for i in report['images'].values()]); report['status']='OFFLINE CAPACITY AUDIT COMPLETE - NOT FLASHABLE'; save()
        log('Capacity calculation complete')
        print(json.dumps(report['capacity'],indent=2),flush=True)
        if not report['capacity']['fits']: raise ValueError('Images exceed conservative super capacity')
    except Exception as e:
        log(f'FAILED: {e}')
        report['error']=str(e); report['status']='FAILED OFFLINE AUDIT - NOT FLASHABLE'; save(); raise
if __name__=='__main__': main()
