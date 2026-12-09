#!/usr/bin/env python3
"""Read an existing experimental AP and create a DSU ZIP; never writes to a device."""
import argparse, contextlib, hashlib, json, os, pathlib, shutil, struct, subprocess, tarfile, tempfile, time, zipfile
from audit_ap import Sparse
from transplant import Meta, parse_ap, V06, V08, check_vendor, digest_stream, sha
from alpha62_super import ROOT, SUPER, rp, require
from alpha64_sign import avb, u32
P=pathlib.Path
CHUNK=8*1024**2
DEFAULT=('system','product','system_ext','odm')
ALL=DEFAULT+('vendor',)

def footer(v,size,part):
    v.seek(size-64); b=v.read(64)
    require(len(b)==64 and b[:4]==b'AVBf','Missing AVB footer: '+part)
    _,_,orig,off,n=struct.unpack_from('>IIQQQ',b,4)
    require(0<orig<=off and 256<=n<=1024**2 and off+n<=size-64,'Invalid footer bounds: '+part)
    v.seek(off); m=Meta(v.read(n)); require((1,part) in m.desc,'Missing hashtree: '+part)
    d=m.desc[(1,part)][1]; require(u32(d,100)==0,'Unexpected hashtree flags: '+part)
    v.seek(0); return m,d

def transfer(src,dst,size,label):
    h=hashlib.sha256(); done=0; last=time.monotonic()
    while done<size:
        b=src.read(min(CHUNK,size-done)); require(bool(b),'Short read: '+label)
        dst.write(b);h.update(b);done+=len(b)
        if time.monotonic()-last>=5:
            print(f'{label}: {done/1024**2:.0f}/{size/1024**2:.0f} MiB',flush=True);last=time.monotonic()
    print(f'{label}: {done:,} bytes',flush=True); return h.hexdigest()

def write_entry(z,name,v,size):
    v.seek(0); i=zipfile.ZipInfo(name+'.img'); i.file_size=size;i.compress_type=zipfile.ZIP_DEFLATED
    # Seekable output records sizes in local headers; no streaming data descriptors.
    i._compresslevel=1
    with z.open(i,'w',force_zip64=size>=zipfile.ZIP64_LIMIT) as f:return transfer(v,f,size,name)

def verify_zip(path,entries):
    with zipfile.ZipFile(path) as z:
        require(z.namelist()==[n+'.img' for n in entries],'Unexpected ZIP entries')
        for n,e in entries.items():
            i=z.getinfo(n+'.img');require(i.file_size==e['bytes'] and not i.flag_bits&8,'ZIP size/header mismatch: '+n)
            with z.open(i) as f:require(digest_stream(f,i.file_size)==e['sha256'] and not f.read(1),'ZIP readback mismatch: '+n)

def diagnostic(v,size,old,work,keyfile):
    # Only system needs to exist as a temporary image. Keep AP and other images untouched.
    src=work/'original-system.img'; dest=work/'system.img'; rep=work/'patch.json'
    v.seek(0)
    with src.open('xb') as f:transfer(v,f,size,'Extracting system for diagnostic')
    subprocess.run(['sudo','python3',str(ROOT/'bootprobe_patch.py'),str(src),str(dest),str(rep),'--uid',str(os.getuid()),'--gid',str(os.getgid())],check=True)
    fs_size=dest.stat().st_size
    with dest.open('rb') as f:fs_hash=digest_stream(f)
    src.unlink()
    key=work/'key.pem'
    if keyfile:
        key.write_bytes(keyfile.read_bytes());os.chmod(key,0o600)
    elif os.environ.get('A13_AVB_KEY'):
        key.write_text(os.environ['A13_AVB_KEY']+'\n');os.chmod(key,0o600)
    else:
        subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:4096','-out',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);os.chmod(key,0o600)
    salt=old[164+u32(old,88):164+u32(old,88)+u32(old,92)].hex()
    require(old[56:88].rstrip(b'\0')==b'sha256','Unexpected hash algorithm')
    # Hashtree integrity remains on; FEC is optional and retained when supported.
    fec=subprocess.run(['docker','run','--rm','--network','none','a13-alpha62-tools:local','sh','-c','command -v fec'],stdout=subprocess.DEVNULL).returncode==0
    args=['add_hashtree_footer','--image',rp(dest),'--partition_name','system','--partition_size',str(size),'--hash_algorithm','sha256','--block_size','4096','--salt',salt,'--algorithm','SHA256_RSA4096','--key',rp(key),'--flags','0']
    if not fec:args+=['--do_not_generate_fec']
    try:
        avb(*args);avb('verify_image','--image',rp(dest),'--key',rp(key))
    finally:key.unlink(missing_ok=True)
    require(dest.stat().st_size==size,'Unexpected signed system size')
    with dest.open('rb') as f:
        require(digest_stream(f,fs_size)==fs_hash,'Signing changed system filesystem bytes')
        footer(f,size,'system')
    return dest,json.loads(rep.read_text())

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=P,nargs='?');p.add_argument('--out',type=P);p.add_argument('--diagnostic',action='store_true',help='Linux only; rebuild system with BPF diagnostic and sign it');p.add_argument('--include-vendor',action='store_true',help='Also package vendor; by default retain matching Alpha64 host vendor');p.add_argument('--key',type=P,help='Optional authorized signing key for diagnostic');a=p.parse_args()
    src=(a.source or P(input('Drag latest merged One UI 7 AP here: ').strip().strip('"'))).resolve()
    names=ALL if a.include_vendor else DEFAULT
    out=(a.out or src.parent/('A13_OneUI7_BPF_DSU.zip' if a.diagnostic else 'A13_OneUI7_DSU.zip')).resolve()
    report_path=out.with_suffix('.report.json');partial=out.with_suffix('.zip.partial')
    require(out.suffix.lower()=='.zip' and out.parent.is_dir(),'Output must be a ZIP in an existing directory')
    require(not any(x.exists() for x in (out,report_path,partial)),'Output exists; choose a new filename')
    require(src.is_file() and src!=out,'Invalid source AP')
    if a.diagnostic:require(os.name=='posix' and shutil.which('docker') and shutil.which('sudo'),'Diagnostic requires Linux/WSL2 with prepared EROFS and Docker tools')
    report={'source':src.name,'mode':'bpf-diagnostic' if a.diagnostic else 'unchanged-export','host_kernel':'not included; uses installed host boot image','host_vendor':'packaged' if a.include_vendor else 'retain working Alpha64 hybrid vendor','device_writes':False,'boot_tested':False,'device_trust_tested':False,'avb_flags':0,'partitions':{}}
    try:
        with tarfile.open(src,'r:') as t:
            _,boot_parts,meta=parse_ap(t,(V06,V08))
            kernel_hash=sha(boot_parts[0])
            report['source_ap_kernel_sha256']=kernel_hash
            report['source_ap_kernel']='v0.6' if kernel_hash==V06 else 'v0.8'
            print('Source AP kernel: '+report['source_ap_kernel']+' (not included in DSU)',flush=True)
            report['vendor_filesystem_sha256']=check_vendor(t)
            sm=t.getmember('super.img'); sp=Sparse(t.extractfile(sm),sm.size);require(sp.length==SUPER,'Unexpected super geometry')
            sizes={n:sp.partition(n).length for n in names}
            require(shutil.disk_usage(out.parent).free>=sum(sizes.values())+128*1024**2,'Not enough output space (conservative uncompressed bound)')
            if a.diagnostic:
                need=20*1024**3
                if ROOT.stat().st_dev==out.parent.stat().st_dev:need+=sum(sizes.values())+128*1024**2
                require(shutil.disk_usage(ROOT).free>=need,'Insufficient Linux workspace for system rebuild and DSU output')
            with tempfile.TemporaryDirectory(dir=ROOT,prefix='dsu-') if a.diagnostic else contextlib.nullcontext(None) as temp:
                with zipfile.ZipFile(partial,'x',allowZip64=True) as z:
                    for n in names:
                        v=sp.partition(n);size=sizes[n];oldm,d=footer(v,size,n)
                        require(d==meta['vbmeta.img'].desc[(1,n)][1],'Original AP hashtree mismatch: '+n)
                        if n=='system' and a.diagnostic:
                            path,patch=diagnostic(v,size,d,P(temp),a.key);report['system_patch']=patch
                            with path.open('rb') as f:
                                newm,_=footer(f,size,n);h=write_entry(z,n,f,size)
                            keyhash=hashlib.sha256(newm.key).hexdigest()
                        else:
                            h=write_entry(z,n,v,size);keyhash=hashlib.sha256(oldm.key).hexdigest()
                        report['partitions'][n]={'bytes':size,'sha256':h,'avb_public_key_sha256':keyhash}
        verify_zip(partial,report['partitions']);report['mixed_signing_keys']=len({x['avb_public_key_sha256'] for x in report['partitions'].values()})>1
        report['raw_guest_image_bytes']=sum(sizes.values());report['zip_bytes']=partial.stat().st_size
        with partial.open('rb') as f:report['zip_sha256']=digest_stream(f)
        report['status']='ZIP verified; existing footer signatures checked, device trust and runtime not established'
        partial.rename(out);report_path.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2),flush=True);print('Created '+str(out),flush=True)
    except BaseException:
        partial.unlink(missing_ok=True);raise
if __name__=='__main__':main()
