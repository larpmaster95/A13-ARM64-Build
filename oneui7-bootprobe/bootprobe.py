#!/usr/bin/env python3
"""Offline diagnostic AP reconstruction. Reuses all non-system partitions byte for byte."""
import argparse, hashlib, json, os, pathlib, shutil, struct, subprocess, tarfile
from alpha62_super import ROOT,NAMES,SUPER,GROUP,ALIGN,capacity,tool,rp,require
from alpha64_sign import descriptors,index,name,carrier,u32,u64,avb,boot_descriptor
from transplant import Meta,parse_ap,V08,check_vendor,digest_stream,MEMBERS
from audit_ap import Sparse
from bootprobe_patch import patch_rc
P=pathlib.Path

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(*args):
    print('+',*map(str,args),flush=True);subprocess.run([str(x) for x in args],check=True)
def footer_descriptor(path,part):
    with path.open('rb') as f:
        f.seek(-64,2);b=f.read(64);require(b[:4]==b'AVBf','Missing AVB footer '+part)
        _,_,orig,off,n=struct.unpack_from('>IIQQQ',b,4)
        require(orig<=off and off+n<=path.stat().st_size-64 and n<1024*1024,'Invalid footer bounds')
        f.seek(off);return index(descriptors(f.read(n)))[(1,part)]
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=P);a=p.parse_args();src=a.source.resolve()
    out=ROOT/'probe-output';work=ROOT/'probe-work';require(not out.exists() and not work.exists(),'Use a fresh working directory (probe-output/probe-work already exists)')
    require(shutil.disk_usage(ROOT).free>=24*1024**3,'Need 24 GiB free on Linux runner after AP download');out.mkdir();work.mkdir();parts=work/'parts';parts.mkdir();new=work/'new';new.mkdir()
    report={'status':'incomplete','source_sha256':sha(src),'source_bytes':src.stat().st_size,'boot_tested':False,'device_trust_tested':False,'avb_flags':0,'diagnostic_only':True};key=work/'private.pem'
    def save():(out/'repair-report.json').write_text(json.dumps(report,indent=2)+'\n')
    save()
    try:
        with tarfile.open(src,'r:') as t:
            boot,_,meta=parse_ap(t,V08);check_vendor(t);(work/'boot.img').write_bytes(boot)
            m=t.getmember('super.img');sp=Sparse(t.extractfile(m),m.size);require(sp.length==SUPER,'Incorrect super geometry')
            oldhash={};sizes={}
            for n in NAMES:
                print('Extracting '+n,flush=True);v=sp.partition(n);sizes[n]=v.length;path=parts/(n+'.img');h=hashlib.sha256()
                with path.open('xb') as f:
                    while b:=v.read(8*1024**2):f.write(b);h.update(b)
                oldhash[n]=h.hexdigest();require(path.stat().st_size==sizes[n],'Short partition extraction')
                require(footer_descriptor(path,n)==meta['vbmeta.img'].desc[(1,n)][1],'Original partition descriptor mismatch '+n)
            capacity(sizes)
        report['old_partition_hashes']=oldhash;save()
        # Root is needed for a read-only loop mount and faithful metadata rebuild only.
        system=new/'system.img';patch_report=work/'system-patch.json'
        run('sudo','python3',ROOT/'bootprobe_patch.py',parts/'system.img',system,patch_report,'--uid',os.getuid(),'--gid',os.getgid())
        report['system_patch']=json.loads(patch_report.read_text());save()
        filesystem_size=system.stat().st_size;filesystem_hash=sha(system)
        old=meta['vbmeta.img'].desc[(1,'system')][1];start=164+u32(old,88);salt=old[start:start+u32(old,92)].hex()
        require(old[56:88].rstrip(b'\0')==b'sha256','Unexpected original digest algorithm')
        secret=os.environ.get('A13_AVB_KEY','')
        if secret:
            fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:f.write(secret+'\n')
        else:run('openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:4096','-out',key)
        os.chmod(key,0o600);pub=out/'developer-avb-public.pem';run('openssl','pkey','-in',key,'-pubout','-out',pub)
        sign=['--algorithm','SHA256_RSA4096','--key',rp(key),'--flags','0']
        fec=subprocess.run(['docker','run','--rm','--network','none','a13-alpha62-tools:local','sh','-c','command -v fec'],stdout=subprocess.DEVNULL).returncode==0
        md=work/'system.vbmeta';args=['add_hashtree_footer','--image',rp(system),'--partition_name','system','--partition_size',str(sizes['system']),'--hash_algorithm','sha256','--block_size','4096','--salt',salt,'--output_vbmeta_image',rp(md),*sign]
        if not fec:args+=['--do_not_generate_fec']
        avb(*args);avb('verify_image','--image',rp(system),'--key',rp(key));replacement=index(descriptors(md.read_bytes()))[(1,'system')]
        require(system.stat().st_size==sizes['system'] and u64(replacement,4)==filesystem_size and u64(replacement,20)>0 and u32(replacement,100)==0,'Unexpected signed system metadata')
        with system.open('rb') as f:require(digest_stream(f,filesystem_size)==filesystem_hash,'Filesystem bytes changed during signing')
        require(footer_descriptor(system,'system')==replacement,'Signed system footer mismatch');os.replace(system,parts/'system.img')
        for n,m in meta.items():
            expect=[(t,replacement if (t,name(t,d))==(1,'system') else d) for t,d in descriptors(m.b)];c=work/(n+'.carrier');c.write_bytes(carrier(expect));target=work/n
            avb('make_vbmeta_image','--output',rp(target),'--include_descriptors_from_image',rp(c),*sign,'--rollback_index',str(u64(m.b,112)),'--rollback_index_location',str(u32(m.b,124)))
            got=Meta(target.read_bytes());got.check_boot(boot);require(index(descriptors(got.b))==index(expect),'Unexpected new descriptor contents')
        key.unlink();newhash={n:sha(parts/(n+'.img')) for n in NAMES};require(all(oldhash[n]==newhash[n] for n in NAMES if n!='system'),'Unchanged partition modified')
        sparse=work/'super.img';args=['lpmake','--metadata-size','65536','--metadata-slots','2','--super-name','super','--device',f'super:{SUPER}:{ALIGN}:0','--group',f'main:{GROUP}','--block-size','4096','--sparse']
        for n in NAMES:args+=['--partition',f'{n}:readonly:{sizes[n]}:main','--image',f'{n}={rp(parts/(n+".img"))}']
        tool(args+['--output',rp(sparse)]);shutil.rmtree(parts)
        with sparse.open('rb') as f:
            sp=Sparse(f,sparse.stat().st_size);require(sp.length==SUPER,'Wrong rebuilt super size')
            for n in NAMES:
                v=sp.partition(n);require(v.length==sizes[n] and digest_stream(v,v.length)==newhash[n],'Super roundtrip mismatch: '+n)
        target=out/'A136B_OneUI7_BPF_DIAGNOSTIC_AP.tar'
        with tarfile.open(target,'w',format=tarfile.GNU_FORMAT) as t:
            for n in MEMBERS:t.add(work/n,arcname=n,recursive=False)
        with tarfile.open(target,'r:') as t:
            require(t.getnames()==MEMBERS,'Wrong AP members')
            for n in MEMBERS:
                with t.extractfile(n) as f:require(digest_stream(f,t.getmember(n).size)==sha(work/n),'AP roundtrip mismatch: '+n)
        shutil.rmtree(work);report.update(status='offline diagnostic AP verified; device boot and trust untested',target_sha256=sha(target),target_bytes=target.stat().st_size,new_partition_hashes=newhash,roundtrip_verified=True,system_fec=fec);save()
        (out/'SHA256SUMS').write_text(report['target_sha256']+'  '+target.name+'\n')
        # A delta may be large because system is compressed. Keep only a verified delta if smaller.
        if shutil.which('xdelta3') and shutil.disk_usage(out).free>=target.stat().st_size*2:
            delta=out/'A13-BPF-DIAGNOSTIC.xdelta';decoded=out/'verify-decoded.tar'
            try:
                run('xdelta3','-e','-S','none','-s',src,target,delta)
                if delta.stat().st_size<min(target.stat().st_size,1900*1024**2):
                    run('xdelta3','-d','-s',src,delta,decoded);require(sha(decoded)==report['target_sha256'],'Delta decode mismatch');report.update(delta_verified=True,delta_sha256=sha(delta),delta_bytes=delta.stat().st_size)
                else:delta.unlink();report['delta_verified']=False
            except (OSError,subprocess.CalledProcessError,RuntimeError) as e:
                delta.unlink(missing_ok=True);report['delta_verified']=False;report['delta_error']=str(e)
            finally:decoded.unlink(missing_ok=True)
        save();print(json.dumps(report,indent=2),flush=True)
    except Exception as e:report['error']=str(e);save();raise
    finally:key.unlink(missing_ok=True)
if __name__=='__main__':main()
