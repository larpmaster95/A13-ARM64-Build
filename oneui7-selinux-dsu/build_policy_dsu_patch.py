"""Create signed replacement guest partitions from the exact original AP release."""
import argparse, hashlib, json, os, pathlib, struct, subprocess, tarfile, tempfile, zipfile
from audit_ap import Sparse
from transplant import parse_ap,V06,V08,check_vendor,digest_stream,sha,member
from boot_image import parse_boot
from dsu_pack import footer,transfer
from alpha62_super import ROOT,rp,require
from alpha64_sign import avb,u32
P=pathlib.Path
SOURCE_EXT='b6d94a304e894a64a8760862b52928ca46199e91340384dcc137839934a2d182'
NAMES=('system','product','system_ext','odm','vendor')
CHANGED=('system_ext','vendor')
def filehash(p):
    with p.open('rb') as f:return digest_stream(f)
def sign(p,n,desc,key):
    oldsize=p.stat().st_size;h=filehash(p)
    require(oldsize%4096==0,'Filesystem size not aligned')
    salt=desc[164+u32(desc,88):164+u32(desc,88)+u32(desc,92)].hex()
    require(desc[56:88].rstrip(b'\0')==b'sha256','Unsupported hashtree algorithm')
    size=(oldsize+oldsize//20+4*1024**2+4095)//4096*4096
    args=['add_hashtree_footer','--image',rp(p),'--partition_name',n,'--partition_size',str(size),'--hash_algorithm','sha256','--block_size','4096','--salt',salt,'--algorithm','SHA256_RSA4096','--key',rp(key),'--flags','0']
    fec=subprocess.run(['docker','run','--rm','--network','none','a13-alpha62-tools:local','sh','-c','command -v fec'],stdout=subprocess.DEVNULL).returncode==0
    if not fec:args+=['--do_not_generate_fec']
    avb(*args);avb('verify_image','--image',rp(p),'--key',rp(key))
    with p.open('rb') as f:
        require(digest_stream(f,oldsize)==h,'Signing changed filesystem bytes');m,d=footer(f,size,n)
    require(p.stat().st_size==size,'Signed size mismatch')
    return {'bytes':size,'sha256':filehash(p),'avb_public_key_sha256':sha(m.key)}
def main():
    a=argparse.ArgumentParser();a.add_argument('source',type=P);a.add_argument('--out',type=P,required=True);a=a.parse_args();out=a.out.resolve();out.parent.mkdir(parents=True,exist_ok=True);require(not out.exists(),'Output already exists')
    report={'kind':'A13-DSU-SELINUX-DIAGNOSTIC-v1','source':{},'replacement':{},'strict_source_audit':'FAILED: legacy and Android 15 policy neverallow conflicts remain','offline_init_profile':'passed on collected policy set','boot_tested':False,'device_key_trust_tested':False,'avb_flags':0,'enforcement_changes':False,'allow_rules_added':False}
    with tempfile.TemporaryDirectory(dir=ROOT,prefix='selinux-work-') as td,tarfile.open(a.source,'r:') as t:
        work=P(td);b=member(t,'boot.img',64*1024*1024);_,pieces,_=parse_boot(b);k=sha(pieces[0]);require(k in (V06,V08),'Unknown kernel');_,_,meta=parse_ap(t,k);check_vendor(t)
        sm=t.getmember('super.img');sp=Sparse(t.extractfile(sm),sm.size);descs={}
        for n in NAMES:
            v=sp.partition(n);size=v.length;m,d=footer(v,size,n);require(d==meta['vbmeta.img'].desc[(1,n)][1],'AVB mismatch '+n);descs[n]=d
            if n in CHANGED:
                sub=work/n;sub.mkdir();p=sub/(n+'.img')
                with p.open('xb') as f:h=transfer(v,f,size,n)
                avb('verify_image','--image',rp(p))
                with p.open('rb') as f:f.seek(size-64);orig=struct.unpack('>IIQQQ',f.read(36)[4:36])[2]
                with p.open('r+b') as f:f.truncate(orig)
            else:h=digest_stream(v,size)
            report['source'][n]={'bytes':size,'sha256':h,'avb_public_key_sha256':sha(m.key)}
        require(report['source']['system_ext']['sha256']==SOURCE_EXT,'Wrong system_ext revision: choose exact AP used to export the failing DSU')
        key=work/'developer.pem';secret=os.environ.get('A13_AVB_KEY','')
        if secret:key.write_text(secret+'\n');os.chmod(key,0o600)
        else:subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:4096','-out',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);os.chmod(key,0o600)
        try:
            with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=True) as z:
                for n in CHANGED:
                    src=work/n/(n+'.img');sub=work/('fixed-'+n);sub.mkdir();dst=sub/(n+'.img')
                    subprocess.run(['sudo','python3',str(ROOT/'rebuild_policy_image.py'),n,str(src),str(dst),'--uid',str(os.getuid()),'--gid',str(os.getgid())],check=True)
                    report['replacement'][n]=sign(dst,n,descs[n],key);z.write(dst,n+'.img')
                z.writestr('manifest.json',json.dumps(report,indent=2)+'\n')
            with zipfile.ZipFile(out) as z:
                for n in CHANGED:
                    with z.open(n+'.img') as f:require(digest_stream(f)==report['replacement'][n]['sha256'],'Replacement ZIP readback mismatch')
            print(json.dumps(report,indent=2),flush=True)
        except BaseException:out.unlink(missing_ok=True);raise
        finally:key.unlink(missing_ok=True)
if __name__=='__main__':main()
