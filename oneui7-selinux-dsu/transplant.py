#!/usr/bin/env python3
"""Offline A136B Alpha64 -> One UI 7 boot transplant. No device operations."""
import argparse, hashlib, json, pathlib, shutil, struct, tarfile, io, os, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from boot_image import parse_boot
from audit_ap import Sparse
P=pathlib.Path
MEMBERS=['boot.img','super.img','vbmeta.img','vbmeta_system.img']
PARTS={'system','system_ext','product','vendor','odm'}
V06='cc5b436a5b30cd0497851e0024d3d3403a055154504eb110f4421154cd81924b'
V08='dc6b5c3979a834b845ba4abe35e87c27aff5714ac4f23d6ad4faeb4cbd684e7b'
REF='01e4f6cbcfccc38bc11bdf90c0493ae28c59a1c210da8d53d7ff543e09c52321'
VENDOR_BYTES=725614592
CHUNK=8*1024*1024

def need(ok,msg):
    if not ok: raise ValueError(msg)
def u32(b,o):return struct.unpack_from('>I',b,o)[0]
def u64(b,o):return struct.unpack_from('>Q',b,o)[0]
def sha(b):return hashlib.sha256(b).hexdigest()
def encode_key(pub):
    n=pub.public_numbers().n
    need(pub.key_size==4096 and pub.public_numbers().e==65537,'Expected RSA4096 exponent 65537')
    return struct.pack('>II',4096,(-pow(n,-1,1<<32))%(1<<32))+n.to_bytes(512,'big')+pow(2,8192,n).to_bytes(512,'big')

class Meta:
    def __init__(self,b):
        self.b=b;need(len(b)>=256 and b[:4]==b'AVB0','Invalid VBMeta')
        self.auth,self.aux=u64(b,12),u64(b,20);self.base=256+self.auth;self.end=self.base+self.aux
        need(self.end==len(b) and self.auth%64==0 and self.aux%64==0,'Unexpected VBMeta length/trailer; only developer AP supported')
        need(u32(b,28)==2 and u32(b,120)==0,'Only SHA256_RSA4096 with verification enabled is supported')
        self.ho,self.hl=u64(b,32),u64(b,40);self.so,self.sl=u64(b,48),u64(b,56)
        self.ko,self.kl=u64(b,64),u64(b,72);self.do,self.dl=u64(b,96),u64(b,104)
        need(self.hl==32 and self.sl==512 and self.kl==1032 and self.ho+self.hl<=self.auth and self.so+self.sl<=self.auth and self.ko+self.kl<=self.aux and self.do+self.dl<=self.aux,'Unexpected AVB field bounds')
        need(u64(b,88)==0,'Custom key metadata unsupported')
        need(self.ho+self.hl<=self.so or self.so+self.sl<=self.ho,'Overlapping authentication fields')
        need(self.ko+self.kl<=self.do or self.do+self.dl<=self.ko,'Overlapping auxiliary fields')
        self.key=b[self.base+self.ko:self.base+self.ko+self.kl]
        n=int.from_bytes(self.key[8:520],'big');pub=rsa.RSAPublicNumbers(65537,n).public_key()
        need(encode_key(pub)==self.key,'Invalid embedded RSA key')
        msg=b[:256]+b[self.base:self.end];need(hashlib.sha256(msg).digest()==b[256+self.ho:256+self.ho+32],'AVB header/aux digest mismatch')
        pub.verify(b[256+self.so:256+self.so+512],msg,padding.PKCS1v15(),hashes.SHA256())
        self.desc={};pos=self.base+self.do;end=pos+self.dl
        while pos<end:
            need(pos+16<=end,'Short descriptor');tag,size=struct.unpack_from('>QQ',b,pos);start=pos+16;stop=start+size
            need(stop<=end and size%8==0,'Invalid descriptor size');d=b[start:stop]
            need(tag in (0,1,2,4),'Unsupported descriptor type')
            off,no={0:(16,0),1:(164,88),2:(116,40),4:(76,4)}[tag]
            need(len(d)>=off,'Short descriptor body');nlen=u64(d,no) if tag==0 else u32(d,no)
            need(off+nlen<=len(d),'Short descriptor name');name=d[off:off+nlen].decode('ascii');k=(tag,name)
            need(k not in self.desc,'Duplicate descriptor');self.desc[k]=(start,d);pos=stop
    def boot_updated(self,boot):
        old=self.desc.get((2,'boot'))
        if old is None:return None
        _,d=old; n,s,l=u32(d,40),u32(d,44),u32(d,48);start=116+n
        need(d[8:40].rstrip(b'\0')==b'sha256' and l==32 and start+s+l<=len(d),'Unexpected boot descriptor')
        out=bytearray(d);struct.pack_into('>Q',out,0,len(boot));out[start+s:start+s+l]=hashlib.sha256(d[start:start+s]+boot).digest();return bytes(out)
    def check_boot(self,boot):
        d=self.boot_updated(boot);need(d is None or d==self.desc[(2,'boot')][1],'Boot digest mismatch')
    def resigned(self,boot,key):
        b=bytearray(self.b);d=self.boot_updated(boot)
        if d is not None:
            off,old=self.desc[(2,'boot')];b[off:off+len(old)]=d
        b[self.base+self.ko:self.base+self.ko+self.kl]=encode_key(key.public_key())
        msg=bytes(b[:256]+b[self.base:self.end]);b[256+self.ho:256+self.ho+32]=hashlib.sha256(msg).digest();b[256+self.so:256+self.so+512]=key.sign(msg,padding.PKCS1v15(),hashes.SHA256())
        result=Meta(bytes(b));result.check_boot(boot)
        need(result.b[:256]==self.b[:256],'Header changed')
        need(set(result.desc)==set(self.desc) and all(result.desc[k][1]==v[1] for k,v in self.desc.items() if k!=(2,'boot')),'Non-boot descriptor changed')
        return result.b

def member(t,name,limit):
    m=t.getmember(name);need(m.isfile() and 0<m.size<=limit,'Unexpected member '+name);return t.extractfile(m).read()
def parse_ap(t,expected):
    need(t.getnames()==MEMBERS and all(m.isfile() for m in t.getmembers()),'Expected merged experimental AP TAR with exactly four members')
    b=member(t,'boot.img',64*1024*1024);_,parts,_=parse_boot(b)
    accepted=(expected,) if isinstance(expected,str) else tuple(expected)
    need(sha(parts[0]) in accepted,'Unexpected kernel; check AP selection')
    meta={n:Meta(member(t,n,1024*1024)) for n in MEMBERS[2:]}
    need((2,'boot') in meta['vbmeta.img'].desc,'Missing boot digest')
    for m in meta.values():
        m.check_boot(b);need({n for tag,n in m.desc if tag==1}==PARTS,'Unexpected logical partition list')
    need(all(meta['vbmeta.img'].desc[(1,n)][1]==meta['vbmeta_system.img'].desc[(1,n)][1] for n in PARTS),'System metadata disagrees')
    return b,parts,meta

def digest_stream(f,n=None):
    h=hashlib.sha256();count=0
    while n is None or count<n:
        b=f.read(CHUNK if n is None else min(CHUNK,n-count))
        if not b:break
        h.update(b);count+=len(b)
    need(n is None or count==n,'Short partition read');return h.hexdigest()
def check_vendor(t):
    m=t.getmember('super.img');s=Sparse(t.extractfile(m),m.size);need(s.length==6777995264,'Unexpected A136B super geometry');v=s.partition('vendor');need(v.length>=VENDOR_BYTES,'Vendor too short')
    h=digest_stream(v,VENDOR_BYTES);need(h==REF,'Vendor differs from known Alpha64 filesystem; no automatic transplant');return h
class HashReader:
    def __init__(self,f):self.f=f;self.h=hashlib.sha256();self.done=0
    def read(self,n):
        b=self.f.read(n);self.h.update(b);self.done+=len(b)
        if self.done//(512*1024**2)!=(self.done-len(b))//(512*1024**2):print(f'Super copied: {self.done/1024**3:.2f} GiB',flush=True)
        return b

def write_ap(src,boot,metas,out):
    hashes_out={};m=src.getmember('super.img')
    with tarfile.open(out,'w',format=tarfile.GNU_FORMAT) as t:
        for name in MEMBERS:
            if name=='super.img':
                with src.extractfile(m) as f:
                    r=HashReader(f);t.addfile(m,r);need(r.done==m.size,'Short super copy');hashes_out[name]=r.h.hexdigest()
            else:
                b=boot if name=='boot.img' else metas[name];i=tarfile.TarInfo(name);i.size=len(b);i.mode=0o644;t.addfile(i,io.BytesIO(b));hashes_out[name]=sha(b)
    with tarfile.open(out,'r:') as t:
        need(t.getnames()==MEMBERS,'Output TAR member mismatch')
        for n in MEMBERS:
            with t.extractfile(n) as f:need(digest_stream(f,t.getmember(n).size)==hashes_out[n],'Output hash mismatch '+n)
    return hashes_out

def ask(label):return P(input(label+' (drag merged TAR here): ').strip().strip('"'))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('alpha64',type=P,nargs='?');p.add_argument('oneui7',type=P,nargs='?');p.add_argument('--build',action='store_true');p.add_argument('--reverse',action='store_true',help='Control experiment: v0.8 boot on working 6.1 super');p.add_argument('--key',type=P,help='Existing authorized developer RSA4096 private key (optional for offline build)');p.add_argument('--out',type=P);a=p.parse_args()
    source=(a.alpha64 or ask('Working Alpha64 One UI 6.1 AP')).resolve();target=(a.oneui7 or ask('Latest One UI 7 AP')).resolve();need(source!=target,'Choose two different APs');basepath=source if a.reverse else target;out=(a.out or basepath.with_name('A136B_OneUI61_V08_KERNEL_EXPERIMENTAL_AP.tar' if a.reverse else 'A136B_OneUI7_V06_KERNEL_EXPERIMENTAL_AP.tar')).resolve();report=basepath.with_name('A13-AP-reverse-report.json' if a.reverse else 'A13-AP-transplant-report.json');need(out not in (source,target,report) and report.resolve() not in (source,target),'Output/report overlaps input')
    rep={'status':'incomplete','source':source.name,'target':target.name,'device_writes':False,'boot_tested':False,'device_trust_tested':False,'reverse_control':a.reverse}
    def save():report.write_text(json.dumps(rep,indent=2)+'\n',encoding='utf-8')
    try:
        with tarfile.open(source,'r:') as s,tarfile.open(target,'r:') as t:
            print('Checking source and target boot images and embedded AVB signatures...',flush=True);old,op,om=parse_ap(s,V06);new,np,nm=parse_ap(t,V08)
            rep['boot']={'source_sha256':sha(old),'target_sha256':sha(new),'source_kernel':sha(op[0]),'target_kernel':sha(np[0]),'ramdisk_equal':op[1]==np[1],'dtb_equal':op[2]==np[2]}
            need(op[1]==np[1] and op[2]==np[2],'Ramdisk or DTB differs; refusing automatic boot transplant')
            print('Checking both vendor filesystems without extracting super...',flush=True);rep['vendor_filesystem_sha256']={'source':check_vendor(s),'target':check_vendor(t)}
            rep['hashtree_descriptor_equal']={n:om['vbmeta.img'].desc[(1,n)][1]==nm['vbmeta.img'].desc[(1,n)][1] for n in sorted(PARTS)}
            rep['status']='audit passed';save();print(json.dumps(rep,indent=2),flush=True)
            if not a.build:return
            base,boot,metadata=(s,new,om) if a.reverse else (t,old,nm)
            need(not out.exists(),'Output exists; remove or select a different output');need(shutil.disk_usage(out.parent).free>=basepath.stat().st_size+128*1024**2,'Insufficient free space for new AP')
            if a.key:key=serialization.load_pem_private_key(a.key.read_bytes(),password=None)
            else:key=rsa.generate_private_key(public_exponent=65537,key_size=4096)
            need(isinstance(key,rsa.RSAPrivateKey) and key.key_size==4096,'Expected RSA4096 private key')
            keyblob=encode_key(key.public_key());rep['signing_key_matches_target']={n:keyblob==m.key for n,m in metadata.items()};rep['developer_key_public_sha256']=sha(keyblob)
            rep['warning']='Developer-signed offline experiment. Device key trust not established. v0.6 lacks v0.8 BPF changes; Android 15 may still fail.'
            metas={n:m.resigned(boot,key) for n,m in metadata.items()};temp=out.with_suffix('.partial');need(not temp.exists(),'Partial output already exists')
            try:
                rep['output_member_sha256']=write_ap(base,boot,metas,temp);temp.rename(out)
            finally:temp.unlink(missing_ok=True)
            rep.update(status='offline developer-signed boot transplant verified; runtime and trust untested',output=out.name,output_bytes=out.stat().st_size,super_unchanged=True,avb_flags=0)
            save();print('Saved '+str(out),flush=True)
    except Exception as e:rep['error']=str(e);save();raise
    finally:print('Report: '+str(report),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:print('STOP: '+str(e),file=sys.stderr);sys.exit(1)
