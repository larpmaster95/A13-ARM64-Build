#!/usr/bin/env python3
"""Read-only inspection of a merged A136B AP; no large temporary images."""
import argparse,bisect,hashlib,io,json,struct,tarfile,pathlib,sys
from lp_reader import parse_metadata, exact, require
from ext_reader import Ext4
from boot_image import parse_boot
P=pathlib.Path
REF={'vendor':(725614592,'01e4f6cbcfccc38bc11bdf90c0493ae28c59a1c210da8d53d7ff543e09c52321'),'odm':(4349952,'36bbb19956b6da03340f8145ffdb7b2072d236c017a8581074dbada55239f544')}
class View(io.RawIOBase):
 def __init__(self,length,read_at):self.length=length;self.pos=0;self.read_at=read_at
 def readable(self):return True
 def seekable(self):return True
 def tell(self):return self.pos
 def seek(self,off,whence=0):
  p=off+({0:0,1:self.pos,2:self.length}[whence]);require(p>=0,'Negative seek');self.pos=p;return p
 def read(self,n=-1):
  require(not self.closed,'Closed view');n=min(self.length-self.pos,n if n>=0 else self.length);n=max(0,n)
  b=self.read_at(self.pos,n) if n else b'';require(len(b)==n,'Short read');self.pos+=n;return b
class Sparse:
 def __init__(self,f,length):
  self.f=f; self.ranges=[]; self.starts=[]; self.length=length
  f.seek(0);header=exact(f,4)
  if header!=b'\x3a\xff\x26\xed':self.ranges=[(0,length,0,None)];self.starts=[0];return
  major,minor,fh,ch,bs,blocks,count,crc=struct.unpack('<4H4I',exact(f,24));require(major==1 and 28<=fh<=4096 and 12<=ch<=4096 and bs==4096 and count<=1000000,'Unsupported sparse header');f.seek(fh);pos=0
  for _ in range(count):
   typ,_,nb,total=struct.unpack('<HHII',exact(f,12));f.seek(ch-12,1);size=nb*bs;off=f.tell();require(off+total-ch<=length and total>=ch,'Invalid chunk bounds')
   if typ==0xcac1:require(total==ch+size,'Bad RAW');pattern=None
   elif typ==0xcac2:require(total==ch+4,'Bad FILL');pattern=exact(f,4)
   elif typ==0xcac3:require(total==ch,'Bad SKIP');pattern=b'\0'*4
   elif typ==0xcac4:require(total==ch+4 and nb==0,'Bad CRC');f.seek(off+4);continue
   else:raise ValueError('Unknown sparse chunk')
   if size:self.starts.append(pos);self.ranges.append((pos,pos+size,off,pattern));pos+=size
   f.seek(off+total-ch)
  require(pos==blocks*bs and f.tell()==length,'Sparse length mismatch');self.length=pos
 def read_at(self,off,n):
  require(0<=off<=off+n<=self.length,'Sparse read out of bounds');out=bytearray()
  while n:
   i=bisect.bisect_right(self.starts,off)-1;a,b,p,pat=self.ranges[i];k=min(n,b-off)
   if pat is None:self.f.seek(p+off-a);out.extend(exact(self.f,k))
   else:
    shift=(off-a)%4;out.extend((pat*((k+shift+3)//4))[shift:shift+k])
   off+=k;n-=k
  return bytes(out)
 def partition(self,name):
  _,size,ranges=parse_metadata(View(self.length,self.read_at),name)
  ranges=sorted((l,l+n,p) for p,l,n in ranges)
  def read_at(o,n):
   end=o+n;out=bytearray()
   for a,b,p in ranges:
    if b<=o:continue
    if a>=end:break
    if o<a:k=min(a,end)-o;out.extend(bytes(k));o+=k
    k=min(b,end)-o
    if k>0:out.extend(self.read_at(p+o-a,k));o+=k
   if o<end:out.extend(bytes(end-o))
   return bytes(out)
  return View(size,read_at)
def props(fs,path):
 try:n=fs.lookup(path)
 except KeyError:return None
 require(n['size']<=1024*1024,'Property file too large');data=b''.join(fs.data(n)).decode('utf-8',errors='replace');return [line.strip() for line in data.splitlines() if not line.lstrip().startswith('#') and '=' in line and any(s in line.split('=',1)[0] for s in ('cpu.abi','zygote','vndk.version','product.vendor.device','product.odm.device'))]
def elf(fs,path):
 try:n=fs.lookup(path);h=next(iter(fs.data(n)),b'')[:20]
 except KeyError:return None
 if h[:4]==b'\x7fELF' and len(h)>=20:return {'bits':h[4]*32,'machine':struct.unpack_from('<H',h,18)[0]}
 return {'not_elf':True}
def audit_partition(s,name):
 v=s.partition(name);r={'allocation_bytes':v.length,'properties':{},'library_examples':{}}
 with Ext4(v) as fs:
  for p in ('/build.prop','/etc/build.prop','/default.prop','/etc/default.prop'):
   x=props(fs,p)
   if x is not None:r['properties'][p]=x
  if name=='vendor':
   for base in ('/lib','/lib64','/lib/egl','/lib64/egl','/lib/hw','/lib64/hw'):
    try:children=fs.children(fs.lookup(base)['id'])
    except KeyError:continue
    sample={}
    for n in sorted(children):
     if not n.endswith('.so'):continue
     try:x=elf(fs,base+'/'+n)
     except (RuntimeError,StopIteration):continue
     if x and 'bits' in x:sample[n]=x
     if len(sample)>=8:break
    r['library_examples'][base]={'entries':len(children),'sample':sample}
  size,h=REF[name];r['reference_prefix_bytes']=size
  if fs.length>=size:
   hash=hashlib.sha256()
   for o in range(0,size,4*1024*1024):hash.update(fs.read(o,min(4*1024*1024,size-o)))
   r['reference_prefix_sha256']=hash.hexdigest();r['matches_recovered_alpha64_input']=hash.hexdigest()==h
 return r
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('ap',type=P,nargs='?');a=p.parse_args();ap=a.ap or P(input('Drag the merged AP TAR here: ').strip().strip('"'))
 report={'read_only':True,'source_name':ap.name}
 with tarfile.open(ap,'r:') as tar:
  bm=tar.getmember('boot.img');require(bm.size<128*1024*1024,'Unexpected boot size');boot=tar.extractfile(bm).read();_,parts,_=parse_boot(boot)
  report['boot']={'sha256':hashlib.sha256(boot).hexdigest(),'kernel_sha256':hashlib.sha256(parts[0]).hexdigest(),'ramdisk_sha256':hashlib.sha256(parts[1]).hexdigest(),'dtb_sha256':hashlib.sha256(parts[2]).hexdigest()}
  report['boot']['kernel_matches_alpha64_v06']=report['boot']['kernel_sha256']=='cc5b436a5b30cd0497851e0024d3d3403a055154504eb110f4421154cd81924b'
  report['boot']['kernel_matches_v08']=report['boot']['kernel_sha256']=='dc6b5c3979a834b845ba4abe35e87c27aff5714ac4f23d6ad4faeb4cbd684e7b'
  m=tar.getmember('super.img');s=Sparse(tar.extractfile(m),m.size)
  for name in ('odm','vendor'):
   print('Reading '+name+' directly from AP...',flush=True);report[name]=audit_partition(s,name)
 print(json.dumps(report,indent=2));out=P('a13-ap-abi-report.json');out.write_text(json.dumps(report,indent=2)+'\n');print('Saved '+str(out.resolve())+'; AP unchanged.')
if __name__=='__main__':main()
