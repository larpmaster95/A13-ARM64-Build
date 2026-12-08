"""Use the supplied intact legacy tethering APEX and matching platform overlay.
No modifications to APEX signatures, SELinux policy, or verification switches.
"""
import contextlib, hashlib, io, json, os, pathlib, re, stat, struct, subprocess, tempfile, zipfile, copy
from alpha62_super import ROOT, require, rp
from alpha64_sign import avb
from ext_reader import Ext4
P=pathlib.Path
PATCH=ROOT/'a15_boot.zip'
SHA='0aba7d720b9c838e7567ab757a4c5f0fcf3e7dab7def8f04df2d168abcbc9f10'
APEX='apex/com.android.tethering.apex'
DONOR='apex/com.google.android.tethering_compressed.apex'
SYSTEM=('bin/bpfloader','etc/init/netbpfload.rc','lib64/libbpf_android.so','lib64/libbpf_bcc.so','lib64/libbpf_minimal.so','lib64/libbrse.so','lib64/libnetd_updatable.so')
def run(*a):
 print('+',*a,flush=True);subprocess.run(list(map(str,a)),check=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def needed(p):return re.findall(r'\(NEEDED\).*?\[([^]]+)\]',subprocess.check_output(['readelf','-d',str(p)],text=True))
def module_name(b):
 # APEX manifest protobuf field 1 is the module name.
 require(b[:1]==b'\x0a' and len(b)>2 and b[1]<128,'Unsupported APEX manifest encoding')
 return b[2:2+b[1]].decode('ascii')
def inner_apex(b):
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  return z.read('original_apex') if 'original_apex' in z.namelist() else b

def validate_apex(b):
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  require(z.testzip() is None,'Corrupt patch APEX'); p=z.read('apex_payload.img'); k=z.read('apex_pubkey'); m=z.read('apex_manifest.pb')
 require(p[-64:-60]==b'AVBf','APEX payload has no AVB footer'); off=struct.unpack_from('>Q',p,len(p)-44)[0]; h=p[off:off+256]
 require(h[:4]==b'AVB0','Invalid payload vbmeta'); auth,aux=struct.unpack_from('>QQ',h,12); ko,kl=struct.unpack_from('>QQ',h,64)
 require(ko+kl<=aux and p[off+256+auth+ko:off+256+auth+ko+kl]==k,'Payload public key mismatch')
 require(b'APK Sig Block 42' in b[-65536:],'APK signing block missing')
 return p,module_name(m)

def load_patch(path=PATCH):
 require(sha(path.read_bytes())==SHA,'Unexpected a15_boot.zip revision')
 with zipfile.ZipFile(path) as z:
  files=[i.filename for i in z.infolist() if not i.is_dir()]
  require(len(files)==len(set(files)) and set(files)=={'system/'+n for n in (*SYSTEM,APEX)},'Unexpected patch entries')
  result={n:z.read('system/'+n) for n in (*SYSTEM,APEX)}
 for n in SYSTEM:
  if n.endswith('.so') or n.startswith('bin/'):
   b=result[n];require(b[:5]==b'\x7fELF\x02' and b[18:20]==b'\xb7\x00','Not ARM64: '+n)
 require(b'service bpfloader /system/bin/bpfloader' in result['etc/init/netbpfload.rc'],'Wrong init configuration')
 p,m=validate_apex(result[APEX]);require(m=='com.android.tethering','Wrong patch module')
 return result

def read_payload_files(payload):
 result={}
 with Ext4(payload) as fs:
  for rel,node in fs.walk('/'):
   if stat.S_ISREG(node['mode']) and rel.startswith(('lib/','lib64/','bin/')):
    b=b''.join(fs.data(node))
    if b[:4]==b'\x7fELF':result[rel]=b
  require(b''.join(fs.data(fs.lookup('/apex_manifest.pb')))==zipfile.ZipFile(io.BytesIO(load_patch()[APEX])).read('apex_manifest.pb'),'Inner manifest mismatch')
 return result

def dependency_audit(files,payload_files,platform,apex,art,work):
 missing={};details={}
 for area,items in [('platform',files),('apex',payload_files)]:
  for rel,b in items.items():
   if b[:4]!=b'\x7fELF':continue
   abi='lib64' if b[4]==2 else 'lib'; f=work/'elf-check';f.write_bytes(b);deps=needed(f);f.unlink()
   available=set(platform[abi])|{'libc.so','libm.so','libdl.so'}
   if area=='apex':available|=set(apex[abi])|set(art[abi])
   name=area+'/'+rel;details[name]=deps
   absent=sorted(set(deps)-available)
   if absent:missing[name]=absent
 return {'dependencies':details,'missing':missing}

def replace(tree,rel,data,manifest,template=None):
 p=tree/rel;require(p.resolve()==p.absolute(),'Symlink or escaping path: '+rel)
 if p.exists():
  require(p.is_file() and not p.is_symlink() and p.stat().st_nlink==1 and rel in manifest,'Unexpected existing inode: '+rel)
 else:
  require(template in manifest and p.parent.is_dir() and rel not in manifest,'No metadata template for new file: '+rel)
  prior=copy.deepcopy(manifest[template]);require(stat.S_ISREG(prior['mode']) and not prior.get('hardlink_first'),'Invalid metadata template')
  require(set(prior['xattrs'])=={'security.selinux'} and bytes.fromhex(prior['xattrs']['security.selinux']).rstrip(b'\0')in (b'u:object_r:system_file:s0',b'u:object_r:system_lib_file:s0'),'Unexpected library label; refusing new inode')
  manifest[rel]=prior
 p.write_bytes(data)
 return p

@contextlib.contextmanager
def mount_image(image,point,fs):
 point.mkdir();run('mount','-t',fs,'-o','loop,ro,nosuid,nodev,noexec'+(',noload' if fs=='ext4' else ''),image,point)
 try:yield point
 finally:run('umount',point)

def fs_kind(p):
 with p.open('rb') as f:f.seek(1024);sb=f.read(128)
 if sb[:4]==b'\xe2\xe1\xf5\xe0':return 'erofs'
 if sb[56:58]==b'\x53\xef':return 'ext4'
 raise RuntimeError('Unsupported APEX filesystem')

def art_names(sys,work):
 candidates=[p for p in (sys/'apex').iterdir() if p.is_file() and re.fullmatch(r'com\.(?:google\.)?android\.art(?:_compressed)?\.(?:apex|capex)',p.name)]
 require(len(candidates)==1,'Expected exactly one ART APEX')
 with zipfile.ZipFile(io.BytesIO(inner_apex(candidates[0].read_bytes()))) as z:
  image=work/'art.img';image.write_bytes(z.read('apex_payload.img'))
 try:
  with mount_image(image,work/'art-mount',fs_kind(image)) as m:
   return {abi:{p.name for p in (m/abi).iterdir() if p.is_file()} if (m/abi).is_dir() else set() for abi in ('lib','lib64')}
 finally:image.unlink()

def apply_network(tree,work,reportdir,manifest):
 files=load_patch();reportdir.mkdir(exist_ok=True);sys=tree/'system';dest=sys/DONOR
 require(dest.is_file() and not dest.is_symlink(),'Expected donor tethering APEX missing')
 with zipfile.ZipFile(io.BytesIO(inner_apex(dest.read_bytes()))) as z:old=module_name(z.read('apex_manifest.pb'))
 data,mod=validate_apex(files[APEX]);require(old==mod,f'APEX module identity differs: donor={old}, patch={mod}')
 signed=work/'legacy.apex';signed.write_bytes(files[APEX]);payload=work/'legacy-payload.img';payload.write_bytes(data)
 run('apksigner','verify','--min-sdk-version','35',signed)
 avb('verify_image','--image',rp(payload))
 run('e2fsck','-fn',payload)
 payload_files=read_payload_files(payload)
 platform={abi:{p.name for p in (sys/abi).iterdir() if p.is_file()} for abi in ('lib','lib64')}
 platform['lib64']|={P(n).name for n in SYSTEM if n.startswith('lib64/')}
 apex={abi:{P(n).name for n in payload_files if n.startswith(abi+'/')} for abi in ('lib','lib64')}
 art=art_names(sys,work)
 audit=dependency_audit(files,payload_files,platform,apex,art,work)
 (reportdir/'dependency-report.json').write_text(json.dumps(audit,indent=2));require(not audit['missing'],'Unresolved patch DT_NEEDED: '+json.dumps(audit['missing']))
 # The original archive provides the matching init and libraries. Preserve original
 # metadata for replaced files; give newly added ordinary libs the donor library label.
 for rel in SYSTEM:replace(tree,'system/'+rel,files[rel],manifest,'system/lib64/libbpf_android.so')
 # Keep the original filesystem path and inode metadata; APEX module identity is
 # read from the signed manifest, not inferred from the filename.
 replace(tree,'system/'+DONOR,files[APEX],manifest)
 report={'patch_sha256':SHA,'module_name':mod,'apex_original_bytes_preserved':True,'apex_signature_verified':True,'payload_verified':True,'dependencies':audit,'files_applied':list(SYSTEM)+[DONOR],'runtime_test':'requires device'}
 (reportdir/'networking-report.json').write_text(json.dumps(report,indent=2));return report

def smoke():
 files=load_patch();data,mod=validate_apex(files[APEX])
 with tempfile.TemporaryDirectory(dir=ROOT,prefix='legacy-smoke-') as d:
  w=P(d);a=w/'legacy.apex';a.write_bytes(files[APEX]);p=w/'payload.img';p.write_bytes(data)
  run('apksigner','verify','--min-sdk-version','35',a)
  avb('verify_image','--image',rp(p));run('e2fsck','-fn',p)
  print('Actual payload ELF count:',len(read_payload_files(p)),flush=True)
if __name__=='__main__':
 import sys
 f=load_patch(); print('Validated a15_boot.zip:',len(f),'files')
 if '--smoke' in sys.argv:smoke()
