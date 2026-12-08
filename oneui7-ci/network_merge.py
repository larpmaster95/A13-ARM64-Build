"""Integrate the supplied legacy-BPF patch as a developer-signed experiment.
Never modify verification settings. Fail on missing runtime libraries or bad images.
"""
import contextlib, hashlib, json, os, pathlib, re, shutil, stat, struct, subprocess, zipfile
from alpha62_super import ROOT, require, aligned, rp, tool
from alpha64_sign import avb
P=pathlib.Path
PATCH=ROOT/'bpfloader-pach.zip'
PREFIX='bpfloader-pach-Android-16/system/'
AP='apex/com.android.tethering/apex_payload.img/'
SYSTEM=('bin/bpfloader','lib64/libbpf_android.so','etc/init/netbpfload.rc')
PAYLOAD=('bin/netbpfload','javalib/framework-connectivity.jar','javalib/service-connectivity.jar','lib64/libcom.android.tethering.dns_helper.so','lib64/libnetd_updatable.so','lib64/libnetworkstats.so','lib64/libservice-connectivity.so')

def run(*a):
 print('+', *a,flush=True);subprocess.run(list(map(str,a)),check=True)
def out(*a):return subprocess.check_output(list(map(str,a)),text=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def load_patch(path=PATCH):
 require(sha(path.read_bytes())=='487633be2e66d2a8c1e5071bc5ec6374df24a766cc47dcf799cb5a677db0bff5','Unexpected patch revision')
 with zipfile.ZipFile(path) as z:
  names=[x.filename for x in z.infolist() if not x.is_dir()]
  wanted={PREFIX+n for n in SYSTEM}|{PREFIX+AP+n for n in PAYLOAD}
  require(len(names)==len(set(names)), 'Duplicate patch paths')
  require(set(names)==wanted|{'bpfloader-pach-Android-16/README.md'},'Unexpected patch files')
  require(all(z.getinfo(n).file_size<32*1024**2 for n in wanted),'Unexpected patch size')
  files={n[len(PREFIX):]:z.read(n) for n in wanted}
  for n,b in files.items():
   if n.endswith('.so') or '/bin/' in '/'+n:
    require(b[:5]==b'\x7fELF\x02' and b[18:20]==b'\xb7\x00','Not ARM64: '+n)
   if n.endswith('.jar'):
    import io
    with zipfile.ZipFile(io.BytesIO(b)) as j:require(j.testzip() is None,'Corrupt JAR: '+n)
 return files

def replace(tree,rel,data):
 p=tree/rel;require(p.resolve()==p.absolute() and p.is_file() and not p.is_symlink(),'Missing/symlink donor file: '+rel)
 require(stat.S_ISREG(p.lstat().st_mode) and p.stat().st_nlink==1,'Unexpected file type/link count: '+rel)
 before=p.stat();attrs={n:os.getxattr(p,n) for n in os.listxattr(p)}
 p.write_bytes(data)
 require((p.stat().st_uid,p.stat().st_gid,p.stat().st_mode)==(before.st_uid,before.st_gid,before.st_mode),'Metadata changed: '+rel)
 require({n:os.getxattr(p,n) for n in os.listxattr(p)}==attrs,'xattrs changed: '+rel)
 return p

def needed(p):return re.findall(r'\(NEEDED\).*?\[([^]]+)\]',out('readelf','-d',p))

def check_dependencies(files,platform,apex,work):
 # This is a name-presence check, not a linker/ABI guarantee. Core Bionic
 # libraries are provided by the donor's separately packaged runtime APEX.
 shared={'libc.so','libm.so','libdl.so'}
 platform_names={p.name for p in (platform/'lib64').iterdir() if p.is_file()}
 apex_names={p.name for p in (apex/'lib64').iterdir() if p.is_file()}
 details={}; missing={}
 for rel,data in sorted(files.items()):
  if data[:4]!=b'\x7fELF':continue
  name=work/('check-'+rel.rsplit('/',1)[-1]);name.write_bytes(data)
  deps=needed(name);name.unlink()
  available=platform_names|shared|(apex_names if rel.startswith(AP) else set())
  details[rel]=deps
  absent=sorted(set(deps)-available)
  if absent:missing[rel]=absent
 (work/'dependency-report.json').write_text(json.dumps({'dependencies':details,'missing':missing,'namespace_and_symbol_compatibility':'unverified'},indent=2))
 require(not missing,'Unresolved patch DT_NEEDED entries: '+json.dumps(missing))
 return details

@contextlib.contextmanager
def mount_image(image,point,fs):
 point.mkdir();run('mount','-t',fs,'-o','loop,ro,nosuid,nodev,noexec'+(',noload' if fs=='ext4' else ''),image,point)
 try:yield point
 finally:run('umount',point)

def fs_kind(p):
 with p.open('rb') as f:f.seek(1024);sb=f.read(128)
 if sb[:4]==b'\xe2\xe1\xf5\xe0':return 'erofs'
 if sb[56:58]==b'\x53\xef':return 'ext4'
 raise RuntimeError('Unsupported APEX payload filesystem')

def generate_keys(work):
 payload=work/'payload.pem'; container=work/'container.pem'; cert=work/'container.crt'; pk8=work/'container.pk8'
 # Separate APEX payload and APK container signing keys. CI may reuse privately supplied keys.
 for p,var,bits in ((payload,'A13_APEX_PAYLOAD_KEY',4096),(container,'A13_APEX_CONTAINER_KEY',2048)):
  if os.environ.get(var):p.write_text(os.environ[var]+'\n')
  else:run('openssl','genpkey','-algorithm','RSA','-pkeyopt',f'rsa_keygen_bits:{bits}','-out',p)
  p.chmod(0o600)
 if os.environ.get('A13_APEX_CONTAINER_CERT'):cert.write_text(os.environ['A13_APEX_CONTAINER_CERT']+'\n')
 else:run('openssl','req','-new','-x509','-key',container,'-out',cert,'-days','3650','-subj','/CN=A13 experimental tethering APEX/')
 run('openssl','pkcs8','-topk8','-inform','PEM','-outform','DER','-in',container,'-out',pk8,'-nocrypt');pk8.chmod(0o600)
 pub=work/'apex_pubkey';avb('extract_public_key','--key',rp(payload),'--output',rp(pub))
 return payload,cert,pk8,pub

def apply_network(tree,work,reportdir):
 files=load_patch(); reportdir.mkdir(exist_ok=True)
 sys=tree/'system'; dest=sys/'apex/com.google.android.tethering_compressed.apex'
 require(dest.is_file() and not dest.is_symlink(),'Expected donor compressed tethering APEX missing')
 with zipfile.ZipFile(dest) as z:
  require('original_apex' in z.namelist(),'Expected compressed APEX wrapper');inner=work/'donor.apex';inner.write_bytes(z.read('original_apex'))
 run('apksigner','verify',inner)
 with zipfile.ZipFile(inner) as z:
  payload=work/'old-payload.img';payload.write_bytes(z.read('apex_payload.img'))
  require('apex_manifest.pb' in z.namelist() and 'apex_pubkey' in z.namelist(),'Invalid donor APEX')
 fs=fs_kind(payload);print('Donor tethering payload:',fs,flush=True)
 # Stage payload and check all supplied files against the actual donor.
 from legacy_inventory import inventory
 from verified_copy import verify_roundtrip
 from manifest_rebuild import stage_with_manifest, rebuild_from_manifest
 atree=work/'apex-tree'
 with mount_image(payload,work/'apex-mount',fs) as m:
  original=stage_with_manifest(m, atree, reportdir/'apex-copy.json')
 try:deps=check_dependencies(files,sys,atree,reportdir)
 except Exception:raise
 # Keep donor Android 15 trigger, capabilities, and failure behavior. Its
 # init script already starts bpfloader via load_bpf_programs; do not remove it.
 for rel in SYSTEM[:2]:replace(sys,rel,files[rel])
 require('on load_bpf_programs' in (sys/'etc/init/netbpfload.rc').read_text(),'Missing donor Android 15 init trigger')
 for rel in PAYLOAD:replace(atree,rel,files[AP+rel])
 rebuilt=work/'payload.img'
 # New EROFS payload with legacy 4 KiB clusters. No filesystem extraction to NTFS.
 expected=rebuild_from_manifest(atree,original,rebuilt)
 from legacy_inventory import features
 features(rebuilt);run('fsck.erofs',rebuilt)
 with mount_image(rebuilt,work/'check-mount','erofs') as m:verify_roundtrip(expected, m, reportdir/'apex-roundtrip.json')
 # Preserve the donor APEX key name from its signed metadata, where present.
 meta=work/'old-avb.txt';tool(['avbtool','info_image','--image',rp(payload)],meta)
 txt=meta.read_text();keyname=re.search(r"Prop: apex\.key -> '([^']+)'",txt)
 require(keyname is not None,'Donor APEX key-name property missing')
 key,cert,pk8,pub=generate_keys(work)
 avb('add_hashtree_footer','--image',rp(rebuilt),'--partition_size',str(aligned(rebuilt.stat().st_size+rebuilt.stat().st_size//20+4*1024**2,4096)),'--partition_name','','--algorithm','SHA256_RSA4096','--key',rp(key),'--hash_algorithm','sha256','--do_not_generate_fec','--prop','apex.key:'+keyname.group(1))
 avb('verify_image','--image',rp(rebuilt),'--key',rp(key))
 # Keep donor package identity and protobuf manifest. Replace payload and key,
 # strip obsolete signature entries, align and sign the resulting regular APEX.
 unsigned=work/'unsigned.apex';aligned_apex=work/'aligned.apex';signed=work/'signed.apex'
 with zipfile.ZipFile(inner) as z,zipfile.ZipFile(unsigned,'w') as w:
  for n in z.namelist():
   if n.upper().startswith('META-INF/') or n in ('apex_payload.img','apex_pubkey'):continue
   w.writestr(n,z.read(n),compress_type=zipfile.ZIP_STORED)
  w.write(rebuilt,'apex_payload.img',compress_type=zipfile.ZIP_STORED);w.write(pub,'apex_pubkey',compress_type=zipfile.ZIP_STORED)
 run('zipalign','-f','4096',unsigned,aligned_apex)
 run('apksigner','sign','--key',pk8,'--cert',cert,'--min-sdk-version','35','--v1-signing-enabled','false','--v2-signing-enabled','true','--v3-signing-enabled','true','--v4-signing-enabled','false','--out',signed,aligned_apex)
 run('apksigner','verify','--min-sdk-version','35',signed);run('zipalign','-c','4096',signed)
 # A regular .apex file can retain the original filename (it ends in .apex).
 # Preserve existing inode metadata, including SELinux context.
 replace(sys,'apex/com.google.android.tethering_compressed.apex',signed.read_bytes())
 with zipfile.ZipFile(signed) as z,zipfile.ZipFile(inner) as original:
  require(z.read('apex_manifest.pb')==original.read('apex_manifest.pb'),'APEX identity changed')
  require(z.read('apex_pubkey')==pub.read_bytes(),'Wrong APEX public key')
 report={'patch_sha256':sha(PATCH.read_bytes()),'upstream_claim':'Android 15/16','patch_branch':'Android-16','files_applied':list(SYSTEM[:2])+list(PAYLOAD),'donor_init_rc_preserved':True,'dependencies':deps,'apex_signature_verified':True,'payload_signature_verified':True,'runtime_linker_compatibility':'not validated','device_trust':'not validated'}
 (reportdir/'networking-report.json').write_text(json.dumps(report,indent=2)+'\n')
 return report

if __name__=='__main__':
 files=load_patch();print('Verified patch archive:',len(files),'entries');print('Patch SHA256:',sha(PATCH.read_bytes()))
