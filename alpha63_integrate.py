#!/usr/bin/env python3
"""Offline native integration; no device writes or security-policy changes."""
import argparse, hashlib, json, os, pathlib, re, shutil, stat, subprocess, tempfile
from alpha62_super import ROOT, NAMES, GROUP, SUPER, ALIGN, verify, capacity, tool, rp, inspect_dump, copyhash, log, require
from ext_reader import Ext4
I=ROOT/'alpha63-inputs'
TARGETS={b'system':b'/system',b'product':b'/product',b'system_ext':b'/system_ext'}
FSTABS=('fstab.emmc','fstab.mt6833')
VOLD_SHA='2149acdf5ad8967cb30274acbf3758bec46b66832602520de1472a1f7e5d8e98'

def digest(p):
    with p.open('rb') as f: return copyhash(f,p.name,p.stat().st_size)

def patch_fstab(data):
    # Only filesystem type changes in the three target vendor rows.
    rows=data.splitlines(keepends=True); out=[]; seen=set()
    for row in rows:
        fields=row.split()
        if fields and fields[0] in TARGETS:
            require(len(fields)==5 and fields[1]==TARGETS[fields[0]] and fields[2]==b'ext4' and fields[0] not in seen,'Unexpected original fstab row')
            require(b'first_stage_mount' in fields[4] and b'avb' in fields[4],'Unexpected mount flags')
            seen.add(fields[0]); row=re.sub(rb'(?<=\s)ext4(?=\s)',b'erofs',row,count=1)
        out.append(row)
    require(seen==set(TARGETS),'Missing required fstab entries')
    # Remove only blank lines to keep the original inode size.
    new=b''.join(out)
    if len(new)>len(data):
        for i,r in enumerate(out):
            if not r.strip() and len(new)>len(data):
                out[i]=b''; new=b''.join(out)
    require(len(new)<=len(data),'Not enough room for patched rows; no image written')
    new+=b'\n'*(len(data)-len(new))
    def active(x): return [r.split() for r in x.splitlines() if r.strip() and not r.lstrip().startswith(b'#')]
    old=active(data); actual=active(new)
    expected=[]
    for row in old:
        expected.append(row[:2]+[b'erofs']+row[3:] if row[0] in TARGETS else row)
    require(actual==expected,'Unexpected fstab changes')
    return new

def patch_vendor(p,out):
    subprocess.run(['e2fsck','-fn',str(p)],check=True)
    writes=[]; report={}
    with Ext4(p) as fs:
        for name in FSTABS:
            path='/etc/'+name; n=fs.lookup(path)
            require(stat.S_ISREG(n['mode']) and n['links']==1 and n['flags']&0x80000,'Unexpected fstab inode')
            old=b''.join(fs.data(n)); new=patch_fstab(old)
            pos=0
            for logical,count,physical,unwritten in fs.extents(n['raw'][40:100]):
                if pos>=len(old): break
                require(logical*fs.bs==pos and not unwritten,'Sparse or unsupported fstab extent')
                length=min(count*fs.bs,len(old)-pos)
                off=physical*fs.bs; require(fs.read(off,length)==old[pos:pos+length],'Extent content mismatch')
                writes.append((off,old[pos:pos+length],new[pos:pos+length])); pos+=length
            require(pos==len(old),'Incomplete fstab extents')
            report[name]={'inode':n['id'],'inode_raw_sha256':hashlib.sha256(n['raw']).hexdigest(),'xattrs':{k:v.hex() for k,v in fs.xattrs(n).items()},'sha256':hashlib.sha256(new).hexdigest()}
            (out/(name+'.before')).write_bytes(old); (out/(name+'.after')).write_bytes(new)
    writes.sort(); require(all(a[0]+len(a[1])<=b[0] for a,b in zip(writes,writes[1:])),'Overlapping file extents')
    # Compute expected byte-for-byte output without storing a second vendor image.
    h=hashlib.sha256()
    with p.open('rb') as f:
        for off,old,new in writes:
            remaining=off-f.tell()
            while remaining:
                b=f.read(min(remaining,8*1024**2)); require(b,'Short image'); h.update(b); remaining-=len(b)
            require(f.read(len(old))==old,'Input changed'); h.update(new)
        for b in iter(lambda:f.read(8*1024**2),b''): h.update(b)
    with p.open('r+b') as f:
        for off,old,new in writes:
            f.seek(off); require(f.read(len(old))==old,'Input changed'); f.seek(off); f.write(new)
        f.flush(); os.fsync(f.fileno())
    require(digest(p)==h.hexdigest(),'Unexpected changes outside fstab bytes')
    subprocess.run(['e2fsck','-fn',str(p)],check=True)
    with Ext4(p) as fs:
        for name,r in report.items():
            n=fs.lookup('/etc/'+name)
            require(n['id']==r['inode'] and hashlib.sha256(n['raw']).hexdigest()==r['inode_raw_sha256'],'Inode metadata changed')
            require({k:v.hex() for k,v in fs.xattrs(n).items()}==r['xattrs'],'Extended attributes changed')
            require(hashlib.sha256(b''.join(fs.data(n))).hexdigest()==r['sha256'],'Fstab readback mismatch')
    return report,h.hexdigest()

def inspect_system(p):
    with tempfile.TemporaryDirectory(prefix='alpha63-mount-',dir=ROOT) as tmp:
        m=pathlib.Path(tmp)
        subprocess.run(['sudo','mount','-t','erofs','-o','loop,ro',str(p),str(m)],check=True)
        try:
            # system-as-root images may have a system/ directory.
            candidates=[m/'system/bin/vold',m/'bin/vold']; matches=[x for x in candidates if x.is_file() and not x.is_symlink()]
            require(len(matches)==1,'Unexpected vold location'); v=matches[0]
            # sudo reads the offline mounted file, not a live Android device.
            actual=subprocess.check_output(['sudo','sha256sum',str(v)],text=True).split()[0]
            require(actual==VOLD_SHA,'Alpha 5 vold binary not present')
            magic=subprocess.check_output(['sudo','head','-c','5',str(v)])
            require(magic==b'\x7fELF\x01','vold is not ELF32')
            return {'sha256':actual,'elf_class':32,'runtime_verified':False}
        finally: subprocess.run(['sudo','umount',str(m)],check=True)

def main():
    a=argparse.ArgumentParser(); a.add_argument('--super',required=True,type=pathlib.Path); a=a.parse_args()
    out=ROOT/'Alpha63-output'; out.mkdir(exist_ok=False); work=ROOT/'alpha63-work'; work.mkdir(exist_ok=False)
    rep={'status':'INCOMPLETE - NOT FLASHABLE','avb_compatibility':'NOT established; original signed metadata cannot authenticate modified partitions','runtime_storage_unlock':'NOT validated','full_hardware_support':'NOT validated','device_writes':False}
    def save(): (out/'integration-report.json').write_text(json.dumps(rep,indent=2)+'\n')
    try:
        prior=json.loads((I/'assembly-report.json').read_text()); boot=json.loads((I/'boot-draft-report.json').read_text()); require(prior['roundtrip_verified'],'Input assembly not verified')
        verify(a.super,prior['sparse_bytes'],prior['sparse_sha256']); verify(I/'boot-OFFLINE-NOT-FLASHABLE.bin',boot['draft_bytes'],boot['draft_boot_sha256'])
        require(shutil.disk_usage(ROOT).free>=20*1024**3,'Need 20 GiB after input download')
        raw=work/'old.raw'; tool(['simg2img',rp(a.super),rp(raw)]); require(raw.stat().st_size==SUPER,'Wrong super size')
        parts=work/'parts'; parts.mkdir(); tool(['lpunpack',rp(raw),rp(parts)]); raw.unlink()
        sizes={n:prior['partitions'][n]['bytes'] for n in NAMES}; hashes={n:prior['partitions'][n]['sha256'] for n in NAMES}
        for n in NAMES: verify(parts/(n+'.img'),sizes[n],hashes[n])
        rep['vold']=inspect_system(parts/'system.img'); save()
        rep['vendor_fstab'],hashes['vendor']=patch_vendor(parts/'vendor.img',out); save()
        result=out/'super-OFFLINE-NOT-FLASHABLE.sparse.img'; args=['lpmake','--metadata-size','65536','--metadata-slots','2','--super-name','super','--device',f'super:{SUPER}:{ALIGN}:0','--group',f'main:{GROUP}','--block-size','4096','--sparse']
        for n in NAMES: args+=['--partition',f'{n}:readonly:{sizes[n]}:main','--image',f'{n}={rp(parts/(n+".img"))}']
        tool(args+['--output',rp(result)]); shutil.rmtree(parts)
        raw=work/'new.raw'; tool(['simg2img',rp(result),rp(raw)]); require(raw.stat().st_size==SUPER,'Wrong output geometry')
        for slot in (0,1): inspect_dump(tool(['lpdump',f'--slot={slot}',rp(raw)],out/f'lpdump-slot{slot}.txt'),sizes)
        parts.mkdir(); tool(['lpunpack',rp(raw),rp(parts)])
        for n in NAMES: verify(parts/(n+'.img'),sizes[n],hashes[n])
        shutil.rmtree(work); boot_dst=out/'boot-OFFLINE-NOT-FLASHABLE.bin'; shutil.copyfile(I/boot_dst.name,boot_dst)
        rep.update(status='OFFLINE NATIVE INTEGRATION VERIFIED - NOT FLASHABLE',roundtrip_verified=True,partitions={n:{'bytes':sizes[n],'sha256':hashes[n]} for n in NAMES},aligned_allocation=capacity(sizes),remaining_group_bytes=GROUP-capacity(sizes),super_sha256=digest(result),super_bytes=result.stat().st_size,boot_sha256=boot['draft_boot_sha256']); save()
        (out/'SHA256SUMS').write_text(f"{rep['super_sha256']}  {result.name}\n{rep['boot_sha256']}  {boot_dst.name}\n")
    except Exception as e: rep['error']=str(e); save(); raise
if __name__=='__main__': main()
