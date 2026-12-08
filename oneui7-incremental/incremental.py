#!/usr/bin/env python3
"""Rebuild from exact previously published AP without rebuilding filesystems.
The old key was ephemeral. A new developer key is used; AVB remains enabled.
No device writes. All unchanged partitions retain their original bytes.
"""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, tarfile, struct
from alpha62_super import ROOT,NAMES,SUPER,GROUP,ALIGN,capacity,inspect_dump,tool,rp,require
from alpha64_sign import descriptors,index,name,carrier,u32,u64,avb,boot_descriptor
from odm_patch import patch, props, ABI, PART_SIZE, FS_SIZE
P=pathlib.Path
MEMBERS=['boot.img','super.img','vbmeta.img','vbmeta_system.img']

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(*a):
    print('+',*map(str,a),flush=True);subprocess.run([str(x) for x in a],check=True)
def copy_exact_tar(ap,work):
    with tarfile.open(ap,'r:') as tf:
        require(tf.getnames()==MEMBERS,'Unexpected original AP members')
        for m in tf.getmembers():
            require(m.isfile(),'Unexpected AP member type')
            with tf.extractfile(m) as f,(work/m.name).open('xb') as g:shutil.copyfileobj(f,g,8*1024*1024)
            require((work/m.name).stat().st_size==m.size,'Short extraction')
def footer_descriptor(p,part):
    with p.open('rb') as f:
        f.seek(-64,2);b=f.read(64);require(b[:4]==b'AVBf','Missing partition footer: '+part)
        _,_,orig,off,n=struct.unpack_from('>IIQQQ',b,4)
        require(orig<=off and off+n<=p.stat().st_size-64 and n<1024*1024,'Invalid footer bounds: '+part)
        f.seek(off);raw=f.read(n)
    ds=index(descriptors(raw));require((1,part) in ds,'Missing embedded partition descriptor: '+part)
    return ds[(1,part)]
def check_product(part,work):
    mount=work/'product-mount';mount.mkdir()
    run('sudo','mount','-t','erofs','-o','loop,ro,nosuid,nodev,noexec',part,mount)
    try:
        data=subprocess.check_output(['sudo','cat',str(mount/'etc/build.prop')]);actual=props(data)
        conflict={k:actual[k] for k,v in ABI.items() if k in actual and actual[k]!=v}
        require(not conflict,'Product overrides ODM ABI; ODM-only update is insufficient: '+str(conflict))
        return {k:actual.get(k) for k in ABI}
    finally:run('sudo','umount',mount)
def verify_signature(path,pub,work):
    d=path.read_bytes();auth,aux=u64(d,12),u64(d,20);off,n=u64(d,48),u64(d,56)
    require(n==512 and off+n<=auth,'Invalid RSA4096 signature')
    msg=work/'verify-message';sig=work/'verify-signature';msg.write_bytes(d[:256]+d[256+auth:256+auth+aux]);sig.write_bytes(d[256+off:256+off+n]);run('openssl','dgst','-sha256','-verify',pub,'-signature',sig,msg)
def main():
    ap=P('source-ap.tar').resolve();out=ROOT/'delta-output';work=ROOT/'incremental-work';out.mkdir();work.mkdir()
    rep={'status':'incomplete','source_sha256':sha(ap),'avb_flags':0,'boot_validation':False,'device_trust_validation':False,'new_developer_key':True}
    key=work/'key.pem'
    def save(): (out/'repair-report.json').write_text(json.dumps(rep,indent=2)+'\n')
    save()
    try:
        copy_exact_tar(ap,work)
        vb={n:(work/(n+'.img')).read_bytes() for n in ('vbmeta','vbmeta_system')}
        ds={n:descriptors(b) for n,b in vb.items()};idx={n:index(d) for n,d in ds.items()}
        for n in vb:
            require(u32(vb[n],120)==0,'Unexpected AVB flags')
        require(set(k[1] for k in idx['vbmeta_system'] if k[0]==1)==set(NAMES),'Unexpected system descriptors')
        require(all(idx['vbmeta'][(1,n)]==idx['vbmeta_system'][(1,n)] for n in NAMES),'Original metadata disagrees')
        require(boot_descriptor(idx['vbmeta'][(2,'boot')],work/'boot.img')==idx['vbmeta'][(2,'boot')],'Original boot hash mismatch')
        raw=work/'super.raw';tool(['simg2img',rp(work/'super.img'),rp(raw)]);require(raw.stat().st_size==SUPER,'Wrong source super size')
        (work/'super.img').unlink();parts=work/'parts';parts.mkdir();tool(['lpunpack',rp(raw),rp(parts)]);require({p.name for p in parts.glob('*.img')}=={n+'.img' for n in NAMES},'Wrong source partitions')
        sizes={n:(parts/(n+'.img')).stat().st_size for n in NAMES};capacity(sizes)
        for slot in (0,1):inspect_dump(tool(['lpdump',f'--slot={slot}',rp(raw)],work/f'old-lpdump-{slot}.txt'),sizes)
        raw.unlink()
        oldhash={n:sha(parts/(n+'.img')) for n in NAMES}
        for n in NAMES:require(footer_descriptor(parts/(n+'.img'),n)==idx['vbmeta'][(1,n)],'Original descriptor mismatch: '+n)
        rep['product_global_abi']=check_product(parts/'product.img',work)
        fixed=work/'odm.fs.img';rep['odm_edit']=patch(parts/'odm.img',fixed);run('e2fsck','-fn',fixed)
        # Preserve the original ODM allocation. AVB uses a fresh developer key because
        # the private key from the original build was deleted. Never disable verity.
        require(sizes['odm']==PART_SIZE,'Original ODM allocation changed');old=idx['vbmeta'][(1,'odm')];require(u64(old,4)==FS_SIZE,'Unexpected original ODM filesystem size')
        start=164+u32(old,88);salt=old[start:start+u32(old,92)].hex()
        require(old[56:88].rstrip(b'\0')==b'sha256','Unexpected ODM digest algorithm')
        secret=os.environ.get('A13_AVB_KEY','')
        if secret:key.write_text(secret+'\n')
        else:run('openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:4096','-out',key)
        os.chmod(key,0o600);pub=out/'developer-avb-public.pem';run('openssl','pkey','-in',key,'-pubout','-out',pub)
        sign=['--algorithm','SHA256_RSA4096','--key',rp(key),'--flags','0']
        fec=subprocess.run(['docker','run','--rm','--network','none','a13-alpha62-tools:local','sh','-c','command -v fec'],stdout=subprocess.DEVNULL).returncode==0
        # FEC is optional correction; hash tree and verification remain enabled.
        args=['add_hashtree_footer','--image',rp(fixed),'--partition_name','odm','--partition_size',str(PART_SIZE),'--hash_algorithm','sha256','--block_size','4096','--salt',salt,'--output_vbmeta_image',rp(work/'odm.vbmeta'),*sign]
        if not fec:args+=['--do_not_generate_fec']
        avb(*args);avb('verify_image','--image',rp(fixed),'--key',rp(key))
        replacement=index(descriptors((work/'odm.vbmeta').read_bytes()))[(1,'odm')]
        require(fixed.stat().st_size==PART_SIZE and u64(replacement,4)==FS_SIZE and u64(replacement,20)>0 and u32(replacement,100)==0,'Wrong new ODM metadata')
        with fixed.open('rb') as f:require(hashlib.sha256(f.read(FS_SIZE)).hexdigest()==rep['odm_edit']['new_filesystem_sha256'],'Filesystem altered during signing')
        require(footer_descriptor(fixed,'odm')==replacement,'Signed footer mismatch');os.replace(fixed,parts/'odm.img')
        for n,b in vb.items():
            expected=[(t,replacement if (t,name(t,d))==(1,'odm') else d) for t,d in ds[n]]
            c=work/(n+'.carrier');c.write_bytes(carrier(expected));target=work/(n+'.img');target.unlink()
            avb('make_vbmeta_image','--output',rp(target),'--include_descriptors_from_image',rp(c),*sign,'--rollback_index',str(u64(b,112)),'--rollback_index_location',str(u32(b,124)))
            got=target.read_bytes();require(u32(got,120)==0 and index(descriptors(got))==index(expected),'New metadata differs from plan');verify_signature(target,pub,work)
        key.unlink()
        newhash={n:sha(parts/(n+'.img')) for n in NAMES};require(all(newhash[n]==oldhash[n] for n in NAMES if n!='odm'),'Unchanged partition altered')
        sparse=work/'super.img';args=['lpmake','--metadata-size','65536','--metadata-slots','2','--super-name','super','--device',f'super:{SUPER}:{ALIGN}:0','--group',f'main:{GROUP}','--block-size','4096','--sparse']
        for n in NAMES:args+=['--partition',f'{n}:readonly:{sizes[n]}:main','--image',f'{n}={rp(parts/(n+".img"))}']
        tool(args+['--output',rp(sparse)]);shutil.rmtree(parts)
        tool(['simg2img',rp(sparse),rp(raw)]);require(raw.stat().st_size==SUPER,'Wrong rebuilt super geometry')
        for slot in (0,1):inspect_dump(tool(['lpdump',f'--slot={slot}',rp(raw)],work/f'new-lpdump-{slot}.txt'),sizes)
        parts.mkdir();tool(['lpunpack',rp(raw),rp(parts)]);raw.unlink();require(all(sha(parts/(n+'.img'))==newhash[n] for n in NAMES),'Super roundtrip mismatch');shutil.rmtree(parts)
        target=work/'A136B_OneUI7_ARM64_ABI_TEST_AP.tar'
        with tarfile.open(target,'w',format=tarfile.GNU_FORMAT) as t:
            for n in MEMBERS:t.add(work/n,arcname=n,recursive=False)
        with tarfile.open(target,'r:') as t:
            require(t.getnames()==MEMBERS,'New AP member list mismatch')
            for n in MEMBERS:
                with t.extractfile(n) as f:require(hashlib.file_digest(f,'sha256').hexdigest()==sha(work/n),'New AP member hash mismatch: '+n)
        for n in MEMBERS:(work/n).unlink()
        delta=out/'A13-ABI-ODM.xdelta';run('xdelta3','-e','-S','none','-s',ap,target,delta)
        new_sha=sha(target);reconstructed=work/'roundtrip.tar';run('xdelta3','-d','-s',ap,delta,reconstructed);require(sha(reconstructed)==new_sha,'Delta decode SHA256 mismatch');reconstructed.unlink()
        rep.update(status='offline verified incremental developer-signed AP; device trust and boot not tested',target_sha256=new_sha,target_bytes=target.stat().st_size,delta_sha256=sha(delta),delta_bytes=delta.stat().st_size,source_bytes=ap.stat().st_size,old_partition_hashes=oldhash,new_partition_hashes=newhash,roundtrip_verified=True,delta_verified=True,odm_fec=fec)
        save();print(json.dumps(rep,indent=2),flush=True)
        require(delta.stat().st_size<2*1024**3,'Delta exceeds GitHub per-asset size; no release published')
    except Exception as e:rep['error']=str(e);save();raise
    finally:key.unlink(missing_ok=True)
if __name__=='__main__':main()
