#!/usr/bin/env python3
"""Offline SM-M136B mixed-ABI DSU candidate. No device, AP, kernel or security state changes."""
import argparse, contextlib, datetime, hashlib, io, json, os, pathlib, re, shutil, stat, sys, tempfile, zipfile
from collections import Counter
from ext_reader import Ext4, u32
from build_reference import make_image, preflight, tool, sha, need, MIB
P=pathlib.Path
CFG=json.loads((P(__file__).parent/'inputs.json').read_text())
PARTS=('system.img','product.img','system_ext.img','vendor.img')
ABI={'ro.vendor.product.cpu.abilist':('armeabi-v7a,armeabi','arm64-v8a,armeabi-v7a,armeabi'),
     'ro.vendor.product.cpu.abilist64':('','arm64-v8a'),
     'ro.zygote':('zygote32','zygote64_32')}
LABEL='OFFLINE DSU DEVELOPMENT CANDIDATE — NOT FLASHABLE IN ODIN, BOOT AND TRUST UNVERIFIED'
# Previous A13 Alpha2 configfs fix delegates MTP/PTP to Samsung vendor init.
# Accept only the known working reference, or its exact 7690-byte newline-padded form.
USB_CONFIGFS_REFERENCE={
    '756882e61e7d1fe43386d935529be13d86761f7061ab5cc1d365b59836beb9c0',
    'bc4c0c7c1493c3a7b3e497fe52504be7cfa4d0ee966c46025dc858d3240af262',
}
USB_OTHER_REFERENCE='91e79aab1c819397fc050c27b21853253c0e1711423760c9ee3f5af7ed10d59b'
USB_VENDOR_REFERENCE='6dfc42297626f9d1ea3d64976a9f97994aa384659df74339d15344d5c1858c8f'
def check_usb_reference(data):
    digest=hashlib.sha256(data).hexdigest()
    need(digest in USB_CONFIGFS_REFERENCE,'Unexpected framework USB configfs SHA-256: '+digest)
    return digest

def node_bytes(fs,n): return b''.join(fs.data(n))
def unpack_entry(z,name,out):
    with z.open(name) as src,out.open('xb') as dst:shutil.copyfileobj(src,dst,8*MIB)
def graft_row(fs,p,n,flat,index):
    mode=n['mode']; typ='Directory' if stat.S_ISDIR(mode) else 'RegularFile' if stat.S_ISREG(mode) else 'Symlink' if stat.S_ISLNK(mode) else None
    need(typ is not None,'Unsupported inode '+p)
    r={'path':p,'file_type':typ,'file_mode':format(stat.S_IMODE(mode),'o'),'uid':n['uid'],'gid':n['gid'],'mtime':datetime.datetime.fromtimestamp(u32(n['raw'],16),datetime.timezone.utc).isoformat(),'xattrs':{}}
    for key,val in fs.xattrs(n).items():
        if key=='security.selinux':
            need(val.endswith(b'\0'),'Unexpected SELinux label '+p)
            r['xattrs'][key]=val[:-1].decode()
        elif key=='security.capability':
            r['xattrs'][key]=''.join('\\x%02x'%b for b in val)
        elif key.startswith('user.'):
            r.setdefault('raw_user_xattrs_hex',{})[key]=val.hex()
        else:raise RuntimeError('Unknown xattr: '+key)
    if typ=='RegularFile':
        index+=1;r['source']=str(index)
        with (flat/r['source']).open('xb') as f:
            for chunk in fs.data(n):f.write(chunk)
    elif typ=='Symlink':
        r['symlink_target']=node_bytes(fs,n).decode()
    return r,index
def props_bytes(fs,path):return node_bytes(fs,fs.lookup(path))
def check_stock(stock):
    need(sha(stock/'vendor.img')==CFG['stock']['vendor.img'],'M13 vendor hash mismatch')
    need(sha(stock/'odm.img')==CFG['stock']['odm.img'],'M13 ODM hash mismatch')
    with Ext4(stock/'odm.img') as fs:
        t=props_bytes(fs,'/etc/build.prop')
        need(b'M136BXXSFDZE4' in t,'Wrong M13 ODM')
        need(b'ro.odm.product.cpu.abilist=armeabi-v7a,armeabi' in t,'Unexpected stock ODM ABI')
    with Ext4(stock/'vendor.img') as fs:
        usb=props_bytes(fs,'/etc/init/hw/init.mt6833.usb.rc')
        need(hashlib.sha256(usb).hexdigest()==USB_VENDOR_REFERENCE,'Unexpected stock M13 vendor USB RC')
        for function in (b'ffs.mtp',b'ffs.ptp'):
            for command in (b'mkdir ',b'symlink '):
                need(command+b'/config/usb_gadget/g1/functions/'+function in usb,'Missing stock vendor USB function '+function.decode())
        t=props_bytes(fs,'/build.prop')
        need(b'M136BXXSFDZE4' in t and b'ro.vndk.version=31' in t and b'ro.board.platform=mt6833' in t,'Wrong M13 vendor')
        for p,h in CFG['stock_graphics_twins'].items():
            need(fs.info(fs.lookup(p))['sha256']==h,'M13 graphics hash mismatch '+p)
def prepare_vendor(stock,donor,out,report):
    check_stock(stock)
    need(sha(donor)==CFG['donor_vendor_sha256'],'A13 donor vendor hash mismatch')
    mk,dbg,ck=(tool(k,None) for k in ('mke2fs','debugfs','e2fsck'))
    report['tool_preflight_entries']=preflight(mk,dbg,ck,out)
    with tempfile.TemporaryDirectory(prefix='vendor-build-',dir=out) as t:
        d=P(t);flat=d/'flat';flat.mkdir()
        rows={};index=0;original_nodes={};seen=set()
        with Ext4(stock/'vendor.img') as fs:
            for rel,n in fs.walk('/'):
                p='/'+rel if rel else '/'
                if not stat.S_ISDIR(n['mode']):
                    need(n['id'] not in seen,'Unsupported hardlink '+p);seen.add(n['id'])
                rows[p],index=graft_row(fs,p,n,flat,index)
                original_nodes[p]=fs.info(n)
        report['stock_entries']=len(rows)
        report['stock_xattrs']=dict(Counter(k for e in original_nodes.values() for k in e['xattrs']))
        old=set(rows)
        with Ext4(donor) as fs:
            expected=set(CFG['donor_binary_hashes'])
            actual=set();added=[]
            for rel,n in fs.walk('/'):
                p='/'+rel if rel else '/'
                if not (p=='/lib64' or p.startswith('/lib64/') or p=='/bin/boringssl_self_test64'):continue
                need(p not in rows,'Donor would overwrite stock path '+p)
                if stat.S_ISREG(n['mode']):
                    need(p in expected,'Unexpected donor file '+p)
                    x=node_bytes(fs,n)
                    need(hashlib.sha256(x).hexdigest()==CFG['donor_binary_hashes'][p],'Donor binary hash mismatch '+p)
                    need(x[:6]==b'\x7fELF\x02\x01' and x[18:20]==b'\xb7\x00','Non-ARM64 donor binary '+p)
                    actual.add(p)
                rows[p],index=graft_row(fs,p,n,flat,index)
                added.append(p)
            need(actual==expected,'Missing donor binary(s)')
        p=flat/rows['/build.prop']['source'];txt=p.read_bytes().decode('utf8')
        changes={}
        for key,(oldval,newval) in ABI.items():
            pattern=r'(?m)^'+re.escape(key)+r'=([^\r\n]*)$'
            found=re.findall(pattern,txt);need(found==[oldval],'Unexpected stock ABI property '+key+': '+repr(found))
            txt=re.sub(pattern,lambda m:key+'='+newval,txt,count=1)
            changes[key]={'from':oldval,'to':newval}
        p.write_bytes(txt.encode())
        report['vendor_abi_changes']=changes
        report['donor_binaries_verified']=len(actual)
        report['added_entries']=added
        total=sum(f.stat().st_size for f in flat.iterdir())
        size=((total*112//100+128*MIB+MIB-1)//MIB)*MIB
        image=out/'vendor.m136b.img'
        verified=make_image(mk,dbg,ck,rows,flat,d,out,'vendor-m136b',size,image)
        with Ext4(image) as fs:
            final={('/'+rel if rel else '/'):fs.info(n) for rel,n in fs.walk('/')}
        need(set(final)==set(rows),'Vendor path verification failed')
        for k in old-{'/build.prop'}:
            need(original_nodes[k]==final[k],'Existing M13 vendor entry changed: '+k)
        need(final['/build.prop']['xattrs']==original_nodes['/build.prop']['xattrs'],'ABI property label changed')
        report['vendor']={'verified_entries':verified,'preserved_existing_entries':len(old)-1,'modified_existing_entries':['/build.prop'],'bytes':image.stat().st_size,'sha256':sha(image)}
        report['odm']={'status':'unchanged, retained in base OS (not packaged)','sha256':sha(stock/'odm.img')}
        return image
def check_system(image,report):
    with Ext4(image) as fs:
        text=props_bytes(fs,'/system/build.prop').decode('utf8',errors='strict')
        active={}
        for line in text.splitlines():
            if '=' in line and not line.startswith('#'):
                k,v=line.split('=',1);active[k]=v
        for k,v in {'ro.product.cpu.abilist':'arm64-v8a,armeabi-v7a,armeabi','ro.product.cpu.abilist64':'arm64-v8a','ro.product.cpu.abilist32':'armeabi-v7a,armeabi'}.items():
            need(active.get(k)==v,'Alpha4 lacks explicit mixed ABI property '+k)
        node=fs.lookup('/system/bin/app_process64')
        data=next(fs.data(node))
        need(data[:6]==b'\x7fELF\x02\x01' and data[18:20]==b'\xb7\x00','Missing ARM64 app_process64')
        usb=props_bytes(fs,'/system/etc/init/hw/init.usb.configfs.rc')
        report['usb_configfs_observed_sha256']=hashlib.sha256(usb).hexdigest()
        uhash=check_usb_reference(usb)
        other=props_bytes(fs,'/system/etc/init/hw/init.usb.rc')
        otherhash=hashlib.sha256(other).hexdigest()
        # The A13 compatibility patch did not change this second init RC.
        need(otherhash==USB_OTHER_REFERENCE,'Unexpected framework init.usb.rc SHA-256: '+otherhash)
        apex_info=[]
        for rel,n in fs.walk('/system/apex'):
            if stat.S_ISREG(n['mode']) and 'shell.apex' in rel:
                with zipfile.ZipFile(io.BytesIO(node_bytes(fs,n))) as ap:
                    payload=ap.read('apex_payload.img')
                    fstype='erofs' if payload[1024:1028]==b'\xe2\xe1\xf5\xe0' else 'ext4' if payload[1080:1082]==b'\x53\xef' else 'unknown'
                    apex_info.append({'path':rel,'payload_filesystem':fstype})
        report['system_checks']={'explicit_mixed_abi':True,'arm64_app_process':True,'usb_configfs_sha256':uhash,'usb_init_sha256':otherhash,'usb_vendor_rc_sha256':USB_VENDOR_REFERENCE,'usb_mtp_ptp_owner':'stock Samsung M13 vendor init (known A13 framework configuration)','shell_apex':apex_info}
        if any(a['payload_filesystem']=='erofs' for a in apex_info) and not CFG['kernel_erofs_supported']:
            report['known_blockers'].append('Original signed Samsung Shell APEX uses EROFS; audited stock M136B kernel lacks EROFS. Expect possible APEX activation/Zygote boot failure. No unsigned APEX replacement or boot/AP/security changes provided.')
def join_parts(inputdir,joined):
    with joined.open('xb') as dst:
        for n,h in CFG['alpha4_part_sha256'].items():
            f=inputdir/n
            need(f.is_file() and sha(f)==h,'Missing or mismatched source part '+n)
            with f.open('rb') as s:shutil.copyfileobj(s,dst,8*MIB)
            f.unlink()
def split_result(zpath,out,report):
    names=[];chunk=1536*MIB;total=0
    h=hashlib.sha256()
    with zpath.open('rb') as src:
        i=0
        while True:
            b=src.read(8*MIB)
            if not b:break
            p=out/(zpath.name+'.part'+str(i).zfill(3));names.append(p.name)
            with p.open('xb') as f:
                left=chunk
                while b:
                    f.write(b);h.update(b);left-=len(b);total+=len(b)
                    if left==0:break
                    b=src.read(min(8*MIB,left))
            i+=1
    need(total==zpath.stat().st_size and h.hexdigest()==sha(zpath),'Split roundtrip mismatch')
    report['dsu']={'name':zpath.name,'bytes':total,'sha256':h.hexdigest(),'parts':names}
    (out/'PARTS.sha256').write_text(''.join(sha(out/n)+'  '+n+'\n' for n in names))
    (out/'REASSEMBLED.sha256').write_text(h.hexdigest()+'  '+zpath.name+'\n')
    (out/'JOIN.cmd').write_text('@echo off\r\ncd /d "%~dp0"\r\ncopy /b '+ '+'.join('"'+n+'"' for n in names)+' "'+zpath.name+'"\r\nif errorlevel 1 exit /b 1\r\ncertutil -hashfile "'+zpath.name+'" SHA256\r\necho Compare the result with REASSEMBLED.sha256.\r\n')
    (out/'JOIN.py').write_text('''#!/usr/bin/env python3
from pathlib import Path
import hashlib, shutil
root=Path(__file__).resolve().parent
names='''+repr(names)+'''
out=root/'''+repr(zpath.name)+'''
expected='''+repr(h.hexdigest())+'''
if out.exists():raise SystemExit("Output already exists: "+str(out))
with out.open("xb") as dst:
    for n in names:
        with (root/n).open("rb") as s:shutil.copyfileobj(s,dst,8*1024*1024)
with out.open("rb") as f: actual=hashlib.file_digest(f,"sha256").hexdigest()
if actual!=expected:raise SystemExit("SHA-256 mismatch; do not use the joined ZIP")
print("Verified:",out,actual)
''')
    zpath.unlink()
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--inputs',type=P,required=True);a.add_argument('--out',type=P,required=True);a.add_argument('--vendor-only',action='store_true');a.add_argument('--donor-vendor',type=P);a.add_argument('--stock-dir',type=P);args=a.parse_args()
    out=args.out.resolve();out.mkdir(parents=True,exist_ok=False);inp=args.inputs.resolve()
    report={'status':'incomplete','purpose':LABEL,'target':CFG['target'],'known_blockers':[],'boot_tested':False,'avb_trust_verified':False,'physical_partitions_changed':False,'limitations':['No AP, boot image, modem, signed boot artifact or security-bypass steps.','A13 Alpha4 framework reused unchanged; M13 hardware-dependent services retained from stock vendor.','VINTF/SELinux runtime compatibility and hardware support remain unverified.','A DSU candidate does not replace kernel. Use only with an authorized device development configuration.']}
    try:
        if args.vendor_only:
            need(args.stock_dir and args.donor_vendor,'Vendor-only requires direct stock and donor images')
            prepare_vendor(args.stock_dir.resolve(),args.donor_vendor.resolve(),out,report)
            report['status']='offline vendor verified';return
        stockzip=inp/'m136b-fdze4-stock-vendor-odm.zip'
        need(sha(stockzip)==CFG['stock_zip_sha256'],'M13 input archive hash mismatch')
        with tempfile.TemporaryDirectory(prefix='m136b-dsu-',dir=inp) as t:
            d=P(t); stock=d/'stock';stock.mkdir()
            with zipfile.ZipFile(stockzip) as z:
                need(set(z.namelist())=={'vendor.img','odm.img'},'Unexpected stock archive entries')
                for n in z.namelist():unpack_entry(z,n,stock/n)
            original=d/'alpha4.zip';join_parts(inp,original)
            with zipfile.ZipFile(original) as source:
                need(tuple(source.namelist())==PARTS,'Unexpected Alpha4 partitions')
                donor=d/'donor-vendor.img';unpack_entry(source,'vendor.img',donor)
                vendor=prepare_vendor(stock,donor,out,report)
                donor.unlink();shutil.rmtree(stock)
                system=d/'system.img';unpack_entry(source,'system.img',system)
                check_system(system,report);system.unlink()
                package=out/'M13-OneUI61-ARM64-Alpha1-DSU-OFFLINE.zip'
                entries={}
                with zipfile.ZipFile(package,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=3,allowZip64=True) as dst:
                    for n in PARTS:
                        h=hashlib.sha256();remaining=0
                        with (vendor.open('rb') if n=='vendor.img' else source.open(n)) as src, dst.open(n,'w',force_zip64=True) as dest:
                            while b:=src.read(8*MIB):
                                dest.write(b);h.update(b);remaining+=len(b)
                        entries[n]={'bytes':remaining,'sha256':h.hexdigest()}
                need(entries['vendor.img']['sha256']==report['vendor']['sha256'],'Packaged vendor hash mismatch')
            original.unlink()
            with zipfile.ZipFile(package) as z:
                need(tuple(z.namelist())==PARTS,'Output ZIP partition mismatch')
                for n in PARTS:
                    with z.open(n) as f: need(hashlib.file_digest(f,'sha256').hexdigest()==entries[n]['sha256'],'ZIP roundtrip mismatch '+n)
            report['partitions']=entries
            split_result(package,out,report)
            vendor.unlink()
            report['status']='offline filesystem and archive checks passed; not boot certified'
    except BaseException as e:
        report['error']=str(e);raise
    finally:
        (out/'build-report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
        print(json.dumps(report,indent=2,ensure_ascii=False))
if __name__=='__main__':main()
