"""Offline Alpha 5 candidate builder. No device writes, no changes to authentication or policy."""
import argparse, hashlib, json, os, pathlib, shutil, stat, subprocess, sys, tempfile, zipfile
from ext_reader import Ext4, u32
from elf_audit import elf
P=pathlib.Path
E=json.loads(P(__file__).with_name('expected.json').read_text())
NAMES=['system.img','product.img','system_ext.img','vendor.img']
APEX={n:'/apex/com.android.runtime/lib/bionic/'+n for n in ('libc.so','libm.so','libdl.so','libdl_android.so')}
APEX.update({n:'/apex/com.android.i18n/lib/'+n for n in ('libandroidicu.so','libicuuc.so','libicui18n.so')})

def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def stream(src,dst=None):
    h=hashlib.sha256();n=0
    while True:
        b=src.read(8*1024*1024)
        if not b: break
        h.update(b);n+=len(b)
        if dst is not None:dst.write(b)
    return n,h.hexdigest()
def read(fs,p):return b''.join(fs.data(fs.lookup(p)))
def verify(b,h,name):need(sha(b)==h,'Unexpected SHA256: '+name);return b
def getpath(value,prompt,default=None):
    p=P(value or input(prompt+(' ['+str(default)+']' if default else '')+': ').strip().strip('"') or default or '').expanduser().resolve();need(p.is_file(), 'Missing file: '+str(p));return p

def resolve_apex(name,folder,collect):
    p=folder/name
    if not p.is_file() and collect:
        print('Read-only ADB pull: '+name,flush=True)
        r=subprocess.run(['adb','pull',APEX[name],str(p)])
        need(r.returncode==0,'Could not collect '+name)
    need(p.is_file(),'Missing '+str(p)+'; use --collect-apex while running Alpha 4, or place the original file here.')
    b=p.read_bytes()
    if name in E['apex']:verify(b,E['apex'][name],name)
    return b

def stock_files(stock,deps):
    with zipfile.ZipFile(stock) as s,zipfile.ZipFile(deps) as d:
        need(s.testzip() is None and d.testzip() is None,'Bad stock archive CRC')
        out={'vold':verify(s.read('system/bin/vold'),E['stock']['vold'],'stock vold')}
        for n,h in E['stock'].items():
            if n!='vold':out[n]=verify(d.read('system/lib/'+n),h,n)
        return out,d.read('system/etc/init/vold.rc')

def rc_lines(b):return ' '.join(' '.join(line.split('#',1)[0].split()) for line in b.decode().replace('\\\n',' ').splitlines() if line.split('#',1)[0].strip())
def metadata(fs,path):
    n=fs.lookup(path); need(stat.S_ISREG(n['mode']) and n['links']==1,'Expected regular single-link file: '+path)
    return {**{k:n[k] for k in ('mode','uid','gid')},'mtime':u32(n['raw'],16),'xattrs':fs.xattrs(n)}
def tree(fs,exclude):
    h=hashlib.sha256();count=0
    for path,n in fs.walk('/'):
        path='/'+path if path else '/'
        if path in exclude:continue
        info=fs.info(n)
        # Directory size/mtime can change on adding directory entries. All file data,
        # uid/gid/mode, symlinks, and xattrs are compared; hardlink counts for non-dirs.
        if not stat.S_ISDIR(n['mode']):info['links']=n['links'];info['mtime']=u32(n['raw'],16)
        h.update(json.dumps([path,info],sort_keys=True,separators=(',',':')).encode()+b'\n');count+=1
    return {'sha256':h.hexdigest(),'entries':count}

def tool(name,directory):
    for p in (directory/(name+'.exe'),directory/name):
        if p.is_file():return str(p.resolve())
    found=shutil.which(name);need(found,'Missing tool: '+name+' (use --tools with existing e2fs-tools/usr/sbin folder)');return found

def run(cmd,cwd,log):
    with log.open('wb') as f:r=subprocess.run([str(v) for v in cmd],cwd=cwd,stdout=f,stderr=subprocess.STDOUT)
    need(r.returncode==0,'Command failed; see '+str(log))

def commands(payload,meta,work):
    out=[]
    for name in payload:
        path='/system/bin/vold' if name=='vold' else '/system/lib/'+name
        (work/name).write_bytes(payload[name]);parent,basename=path.rsplit('/',1)
        out.append('cd '+parent)
        if name=='vold':out.append('rm vold')
        out.append('write "'+name+'" "'+basename+'"')
        m=meta[name]
        for field in ('mode','uid','gid','mtime'):
            val='0'+format(m[field],'o') if field=='mode' else ('@' if field=='mtime' else '')+str(m[field]);out.append('set_inode_field "'+path+'" '+field+' '+val)
        for k,v in m['xattrs'].items():
            fname='xattr-'+sha(v);(work/fname).write_bytes(v);out.append('ea_set -f "'+fname+'" "'+path+'" '+k)
    return '\n'.join(out)+'\n'

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--alpha4');ap.add_argument('--stock');ap.add_argument('--dependencies');ap.add_argument('--runtime',default='runtime-libs');ap.add_argument('--collect-apex',action='store_true');ap.add_argument('--tools');ap.add_argument('--out',default='Alpha5-output');ap.add_argument('--build',action='store_true',help='create experimental offline candidate after audit');a=ap.parse_args()
    dl=P.home()/'Downloads';alpha=getpath(a.alpha4,'Path to existing Alpha 3/4 DSU ZIP',dl/'A13-OneUI61-ARM64-Alpha3-ABI-Fix'/'Alpha3-output'/'A13-OneUI61-ARM64-Alpha3-ABI-EXPERIMENTAL.zip');stock=getpath(a.stock,'Stock collector ZIP',dl/'A13-DYK2-Alpha5-stock.zip');deps=getpath(a.dependencies,'Dependency ZIP',dl/'Alpha5-vold-dependencies.zip')
    out=P(a.out).resolve();out.mkdir(parents=True,exist_ok=True);runtime=P(a.runtime).resolve();runtime.mkdir(parents=True,exist_ok=True)
    report={'status':'INCOMPLETE - DO NOT FLASH','device_changes':False,'original_images_modified':False,'limitations':['Static symbol-name audit only; symbol versions, startup ordering, runtime namespace resolution and storage/authentication behavior are unverified.','Candidate does not change encryption settings, credential checks, or SELinux policy.','No device boot or AVB trust validation.']}
    reportfile=out/'Alpha5-report.json';target=out/'A13-OneUI61-ARM64-Alpha5-OFFLINE-CANDIDATE.zip'
    try:
        payload,stockrc=stock_files(stock,deps)
        with zipfile.ZipFile(alpha) as z, tempfile.TemporaryDirectory(prefix='alpha5-',dir=out) as tmp:
            work=P(tmp);image=work/'system.img'
            need(len(z.namelist())==4 and set(z.namelist())==set(NAMES),'Unexpected Alpha4 archive entries')
            need(z.getinfo('system.img').file_size==5500829696,'Unexpected system size')
            need(shutil.disk_usage(out).free>=z.getinfo('system.img').file_size+(alpha.stat().st_size+512*1024**2 if a.build else 128*1024**2),'Insufficient free disk space')
            print('Extracting system image for read-only audit...',flush=True)
            with z.open('system.img') as f,image.open('xb') as d:sz,h=stream(f,d)
            report['input_system_sha256']=h
            need(h==E['input_system'],'Input system hash differs from verified Alpha 5 baseline')
            companion=alpha.with_name('Alpha3-package-report.json')
            if companion.is_file():need(h==json.loads(companion.read_text())['images']['system']['sha256'],'Alpha3 report system hash mismatch')
            report['input_system_report_matched']=True # pinned against the uploaded Alpha5 report
            report['companion_report_present']=companion.is_file()
            with Ext4(image) as fs:
                verify(read(fs,'/system/bin/vold'),E['donor_vold'],'donor vold')
                verify(read(fs,'/system/etc/init/hw/init.usb.configfs.rc'),'bc4c0c7c1493c3a7b3e497fe52504be7cfa4d0ee966c46025dc858d3240af262','Alpha 2 USB fix')
                props=read(fs,'/system/build.prop').splitlines()
                for k,v in [('ro.product.cpu.abilist','arm64-v8a,armeabi-v7a,armeabi'),('ro.product.cpu.abilist64','arm64-v8a'),('ro.product.cpu.abilist32','armeabi-v7a,armeabi')]:need((k+'='+v).encode() in props,'Missing Alpha3 ABI fix: '+k)
                donorrc=read(fs,'/system/etc/init/vold.rc');report['stock_init_rc_matches']=rc_lines(stockrc)==rc_lines(donorrc)
                if not report['stock_init_rc_matches']:
                    (out/'donor-vold.rc').write_bytes(donorrc);(out/'stock-vold.rc').write_bytes(stockrc)
                report['source_files_verified']=True
                # Read stock additions and donor files from their actual paths. Never replace existing libraries.
                objects={n:elf(b) for n,b in payload.items()};origins={n:'stock' for n in objects}
                for n in payload:
                    if n=='vold':continue
                    need(n not in fs.children(fs.lookup('/system/lib')['id']),'Library already exists: '+n)
                queue=['vold'];seen=set()
                while queue:
                    n=queue.pop(0)
                    if n in seen:continue
                    seen.add(n)
                    if n not in objects:
                        if n in APEX:b=resolve_apex(n,runtime,a.collect_apex);origin='existing APEX'
                        else:
                            path='/system/lib/'+n;b=read(fs,path);origin='donor system'
                            if n in E['donor']:verify(b,E['donor'][n],path)
                        objects[n]=elf(b);origins[n]=origin
                    queue.extend(objects[n]['needed'])
                union=set().union(*(objects[n]['exports'] for n in seen));missing={n:sorted(objects[n]['imports']-union) for n in sorted(seen)};missing={n:v for n,v in missing.items() if v}
                report['objects']={n:{'origin':origins[n],'sha256':objects[n]['sha256'],'needed':objects[n]['needed'],'imports':len(objects[n]['imports']),'versioned_symbol_entries':objects[n]['versioned_symbol_entries']} for n in sorted(seen)}
                report['unresolved_symbol_names']=missing;report['objects_scanned']=len(seen);report['status']='STATIC AUDIT COMPLETE - NOT FLASHABLE'
                need(not missing,'Unresolved symbol names; see report')
                need(report['stock_init_rc_matches'],'Stock and donor vold init definitions differ; see exported RC files before building')
                meta={'vold':metadata(fs,'/system/bin/vold')};sample=metadata(fs,'/system/lib/libbase.so')
                need(meta['vold']['xattrs'].get('security.selinux',b'').rstrip(b'\0')==b'u:object_r:vold_exec:s0','Unexpected vold SELinux label')
                need(sample['mode']==0o100644 and sample['uid']==sample['gid']==0 and set(sample['xattrs'])=={'security.selinux'} and sample['xattrs']['security.selinux'].rstrip(b'\0')==b'u:object_r:system_lib_file:s0','Unexpected donor library metadata')
                for n in payload:
                    if n!='vold':meta[n]=sample.copy()
                paths={'/system/bin/vold'}|{'/system/lib/'+n for n in payload if n!='vold'}
                if a.build:
                    print('Hashing unchanged filesystem tree...',flush=True);baseline=tree(fs,paths)
            if not a.build:
                for n in NAMES[1:]:
                    with z.open(n) as f: _,digest=stream(f)
                    need(digest==E['partitions'][n],'Input partition hash mismatch: '+n)
                report['unchanged_partition_hashes_verified']=True
                print('Audit complete. No image modifications. Report:',reportfile);return
            need(not target.exists(),'Output already exists')
            default=dl/'A13-R2-Explicit-Link-Lab-v0.1'/'e2fs-tools'/'usr'/'sbin';tools=P(a.tools or input('Path to existing e2fs-tools usr/sbin ['+str(default)+']: ').strip().strip('"') or default).resolve()
            dbg=tool('debugfs',tools);ck=tool('e2fsck',tools)
            run([ck,'-f','-n',image],work,out/'before-e2fsck.log')
            script=work/'patch.txt';script.write_text(commands(payload,meta,work),encoding='utf-8',newline='\n')
            print('Creating offline candidate on temporary image copy...',flush=True)
            run([dbg,'-w','-f',script,image],work,out/'debugfs.log')
            run([ck,'-f','-n',image],work,out/'after-e2fsck.log')
            with Ext4(image) as fs:
                for n,b in payload.items():
                    path='/system/bin/vold' if n=='vold' else '/system/lib/'+n;need(read(fs,path)==b,'Candidate content mismatch: '+path);need(metadata(fs,path)==meta[n],'Candidate metadata mismatch: '+path)
                need(tree(fs,paths)==baseline,'Unexpected unchanged tree differences')
            report['unchanged_tree_verified']=True;report['candidate_files_verified']=len(payload);report['e2fsck_passed']=True
            partial=work/'candidate.zip';records={}
            with zipfile.ZipFile(partial,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=True) as dst:
                for n in NAMES:
                    print('Packing '+n,flush=True)
                    with (image.open('rb') if n=='system.img' else z.open(n)) as f,dst.open(n,'w',force_zip64=True) as d:size,digest=stream(f,d)
                    if n!='system.img':need(digest==E['partitions'][n],'Unchanged partition hash mismatch: '+n)
                    records[n]={'bytes':size,'sha256':digest}
            with zipfile.ZipFile(partial) as check:
                for n,v in records.items():
                    with check.open(n) as f:need(stream(f)==(v['bytes'],v['sha256']),'Output ZIP integrity failure: '+n)
            partial.rename(target);report['images']=records;report['candidate']=str(target);report['status']='OFFLINE EXPERIMENTAL CANDIDATE - DO NOT FLASH'
            print('Candidate generated:',target)
    except Exception as exc:
        report['error']=str(exc);report['status']='STOPPED - NOT FLASHABLE';raise
    finally:reportfile.write_text(json.dumps(report,indent=2),encoding='utf-8')
if __name__=='__main__':
    try:main()
    except Exception as e:print('STOP:',e,file=sys.stderr);sys.exit(1)
