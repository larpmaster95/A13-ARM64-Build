#!/usr/bin/env python3
"""Offline donor reference images. Does not access a device or create a flash package."""
import argparse, collections, datetime, hashlib, json, os, pathlib, re, shutil, stat, subprocess, sys, tempfile, tomllib, zipfile
from ext_reader import Ext4, u32
P=pathlib.Path
PARTS=('system','product','system_ext')
MODES={'Directory':stat.S_IFDIR,'RegularFile':stat.S_IFREG,'Symlink':stat.S_IFLNK}
MIB=1024**2

def ask(s): return P(input(s).strip().strip('"')).expanduser().resolve()
def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(MIB),b''): h.update(b)
    return h.hexdigest()
def attrs(e):
    out={}
    for k,v in e.get('xattrs',{}).items():
        if k=='security.selinux':
            need(re.fullmatch(r'[A-Za-z0-9_:,.-]+',v),f'Unexpected SELinux label at {e["path"]}')
            out[k]=v.encode()+b'\0'
        elif k=='security.capability':
            b=bytearray();i=0
            while i<len(v):
                if v[i:i+2]=='\\0': b.append(0);i+=2
                elif v[i:i+2]=='\\x' and re.fullmatch('[0-9a-fA-F]{2}',v[i+2:i+4]): b.append(int(v[i+2:i+4],16));i+=4
                else: raise ValueError('Unknown capability byte encoding')
            need(len(b) in (12,20,24),'Unexpected capability length');out[k]=bytes(b)
        else: raise ValueError('Unsupported xattr '+k)
    # Stock user namespace values are binary, not strings. Preserve every byte.
    for k,v in e.get('raw_user_xattrs_hex',{}).items():
        need(re.fullmatch(r'user\.[A-Za-z0-9_.@+-]+',k) and len(k.encode())<=255 and k not in out, 'Unsupported or duplicate raw xattr name '+k)
        need(isinstance(v,str) and re.fullmatch(r'(?:[0-9a-fA-F]{2})*',v) is not None,'Invalid raw xattr encoding '+k)
        out[k]=bytes.fromhex(v)
    return out

def quoted(s):
    need(isinstance(s,str) and s and not any(c in s for c in '"\\\r\n\t\0'), 'Unsafe/unsupported command argument '+repr(s))
    return '"'+s+'"'

def rows_from(raw):
    doc=tomllib.loads(raw.decode('utf-8'));need(doc.get('metadata',{}).get('type')=='erofs','Expected EROFS metadata')
    rows={}
    for e in doc['entries']:
        p=e['path'];quoted(p)
        need(p.startswith('/') and (p=='/' or all(x not in ('','.','..') for x in p[1:].split('/'))) and p not in rows,'Invalid/duplicate path '+p)
        need(e['file_type'] in MODES,'Unsupported file type '+p)
        if e['file_type']=='RegularFile': need(re.fullmatch(r'[0-9]+',e['source']),'Unexpected flat source')
        if e['file_type']=='Symlink': quoted(e['symlink_target'])
        attrs(e); rows[p]=e
    need(rows['/']['file_type']=='Directory','Missing root')
    for p in rows:
        if p!='/': need(rows.get(p.rsplit('/',1)[0] or '/',{}).get('file_type')=='Directory','Missing parent '+p)
    return rows

def expected_mode(e):return MODES[e['file_type']]|int(e['file_mode'],8)
def mtime(e):return int(datetime.datetime.fromisoformat(e['mtime'].replace('Z','+00:00')).timestamp())

def verify(image, rows, flat):
    with Ext4(image) as fs:
        got={('/'+p if p else '/'):n for p,n in fs.walk('/')}
        # walk emits paths without a leading slash at the root's children.
        need(got.keys()==rows.keys(),f'Path mismatch: missing {list(rows.keys()-got.keys())[:10]}, extra {list(got.keys()-rows.keys())[:10]}')
        for p,e in rows.items():
            node=got[p];info=fs.info(node)
            for k,v in [('mode',expected_mode(e)),('uid',e.get('uid',0)),('gid',e.get('gid',0))]:need(info[k]==v,f'{p}: {k} mismatch {info[k]} != {v}')
            need(info['xattrs']=={k:v.hex() for k,v in attrs(e).items()},p+': xattr mismatch')
            need(u32(node['raw'],16)==mtime(e),p+': mtime mismatch')
            if e['file_type']=='RegularFile':
                src=flat/e['source'];need(info['size']==src.stat().st_size and info['sha256']==sha(src),p+': file content mismatch')
            if e['file_type']=='Symlink':need(info['target']==e['symlink_target'],p+': symlink mismatch')
    return len(got)

def commands(rows, work):
    cmd=[]; cache={}
    if '/lost+found' not in rows:cmd.append('rmdir /lost+found')
    # debugfs 1.44.5 write takes a literal basename, not a destination path.
    # Group by parent, creating parent directories first. Explicit cd even for root.
    ordered=sorted((p,e) for p,e in rows.items() if p!='/')
    ordered.sort(key=lambda x:(len(x[0].strip('/').split('/')), x[0].rsplit('/',1)[0], x[0]))
    parent_now=None
    for p,e in ordered:
        parent,name=p.rsplit('/',1); parent=parent or '/'
        if p=='/lost+found' and e['file_type']=='Directory':continue
        if parent!=parent_now:
            cmd.append('cd '+quoted(parent));parent_now=parent
        q=quoted(name);typ=e['file_type']
        if typ=='Directory':cmd.append('mkdir '+q)
        elif typ=='RegularFile':cmd.append('write '+quoted('flat/'+e['source'])+' '+q)
        else:cmd.append('symlink '+q+' '+quoted(e['symlink_target']))
    cmd.append('cd /')
    # Apply metadata after all files have been created, including parent mtimes.
    for p,e in rows.items():
        q=quoted(p)
        for k,v in [('mode','0'+format(expected_mode(e),'o')),('uid',str(e.get('uid',0))),('gid',str(e.get('gid',0))),('mtime','@'+str(mtime(e)))]:cmd.append(f'set_inode_field {q} {k} {v}')
        for k,v in attrs(e).items():
            if v not in cache:
                f=work/('xattr-'+str(len(cache)));f.write_bytes(v);cache[v]=f.name
            cmd.append(f'ea_set -f {quoted(work.name+"/"+cache[v])} {q} {k}')
    return '\n'.join(cmd)+'\n'

def tool(name, directory):
    candidates=[directory/(name+'.exe'),directory/name] if directory else []
    found=next((p for p in candidates if p.is_file()),None) or shutil.which(name)
    f=P(found).resolve() if found else ask('Drag '+name+'.exe here: ')
    need(f.is_file(),'Tool missing: '+str(f));return str(f)

def run(cmd, cwd, log, env=None):
    with log.open('wb') as f:
        r=subprocess.run([str(x) for x in cmd],cwd=cwd,stdout=f,stderr=subprocess.STDOUT,env=env)
    need(r.returncode==0,f'Command exit {r.returncode}; see {log}')

def check_debugfs_log(log):
    # debugfs batch mode can return zero even if individual commands fail.
    patterns=('file not found by ext2_lookup','file already exists','file exists',
              'no space left','could not allocate','could not create','command not found',
              'invalid argument','usage:','not a directory','while opening','while trying to',
              'filesystem is read-only','unknown command','not enough space','short write',
              'ext2fs_write','ext2fs_link','ext2fs_mkdir','ext2fs_symlink',
              'ea_set:','extended attribute not found','error setting extended attribute')
    errors=[]
    with log.open(encoding='utf-8',errors='replace') as f:
        for line in f:
            if line.startswith('debugfs: ') and not any(t in line.lower() for t in ('command not found','unknown command','usage:')):continue
            if any(t in line.lower() for t in patterns):
                if len(errors)<8:errors.append(line.strip())
    need(not errors,'debugfs reported errors; see '+str(log)+'; '+ ' | '.join(errors))

def make_image(mk,dbg,ck,rows,flat,d,out,prefix,size,image):
    with tempfile.TemporaryDirectory(prefix='build-meta-',dir=d) as tmp:
        work=P(tmp);script=work/'commands.txt';script.write_text(commands(rows,work),encoding='utf-8',newline='\n')
        with image.open('xb') as f:f.truncate(size)
        run([mk,'-F','-t','ext4','-b','4096','-I','256','-N',str(len(rows)+1024),'-m','0','-O','none,extent,filetype,ext_attr,sparse_super,large_file,extra_isize',image],d,out/(prefix+'-mke2fs.log'))
        run([dbg,'-w','-f',script,image],d,out/(prefix+'-debugfs.log'))
        check_debugfs_log(out/(prefix+'-debugfs.log'))
        run([ck,'-f','-n',image],d,out/(prefix+'-e2fsck.log'))
        return verify(image,rows,flat)

def preflight(mk,dbg,ck,out):
    # Use the user's actual tools on a tiny image before spending GB on the donor.
    with tempfile.TemporaryDirectory(prefix='a13-preflight-',dir=out) as tmp:
        d=P(tmp);flat=d/'flat';flat.mkdir()
        (flat/'1').write_bytes(b'uppercase sample')
        (flat/'2').write_bytes(b'lowercase sample')
        (flat/'3').write_bytes(b'root sample')
        def row(path,kind,mode,**kw):
            return dict(path=path,file_type=kind,file_mode=mode,uid=0,gid=0,mtime='2022-01-01T00:00:00Z',xattrs={'security.selinux':'u:object_r:system_file:s0'},**kw)
        entries=[row('/','Directory','0755'),row('/system','Directory','0755'),
                 row('/system/lib64','Directory','0755'),
                 row('/system/lib64/libPSI.so','RegularFile','0644',source='1'),
                 row('/system/lib64/libpsi.so','RegularFile','0644',source='2'),
                 row('/root-file','RegularFile','0644',source='3'),
                 row('/system/lib64/link.so','Symlink','0777',symlink_target='libPSI.so'),
                 row('/system/lib64/long-link.so','Symlink','0777',symlink_target='/system/lib64/'+'a'*80)]
        rows={e['path']:e for e in entries}
        # Synthetic values only: exercise both inline and external xattr storage.
        # The real stock user.pa is never replaced by these test values.
        rows['/root-file']['raw_user_xattrs_hex']={'user.pa':bytes(range(256)).hex()}
        rows['/system/lib64/libPSI.so']['raw_user_xattrs_hex']={'user.pa':'00ff807f00010200'}
        return make_image(mk,dbg,ck,rows,flat,d,out,'preflight',32*MIB,d/'test.img')

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--stage',type=P);a.add_argument('--out',type=P);a.add_argument('--tools',type=P);a.add_argument('--partitions',nargs='+',choices=PARTS,default=list(PARTS));a.add_argument('--preflight-only',action='store_true');args=a.parse_args()
    stage=(args.stage or ask('Drag A14-DXG1-flat-donor FOLDER here: ')).resolve()
    report=json.loads((stage/'stage-report.json').read_text(encoding='utf-8'));need(report['status']=='complete' and 'A146PXXS8DXG1' in report['input'],'Wrong or incomplete stage')
    out=(args.out or ask('Choose a NEW output folder on a drive with free space: ')).resolve();need(not out.exists(),'Output must be a new folder');out.mkdir(parents=True)
    tools=args.tools
    mk=tool('mke2fs',tools);dbg=tool('debugfs',tools);ck=tool('e2fsck',tools)
    result={'status':'incomplete','purpose':'OFFLINE DONOR REFERENCES ONLY - NOT FLASHABLE','partitions':{},'limitations':['No A13 partition fit, SELinux policy compatibility, AVB or boot validation.','Rebuilt bytes compared with staged files, not independently with original EROFS.','SELinux labels encoded with trailing NUL; capability bytes decoded from AFSR metadata.']}
    try:
        print('Checking actual e2fsprogs tools on a small test image...',flush=True)
        result['preflight_verified_entries']=preflight(mk,dbg,ck,out)
        print('Tool preflight passed',flush=True)
        if args.preflight_only:
            result['status']='preflight-only';return
        for part in dict.fromkeys(args.partitions):
            print('Building',part,flush=True);d=stage/part;flat=d/'flat';meta=d/'metadata.toml';ref=report['partitions'][part]
            need(sha(meta)==ref['metadata_sha256'],'Stage metadata changed: '+part);rows=rows_from(meta.read_bytes());need(len(rows)==ref['entries'],'Entry count mismatch')
            regular=[e for e in rows.values() if e['file_type']=='RegularFile'];need(len(regular)==ref['regular_files'],'Regular file count mismatch')
            for e in regular:need((flat/e['source']).is_file() and not (flat/e['source']).is_symlink(),'Missing flat file '+e['source'])
            size=sum((flat/e['source']).stat().st_size for e in regular);need(size==ref['regular_bytes'],'Stage byte total mismatch')
            # generous room for inode tables, block rounding, labels; not a target partition size
            size=((size*112//100+128*MIB+MIB-1)//MIB)*MIB
            need(shutil.disk_usage(out).free>size+256*MIB,'Insufficient output space')
            image=out/(part+'.reference.partial.img');final=out/(part+'.reference.img')
            count=make_image(mk,dbg,ck,rows,flat,d,out,part,size,image)
            image.rename(final)
            result['partitions'][part]={'verified_entries':count,'bytes':final.stat().st_size,'sha256':sha(final)}
            print('Verified',count,'entries:',final,flush=True)
        result['status']='complete'
    except BaseException as e:result['error']=str(e);raise
    finally:
        f=out/'build-report.json';f.write_text(json.dumps(result,indent=2),encoding='utf-8')
        with zipfile.ZipFile(out/'A14-ARM64-reference-report.zip','w',zipfile.ZIP_DEFLATED) as z:
            z.write(f,f.name)
            for log in out.glob('*.log'):z.write(log,log.name)
        print('Report:',out/'A14-ARM64-reference-report.zip',flush=True)
if __name__=='__main__':
    try:main()
    except Exception as e:print('STOP:',e,file=sys.stderr);sys.exit(1)
