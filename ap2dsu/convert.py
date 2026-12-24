#!/usr/bin/env python3
"""Streaming, read-only Samsung AP donor inventory. No ADB or device access."""
import argparse, contextlib, hashlib, io, json, os, pathlib, re, shutil, struct, subprocess, sys, tarfile, tempfile, zipfile
MiB=1024**2; GiB=1024**3
CHUNK=MiB; MAX_SMALL=64*MiB; MAX_APEX=512*MiB

def exact(f,n):
    b=f.read(n)
    if len(b)!=n: raise EOFError(f'Unexpected EOF: wanted {n}, got {len(b)}')
    return b

def blocks(f,n):
    while n:
        b=exact(f,min(n,CHUNK)); n-=len(b); yield b

def repeat(pattern,n):
    while n:
        k=min(n,CHUNK); yield (pattern*((k+len(pattern)-1)//len(pattern)))[:k]; n-=k

class Stream:
    def __init__(self, chunks): self.it=iter(chunks); self.buf=b''; self.pos=0
    def read(self,n):
        out=[]; left=n
        while left:
            if not self.buf:
                self.buf=next(self.it,b'')
                if not self.buf: break
            part=self.buf[:left]; self.buf=self.buf[len(part):]; out.append(part); left-=len(part)
        self.pos+=n-left; return b''.join(out)
    def skip(self,n):
        if n<0: raise ValueError('Cannot seek backwards in stream')
        while n:
            k=min(n,CHUNK); exact(self,k); n-=k

@contextlib.contextmanager
def super_member(path, info=None):
    with contextlib.ExitStack() as st:
        if zipfile.is_zipfile(path):
            z=st.enter_context(zipfile.ZipFile(path)); names=[x for x in z.infolist() if not x.is_dir() and re.search(r'(^|/)AP[^/]*\.tar(?:\.md5)?$',x.filename,re.I)]
            if not names: names=[x for x in z.infolist() if not x.is_dir() and x.filename.lower().endswith(('.tar.md5','.tar'))]
            if len(names)!=1: raise ValueError('Expected exactly one AP TAR in ZIP; found '+str([x.filename for x in names]))
            f=st.enter_context(z.open(names[0])); apname=names[0].filename
        else: f=st.enter_context(open(path,'rb')); apname=path.name
        t=st.enter_context(tarfile.open(fileobj=f,mode='r|*'))
        seen=[]
        for m in t:
            seen.append({'name':m.name,'bytes':m.size})
            if m.isfile() and pathlib.PurePosixPath(m.name).name.lower() in ('super.img.lz4','super.img'):
                if info is not None: info.update({'ap_member':apname,'super_member':m.name,'super_member_bytes':m.size,'tar_members_through_super':seen})
                yield t.extractfile(m),m.name; return
        raise ValueError('No super.img or super.img.lz4 in AP TAR')

def find_lz4(explicit=None):
    if explicit:
        p=pathlib.Path(explicit).expanduser()
        if p.is_file(): return str(p.resolve())
        x=shutil.which(explicit)
        if x: return x
        raise ValueError('LZ4 executable not found: '+explicit)
    for folder in (pathlib.Path(__file__).resolve().parent, pathlib.Path.cwd()):
        for name in ('lz4.exe','lz4'):
            p=folder/name
            if p.is_file(): return str(p.resolve())
    return shutil.which('lz4.exe') or shutil.which('lz4')

def decompress(f,name,lz4_exe=None):
    if not name.lower().endswith('.lz4'):
        while b:=f.read(CHUNK): yield b
        return
    exe=find_lz4(lz4_exe)
    if not exe: raise ValueError('Put your lz4.exe beside scan-ap.cmd or specify --lz4 "C:\\Tools\\lz4.exe"')
    # The feeder writes compressed bytes while the main thread drains stdout.
    # Neither the AP nor compressed/decompressed super is saved on disk.
    import threading
    errors=[]
    with tempfile.TemporaryFile() as err:
        p=subprocess.Popen([exe,'-d','-c','-q','-'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err)
        def feed():
            try:
                while b:=f.read(CHUNK): p.stdin.write(b)
            except Exception as e: errors.append(e)
            finally:
                try: p.stdin.close()
                except OSError: pass
        worker=threading.Thread(target=feed,name='lz4-input'); worker.start()
        try:
            while b:=p.stdout.read(CHUNK): yield b
            rc=p.wait(); worker.join()
            if rc or errors:
                err.seek(0); msg=err.read(4096).decode('utf-8','replace').strip()
                raise ValueError(f'LZ4 decoder failed (exit {rc}): {msg or (str(errors[0]) if errors else "no error text")}')
        finally:
            # Metadata scans intentionally stop early: terminate the decoder
            # and join the feeder before closing the enclosing TAR/ZIP stream.
            if p.poll() is None: p.kill()
            p.stdout.close(); worker.join(); p.wait()

def raw_chunks(f,name,info=None,lz4_exe=None):
    with contextlib.closing(decompress(f,name,lz4_exe)) as chunks:
        yield from expand_raw(Stream(chunks),info)

def expand_raw(src,info=None):
    head=exact(src,4)
    if head!=b'\x3a\xff\x26\xed':
        if info is not None: info['image_format']='raw'
        yield head
        while b:=src.read(CHUNK): yield b
        return
    major,minor,fh,ch,bs,total,count,crc=struct.unpack('<HHHHIIII',exact(src,24))
    if major!=1 or not 28<=fh<=4096 or not 12<=ch<=4096 or not 512<=bs<=MiB or bs%4: raise ValueError('Invalid Android sparse header')
    src.skip(fh-28)
    if info is not None: info.update(image_format='android_sparse',expanded_bytes=bs*total,sparse_chunk_count=count,sparse_block_bytes=bs)
    emitted=0
    for _ in range(count):
        typ,_,num,size=struct.unpack('<HHII',exact(src,12)); src.skip(ch-12)
        n=num*bs; payload=size-ch
        if payload<0 or emitted+n>bs*total: raise ValueError('Invalid sparse chunk size')
        if typ==0xcac1 and payload==n: yield from blocks(src,n)
        elif typ==0xcac2 and payload==4: yield from repeat(exact(src,4),n)
        elif typ==0xcac3 and payload==0: yield from repeat(b'\0',n)
        elif typ==0xcac4 and payload==4 and n==0: exact(src,4)
        else: raise ValueError(f'Unsupported/invalid sparse chunk {typ:#x}')
        emitted+=n
    if emitted!=bs*total: raise ValueError('Sparse expanded size mismatch')

def checksum(b,off): return hashlib.sha256(b[:off]+b'\0'*32+b[off+32:]).digest()==b[off:off+32]

def parse_lp(reader,slot=0):
    prefix=exact(reader,12288)
    g=None
    for off in (4096,8192):
        x=prefix[off:off+4096]; magic,sz=struct.unpack_from('<II',x)
        if magic==0x616c4467 and 52<=sz<=4096 and checksum(x[:sz],8): g=x; break
    if g is None: raise ValueError('No valid LP geometry (checksum checked)')
    msize,slots,bs=struct.unpack_from('<III',g,40)
    if not 512<=msize<=16*MiB or msize%512 or not 1<=slots<=8 or not 0<=slot<slots: raise ValueError('Invalid metadata geometry/slot')
    reader.skip(slot*msize); m=exact(reader,msize)
    def parse(m):
        magic,major,minor,hs=struct.unpack_from('<IHHI',m)
        ts=struct.unpack_from('<I',m,44)[0]
        if magic!=0x414c5030 or major!=10 or minor>2 or not 128<=hs<=len(m) or hs+ts>len(m): raise ValueError('Invalid LP header')
        if not checksum(m[:hs],12) or hashlib.sha256(m[hs:hs+ts]).digest()!=m[48:80]: raise ValueError('LP metadata checksum mismatch')
        def table(off,minimum):
            start,count,entry=struct.unpack_from('<III',m,off)
            if entry<minimum or start+count*entry>ts: raise ValueError('Invalid LP table')
            return [m[hs+start+i*entry:hs+start+(i+1)*entry] for i in range(count)]
        devices=table(116,64)
        if len(devices)!=1: raise ValueError('Multi-device super is not supported')
        dsize=struct.unpack_from('<Q',devices[0],16)[0]
        first=struct.unpack_from('<Q',devices[0])[0]*512
        extents=table(92,24); partitions=[]
        for p in table(80,52):
            name=p[:36].split(b'\0',1)[0].decode('ascii'); attrs,idx,num,grp=struct.unpack_from('<IIII',p,36)
            if not re.fullmatch('[A-Za-z0-9_]+',name) or idx+num>len(extents): raise ValueError('Invalid partition entry')
            size=0; ranges=[]
            for e in extents[idx:idx+num]:
                sectors,typ,data,source=struct.unpack_from('<QIQI',e); n=sectors*512
                if typ not in (0,1) or (typ==0 and (source!=0 or data*512<first or data*512+n>dsize)): raise ValueError('Invalid or unsupported extent')
                ranges.append({'logical_offset':size,'physical_offset':data*512 if typ==0 else None,'bytes':n}); size+=n
            partitions.append({'name':name,'bytes':size,'attributes':attrs,'group_index':grp,'extents':ranges})
        return {'metadata_version':f'{major}.{minor}','metadata_max_bytes':msize,'slot_count':slots,'slot':slot,'logical_block_bytes':bs,'super_device_bytes':dsize,'partitions':partitions}
    try: return dict(parse(m),metadata_copy='primary')
    except ValueError:
        reader.skip((slots-1)*msize); return dict(parse(exact(reader,msize)),metadata_copy='backup')

def convert(ap,output):
    names=['system','system_ext','product','vendor','odm']
    with tempfile.TemporaryFile() as raw:
        with super_member(ap) as (f,name):
            for b in raw_chunks(f,name):
                if raw.tell()+len(b)>12*GiB: raise ValueError('Oversized super')
                raw.write(b)
        size=raw.tell()
        raw.seek(0)
        lp=parse_lp(Stream(iter(lambda:raw.read(CHUNK),b'')))
        if size!=lp['super_device_bytes']: raise ValueError('Super length mismatch')
        parts={p['name']:p for p in lp['partitions'] if p['bytes']}
        if set(parts)!=set(names) or sum(p['bytes'] for p in parts.values())>size:
            raise ValueError('Unexpected partition layout '+str(list(parts)))
        with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=True) as z:
            for n in names:
                p=parts[n]
                print(n,p['bytes'],flush=True)
                with z.open(n+'.img','w',force_zip64=True) as dst:
                    header=bytearray()
                    for e in p['extents']:
                        off=e['physical_offset']
                        if off is not None: raw.seek(off)
                        for buf in (blocks(raw,e['bytes']) if off is not None else repeat(b'\0',e['bytes'])):
                            if len(header)<2048: header.extend(buf[:2048-len(header)])
                            dst.write(buf)
                    if header[1024:1028]!=bytes.fromhex('e2e1f5e0') and header[1080:1082]!=bytes.fromhex('53ef'):
                        raise ValueError('Unsupported filesystem '+n)
        with zipfile.ZipFile(output) as z:
            if {i.filename:i.file_size for i in z.infolist()}!={n+'.img':parts[n]['bytes'] for n in names}:
                raise ValueError('ZIP layout mismatch')
if __name__=='__main__':
    convert(pathlib.Path(sys.argv[1]),sys.argv[2])
