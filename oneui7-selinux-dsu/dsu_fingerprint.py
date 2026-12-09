#!/usr/bin/env python3
"""Read-only DSU fingerprint. Hash both signed image and original filesystem bytes."""
import argparse, hashlib, json, pathlib, struct, zipfile
NAMES=('system','product','system_ext','odm')
EXPECTED_EXT='b6d94a304e894a64a8760862b52928ca46199e91340384dcc137839934a2d182'
LIMIT=6777995264
CHUNK=8*1024**2

def require(x,msg):
    if not x: raise ValueError(msg)

def original_size(footer,size):
    require(len(footer)==64 and footer[:4]==b'AVBf','Missing AVB footer')
    major,minor,orig,off,n=struct.unpack_from('>IIQQQ',footer,4)
    require(major==1 and 0<orig<=off and 256<=n<=1024**2 and off+n<=size-64 and size<=LIMIT,'Invalid AVB footer bounds')
    return orig

def fingerprint_stream(f,size):
    require(64<size<=LIMIT,'Unexpected image size')
    f.seek(size-64);orig=original_size(f.read(64),size);f.seek(0)
    h=hashlib.sha256();fs=hashlib.sha256();pos=0
    while pos<size:
        b=f.read(min(CHUNK,size-pos));require(bool(b),'Short image read')
        h.update(b);fs.update(b[:max(0,min(len(b),orig-pos))]);pos+=len(b)
    require(not f.read(1),'Image exceeds declared size')
    return {'bytes':size,'sha256':h.hexdigest(),'fs_bytes':orig,'fs_sha256':fs.hexdigest()}

def read_dsu(p):
    with zipfile.ZipFile(p) as z:
        require(len(z.namelist())==4 and set(z.namelist())=={n+'.img' for n in NAMES},'Expected original four-image DSU ZIP')
        r={}
        for n in NAMES:
            i=z.getinfo(n+'.img');print('Fingerprinting '+n+' (read only)...',flush=True)
            with z.open(i) as f:r[n]=fingerprint_stream(f,i.file_size)
        require(r['system_ext']['sha256']==EXPECTED_EXT,'This is not the exact DSU used for the supplied SELinux policy collection')
    return r

def validate_reference(r):
    require(isinstance(r,dict) and set(r)==set(NAMES),'Invalid DSU fingerprint partition list')
    for n,e in r.items():
        require(isinstance(e,dict) and set(e)=={'bytes','sha256','fs_bytes','fs_sha256'},'Invalid fingerprint fields: '+n)
        require(type(e['bytes']) is int and type(e['fs_bytes']) is int and 0<e['fs_bytes']<e['bytes']<=LIMIT,'Invalid fingerprint sizes: '+n)
        for k in ('sha256','fs_sha256'):
            require(isinstance(e[k],str) and len(e[k])==64 and all(c in '0123456789abcdef' for c in e[k]),'Invalid fingerprint hash: '+n)
    require(r['system_ext']['sha256']==EXPECTED_EXT,'Fingerprint must come from original DSU used for policy collection')
    return r

def match_filesystems(ap,reference):
    reference=validate_reference(reference)
    for n in NAMES:
        a,b=ap[n],reference[n]
        require((a['fs_bytes'],a['fs_sha256'])==(b['fs_bytes'],b['fs_sha256']),f'Filesystem differs: {n}; AP={a["fs_sha256"]}; DSU={b["fs_sha256"]}. Choose the exact source release.')
    return {n:{'bytes':reference[n]['bytes'],'sha256':reference[n]['sha256'],'fs_bytes':reference[n]['fs_bytes'],'fs_sha256':reference[n]['fs_sha256']} for n in NAMES}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('zip',nargs='?',type=pathlib.Path);args=a.parse_args()
    p=(args.zip or pathlib.Path(input('Drag original DSU ZIP here: ').strip().strip('"'))).resolve()
    r=read_dsu(p);out=p.with_name('dsu-fingerprint.json');require(not out.exists(),'dsu-fingerprint.json already exists; remove or rename it before rerunning')
    line=json.dumps(r,separators=(',',':'));out.write_text(line+'\n',encoding='ascii');print('\nPaste this one-line JSON into dsu_fingerprint in GitHub Actions:\n'+line+'\nSaved '+str(out))
if __name__=='__main__':main()
