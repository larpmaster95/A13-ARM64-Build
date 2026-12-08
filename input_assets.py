"""Prepare or fetch private release assets. No device access. Python 3.10+."""
import argparse, hashlib, json, pathlib, shutil, subprocess, tempfile, zipfile
P=pathlib.Path
E=json.loads(P(__file__).with_name('expected.json').read_text())
NAMES=('alpha4.zip','stock.zip','dependencies.zip','runtime.zip')
CHUNK=1024**3

def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest() if hasattr(hashlib,'file_digest') else hash_stream(f)
def hash_stream(f):
    h=hashlib.sha256()
    for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def require(ok,msg):
    if not ok: raise ValueError(msg)
def prepare(a):
    out=P(a.out);out.mkdir(parents=True,exist_ok=False)
    sources=[P(a.alpha4),P(a.stock),P(a.dependencies)]
    require(all(p.is_file() for p in sources),'Missing source archive')
    with tempfile.TemporaryDirectory() as tmp:
        runtime=P(tmp)/'runtime.zip'
        with zipfile.ZipFile(runtime,'w',zipfile.ZIP_DEFLATED) as z:
            for n,h in E['apex'].items():
                p=P(a.runtime)/n;require(digest(p)==h,'Runtime hash mismatch: '+n);z.write(p,n)
        manifest={}
        for name,p in zip(NAMES,sources+[runtime]):
            h=hashlib.sha256();parts=[];size=0
            with p.open('rb') as f:
                while True:
                    part=out/f'{name}.part{len(parts):03d}'
                    n=0;ph=hashlib.sha256()
                    with part.open('xb') as d:
                        while n<CHUNK:
                            b=f.read(min(8*1024**2,CHUNK-n))
                            if not b:break
                            d.write(b);h.update(b);ph.update(b);n+=len(b)
                    if not n:part.unlink();break
                    parts.append({'name':part.name,'bytes':n,'sha256':ph.hexdigest()});size+=n
            require(size>0,'Empty input: '+name)
            manifest[name]={'bytes':size,'sha256':h.hexdigest(),'parts':parts}
        (out/'inputs-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print('Prepared assets in',out)
def fetch(a):
    out=P(a.out).resolve();out.mkdir(parents=True,exist_ok=False)
    def download(name):
        subprocess.run(['gh','release','download',a.tag,'--repo',a.repo,'--pattern',name,'--dir',str(out)],check=True)
        return out/name
    m=json.loads(download('inputs-manifest.json').read_text());require(set(m)==set(NAMES),'Unexpected manifest names')
    total=0
    for name,v in m.items():
        require(isinstance(v['bytes'],int) and v['bytes']>0 and 0<len(v['parts'])<=100,'Invalid manifest')
        require(sum(x['bytes'] for x in v['parts'])==v['bytes'],'Part size mismatch')
        for i,x in enumerate(v['parts']):
            require(x['name']==f'{name}.part{i:03d}' and 0<x['bytes']<=CHUNK,'Invalid part name/size')
        total+=v['bytes']
    extra=5500829696+(m['alpha4.zip']['bytes'] if a.build else 0)+1024**3
    require(shutil.disk_usage(out).free>=total+max(CHUNK,extra),'Insufficient storage for inputs and build; select a larger or self-hosted runner.')
    for name in NAMES:
        v=m[name]
        with (out/name).open('xb') as d:
            for part in v['parts']:
                p=download(part['name']);require(p.stat().st_size==part['bytes'] and digest(p)==part['sha256'],'Part integrity failure: '+p.name)
                with p.open('rb') as f:shutil.copyfileobj(f,d,8*1024**2)
                p.unlink()
        p=out/name;require(p.stat().st_size==v['bytes'] and digest(p)==v['sha256'],'Archive integrity failure: '+name)
    unpack_runtime(out/'runtime.zip',out/'runtime-libs')
def unpack_runtime(archive,out):
    out.mkdir(exist_ok=False)
    with zipfile.ZipFile(archive) as z:
        require(len(z.namelist())==len(E['apex']) and set(z.namelist())==set(E['apex']),'Unexpected runtime ZIP members')
        for n,h in E['apex'].items():
            require(z.getinfo(n).file_size<=64*1024**2,'Runtime member too large')
            b=z.read(n);require(hashlib.sha256(b).hexdigest()==h,'Runtime hash mismatch: '+n);(out/n).write_bytes(b)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);sp=p.add_subparsers(dest='cmd',required=True)
    s=sp.add_parser('prepare');s.add_argument('--alpha4',required=True);s.add_argument('--stock',required=True);s.add_argument('--dependencies',required=True);s.add_argument('--runtime',required=True);s.add_argument('--out',default='release-assets');s.set_defaults(fn=prepare)
    s=sp.add_parser('fetch');s.add_argument('--tag',required=True);s.add_argument('--repo',required=True);s.add_argument('--out',required=True);s.add_argument('--build',action='store_true');s.set_defaults(fn=fetch)
    a=p.parse_args();a.fn(a)
