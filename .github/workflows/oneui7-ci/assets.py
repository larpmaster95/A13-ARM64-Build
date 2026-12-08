#!/usr/bin/env python3
"""Upload exact existing staged partitions in 1 GiB release chunks; fetch and verify on CI."""
import argparse,hashlib,json,pathlib,re,shutil,subprocess,tempfile
P=pathlib.Path; ROOT=P(__file__).resolve().parent
E=json.loads((ROOT/'expected-stage.json').read_text()); NAMES=('system','product','system_ext','vendor','odm'); CHUNK=1024**3

def require(ok,msg):
 if not ok:raise ValueError(msg)
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def gh(*args):return subprocess.check_output(['gh',*map(str,args)],text=True).strip()
def spec(n):return E['donor_images' if n in NAMES[:3] else 'base_images'][n]
def private(repo):require(json.loads(gh('repo','view',repo,'--json','isPrivate'))['isPrivate'],'Private repository required')
def upload(a):
 private(a.repo); stage=a.stage.resolve(); r=json.loads(stage.read_text()); sources={n:stage.parent/'donor'/(n+'.img') for n in NAMES[:3]};sources.update({n:P(r['base_images'][n]['path']) for n in NAMES[3:]})
 for n,p in sources.items():require(p.is_file() and p.stat().st_size==spec(n)['bytes'] and sha(p)==spec(n)['sha256'],'Wrong input: '+str(p))
 # New release, no replacing existing assets silently.
 print(gh('release','create',a.tag,'--repo',a.repo,'--title','One UI 7 private inputs','--notes','Staged A136B port build inputs. Not flashable.','--prerelease'))
 manifest={}
 with tempfile.TemporaryDirectory() as t:
  tmp=P(t)
  for n,p in sources.items():
   parts=[]
   with p.open('rb') as f:
    while True:
     out=tmp/f'{n}.img.part{len(parts):03d}';h=hashlib.sha256();size=0
     with out.open('wb') as d:
      while size<CHUNK:
       b=f.read(min(CHUNK-size,8*1024**2))
       if not b:break
       d.write(b);h.update(b);size+=len(b)
     if not size:out.unlink();break
     print(f'Uploading {out.name} ({size} bytes)',flush=True);gh('release','upload',a.tag,out,'--repo',a.repo);parts.append({'name':out.name,'bytes':size,'sha256':h.hexdigest()});out.unlink()
   manifest[n]={'parts':parts,'bytes':spec(n)['bytes'],'sha256':spec(n)['sha256']}
  m=tmp/'oneui7-inputs.json';m.write_text(json.dumps(manifest,indent=2));gh('release','upload',a.tag,m,'--repo',a.repo)
 print('Inputs uploaded. Start A13 One UI 7 AP CI with the same release tag.')
def fetch(a):
 private(a.repo);out=a.out.resolve();out.mkdir(exist_ok=False)
 def download(n):gh('release','download',a.tag,'--repo',a.repo,'--pattern',n,'--dir',out);return out/n
 m=json.loads(download('oneui7-inputs.json').read_text());require(set(m) in (set(NAMES),set(NAMES)|{'networking'}),'Unexpected manifest')
 for n in NAMES:
  v=m[n];s=spec(n);require(v['bytes']==s['bytes'] and v['sha256']==s['sha256'],'Input manifest mismatch: '+n);require(sum(p['bytes'] for p in v['parts'])==s['bytes'],'Part lengths mismatch')
  with (out/(n+'.img')).open('xb') as d:
   for i,part in enumerate(v['parts']):
    require(part['name']==f'{n}.img.part{i:03d}' and 0<part['bytes']<=CHUNK,'Bad chunk');p=download(part['name']);require(p.stat().st_size==part['bytes'] and sha(p)==part['sha256'],'Bad chunk hash');
    with p.open('rb') as f:shutil.copyfileobj(f,d,8*1024**2)
    p.unlink()
  p=out/(n+'.img');require(p.stat().st_size==s['bytes'] and sha(p)==s['sha256'],'Bad assembled image')
if __name__=='__main__':
 p=argparse.ArgumentParser();s=p.add_subparsers(dest='command',required=True)
 for mode,fn in [('upload',upload),('fetch',fetch)]:
  q=s.add_parser(mode);q.add_argument('--repo',required=True);q.add_argument('--tag',required=True);q.set_defaults(fn=fn)
  if mode=='upload':q.add_argument('--stage',type=P,required=True)
  else:q.add_argument('--out',type=P,required=True)
 a=p.parse_args();a.fn(a)
