"""Static comparison only. Input is raw ext4 with the system partition."""
import csv,sys,subprocess as sp,json,re
from pathlib import Path
from collections import defaultdict
from check_system import LIMIT,expanded
from provider_names import valid
image,folder,out=map(Path,sys.argv[1:])
folder.mkdir()
out.mkdir()
def debug(cmd):
    return sp.run(['debugfs','-R',cmd,str(image)],stdout=sp.PIPE,stderr=sp.PIPE,check=True).stdout
for prefix in ('','/system'):
    props=debug('cat '+prefix+'/build.prop').decode(errors='replace')
    if 'ro.build.version.sdk=28' in props.splitlines():break
else:raise ValueError('No Pie system build.prop')
with open('reference/graphics.csv') as f:
    rows=list(csv.reader(f))[1:]
providers={p for r in rows for p in r[3].split(' | ')}
for p in sorted(providers):
    if not valid(p): raise ValueError(p)
    debug('dump '+prefix+'/lib/'+p+' '+str(folder/p))
assert (folder/'libc.so').read_bytes()[:6]==b'\x7fELF\x01\x01'
assert (folder/'libc.so').read_bytes()[18:20]==b'\x28\0'
with (out/'direct.csv').open('w') as f:
    sp.run([sys.executable,'tools/compare.py',str(folder)],stdout=f,check=True)
# Model using Lenovo-specific providers while keeping Pie framework components.
vendor={'libMali.so','libm4u.so','libdpframework.so','libGLESv1_CM_mali.so','libGLESv2_mali.so'}
remaining=defaultdict(set)
with (out/'direct.csv').open() as f,(out/'remaining.csv').open('w') as fo:
    w=csv.writer(fo)
    w.writerow(['consumer','unmatched symbol','stock provider'])
    missing=set()
    for consumer,sym,prov,status,found in list(csv.reader(f))[1:]:
        if status=='name match':continue
        missing.add(sym)
        if vendor.intersection(prov.split(' | ')):continue
        remaining[prov].add(sym)
        w.writerow([consumer,sym,prov])
size=expanded(image)
sb=sp.check_output(['dumpe2fs','-h',str(image)],text=True)
def field(k):return int(re.search('^'+k+r':\s+(\d+)',sb,re.M)[1])
block=field('Block size')
used=(field('Block count')-field('Free blocks'))*block
summary=dict(sdk=28,arm32=True,build=next((s for s in props.splitlines() if s.startswith('ro.build.display.id=')),''),image_bytes=size,allocated=used,partition=LIMIT,oversize=max(0,size-LIMIT),direct_missing=len(missing),remaining=len(set().union(*remaining.values())),by_provider={k:len(v) for k,v in remaining.items()})
estimate=sp.run(['resize2fs','-P',str(image)],capture_output=True,text=True)
minimum=re.search(r'Estimated minimum size of the filesystem: (\d+)',estimate.stdout)
if minimum:
    summary['estimated_minimum_bytes']=int(minimum[1])*block
print('PIE_RESULT',json.dumps(summary))
for k,v in remaining.items():print('ABI_GAP',k, *sorted(v)[:20])
(out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
