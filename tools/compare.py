"""Compare ARM32 dynamic exports without loading or running target libraries."""
import csv, sys, subprocess, shutil
from pathlib import Path
from collections import defaultdict
if len(sys.argv)<2 or not shutil.which('readelf'):
    sys.exit('Usage: python3 compare.py system/lib [vendor/lib ...] > comparison.csv (requires GNU readelf)')
with Path(__file__).parent.parent.joinpath('reference/graphics.csv').open() as f:
    table=list(csv.reader(f))[1:]
want={lib for row in table for lib in row[3].split(' | ')}
exports=defaultdict(set)
for arg in sys.argv[1:]:
    folder=Path(arg)
    if not folder.is_dir(): sys.exit('Not a directory: '+arg)
    for p in folder.rglob('*.so'):
        if p.name not in want or not p.is_file() or p.is_symlink(): continue
        with p.open('rb') as f: hdr=f.read(20)
        if hdr[:6]!=b'\x7fELF\x01\x01' or hdr[18:20]!=b'\x28\x00': continue
        text=subprocess.check_output(['readelf','-W','--dyn-syms',str(p.resolve())],encoding='utf8',errors='replace')
        exports[p.name]
        for l in text.splitlines():
            a=l.split()
            if len(a)>=8 and a[4] in ('GLOBAL','WEAK') and a[5] in ('DEFAULT','PROTECTED') and a[6]!='UND':
                exports[p.name].add(a[7].split('@')[0])
out=csv.writer(sys.stdout,lineterminator='\n')
out.writerow(['Consumer','Symbol','Stock providers','Result','Matching providers'])
missing=set()
for n,s,d,libs in table:
    options=set(libs.split(' | '))
    found=sorted(x for x in options if x in exports and s in exports[x])
    status='name match' if found else 'provider absent' if not options.intersection(exports) else 'no name match'
    if not found:missing.add(s)
    out.writerow([n,s,libs,status,' | '.join(found)])
print(len(missing),'distinct names without matches in scanned providers',file=sys.stderr)
