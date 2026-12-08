"""Join the numbered release assets and check each part and the final SHA256."""
import hashlib, pathlib, sys, re
p=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else '.').resolve()
name='A136B_OneUI7_ARM64_EXPERIMENTAL_AP.tar'
def parse(path):
    result=[]
    for line in path.read_text().splitlines():
        h,n=line.split(maxsplit=1); n=n.lstrip('*');
        if not re.fullmatch('[a-f0-9]{64}',h) or pathlib.Path(n).name!=n: raise ValueError('Invalid manifest entry')
        result.append((h,n))
    return result
parts=parse(p/'SHA256SUMS.parts'); final=parse(p/'SHA256SUMS')
if not parts or final!=[(final[0][0],name)]: raise ValueError('Invalid manifest')
if [n for h,n in parts]!=[f'{name}.part-{i:03}' for i in range(len(parts))]: raise ValueError('Missing/out-of-order parts')
out=p/name; tmp=p/(name+'.partial'); total=hashlib.sha256()
if out.exists() or tmp.exists(): raise FileExistsError('Remove or rename existing output first')
try:
    with tmp.open('xb') as w:
        for expected,n in parts:
            h=hashlib.sha256()
            with (p/n).open('rb') as f:
                while b:=f.read(8*1024*1024):h.update(b);total.update(b);w.write(b)
            if h.hexdigest()!=expected: raise ValueError('Part hash mismatch: '+n)
    if total.hexdigest()!=final[0][0]: raise ValueError('AP hash mismatch')
    tmp.rename(out); print('Verified AP:',out)
finally:
    if tmp.exists():tmp.unlink()
