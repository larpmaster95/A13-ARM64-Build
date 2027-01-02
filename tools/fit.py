"""Disposable ext4 size experiment only. Never changes the supplied image."""
import subprocess as sp, sys, re, json, shutil, tempfile, hashlib
from pathlib import Path
from check_system import LIMIT
img=Path(sys.argv[1])
report=Path(sys.argv[2])
def run(*cmd):
    return sp.run(cmd,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,errors='replace')
with tempfile.TemporaryDirectory() as td:
    p=Path(td)/'trial.img'
    shutil.copyfile(img,p)
    def debug(cmd,write=False):
        return run('debugfs',*(['-w'] if write else []),'-R',cmd,p).stdout
    def check():
        r=run('e2fsck','-fn',p)
        if r.returncode:
            raise ValueError(r.stdout[-800:])
    def estimate():
        s=run('resize2fs','-P',p).stdout
        match=re.search(r'filesystem: (\d+)',s)
        return int(match[1])*block if match else None
    sb=run('dumpe2fs','-h',p).stdout
    block=int(re.search(r'Block size:\s+(\d+)',sb)[1])
    check()
    # The estimate is conservative. Attempt the actual operation only on the
    # temporary duplicate. A failed or inconsistent copy is always discarded.
    print("Initial estimated minimum",estimate(),flush=True)
    r=run("resize2fs","-f",p,str(LIMIT//block))
    print(r.stdout,flush=True)
    evidence=dict(original_bytes=img.stat().st_size,target=LIMIT,boot_tested=False,omitted=[])
    if r.returncode:
        evidence["fit"]=False
        evidence["reason"]=r.stdout.strip()
    else:
        check()
        if p.stat().st_size!=LIMIT:raise ValueError("size mismatch")
        after=run("dumpe2fs","-h",p).stdout
        free=int(re.search(r"Free blocks:\s+(\d+)",after)[1])*block
        evidence.update(fit=True,free_bytes=free,ext4_check="passed")
    (report/'fit.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print('FIT_RESULT',evidence)
