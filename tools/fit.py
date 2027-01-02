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
    def files(directory):
        for line in debug('ls -p '+directory).splitlines():
            a=line.split('/')
            if len(a)>=7 and a[5] not in ('.','..','') and re.fullmatch(r'[.a-zA-Z0-9_+-]+',a[5]):
                yield directory+'/'+a[5],a[2]
    def drop(directory):
        for item,mode in files(directory):
            if mode.startswith('04'):drop(item)
            elif mode.startswith(('10','12')): debug('rm '+item,True)
        debug('rmdir '+directory,True)
    def estimate():
        s=run('resize2fs','-P',p).stdout
        match=re.search(r'filesystem: (\d+)',s)
        return int(match[1])*block if match else None
    sb=run('dumpe2fs','-h',p).stdout
    block=int(re.search(r'Block size:\s+(\d+)',sb)[1])
    check()
    removed=[]
    for name in ['Eleven','Jelly','Recorder','Gallery2','AudioFX','Etar','Calendar','DeskClock','ExactCalculator']:
        if (estimate() or LIMIT+1) <= LIMIT: break
        for base in ['/app','/priv-app','/system/app','/system/priv-app']:
            folder=base+'/'+name
            if 'Type: directory' in debug('stat '+folder):
                drop(folder)
                removed.append(folder)
    print('TRIAL_REMOVED',removed,'minimum',estimate(),flush=True)
    check()
    r=run('resize2fs',p,str(LIMIT//block))
    print(r.stdout)
    if r.returncode:raise ValueError('resize failed')
    check()
    if p.stat().st_size!=LIMIT:raise ValueError('size mismatch')
    evidence=dict(bytes=LIMIT,omitted=removed,ext4_check='passed',boot_tested=False)
    (report/'fit.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print('FIT_RESULT',evidence)
