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
    # Budget test only. Use inert, non-sparse data instead of republishing APKs.
    if evidence['fit'] and Path('play-budget.json').exists():
        def space():
            sb=run('dumpe2fs','-h',p).stdout
            return int(re.search(r'Free blocks:\s+(\d+)',sb)[1])*block
        def children(directory):
            for line in debug('ls -p '+directory).splitlines():
                a=line.split('/')
                if len(a)>=7 and a[5] not in ('.','..','') and re.fullmatch(r'[.a-zA-Z0-9_+-]+',a[5]):
                    yield directory+'/'+a[5],a[2]
        def drop(directory):
            for item,mode in children(directory):
                if mode.startswith('04'):drop(item)
                elif mode.startswith(('10','12')):debug('rm '+item,True)
            debug('rmdir '+directory,True)
        sizes=json.loads(Path('play-budget.json').read_text())
        if set(sizes)!={'GoogleServicesFramework','PrebuiltGmsCore','Phonesky'} or not all(0<n<200000000 for n in sizes.values()):
            raise ValueError('Invalid budget')
        reserve=16*1024**2
        target=sum(sizes.values())
        removed=[]
        for name in ['Eleven','Gallery2','Recorder','AudioFX','Etar','Calendar','DeskClock','ExactCalculator','Jelly','Email','Exchange2','Music','LiveWallpapers','WallpaperPicker']:
            if space()>=target+reserve:break
            for base in ['/app','/priv-app']:
                folder=base+'/'+name
                if 'Type: directory' in debug('stat '+folder):
                    drop(folder)
                    removed.append(folder)
        check()
        stats=dict(apk_budget_bytes=target,free_after_omissions=space(),omitted=removed,allocation_test=False)
        if space()>target+block*32:
            for name,n in sizes.items():
                data=Path(td)/name
                with data.open('wb') as f:
                    for _ in range(n//1048576): f.write(b'x'*1048576)
                    f.write(b'x'*(n%1048576))
                debug('write '+str(data)+' /'+name+'.budget',True)
                if 'Size: '+str(n) not in debug('stat /'+name+'.budget'):
                    raise ValueError('Cannot allocate '+name)
            check()
            stats.update(allocation_test=True,remaining_bytes=space())
        print('PLAY_FIT',stats)
        (report/'play-fit.json').write_text(json.dumps(stats,indent=2)+'\n')
