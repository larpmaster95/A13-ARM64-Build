"""Offline APK packaging checks. Only report metadata leaves the runner."""
import hashlib, io, os, re, subprocess, tarfile, zipfile
from pathlib import Path
from pico import EXPECTED
from check_apps import verify,verified_signer,EXPECTED_SIGNER

MODULES={
    'Core/gsfcore-all.tar.lz':('GoogleServicesFramework','com.google.android.gsf'),
    'Core/gmscore-arm.tar.lz':('PrebuiltGmsCore','com.google.android.gms'),
    'Core/vending-arm.tar.lz':('Phonesky','com.android.vending'),
}

APK_HASHES={
    'Phonesky':'39d7ace7118a2bd75216610d7a1806f68fa55bce92e503f17d30cc222c78df4d',
    'PrebuiltGmsCore':'bcfc3c72bf94f02eca86ab118b8cc1c6fa31c4b97ad8cf594b087e8a7deb40e9',
    'GoogleServicesFramework':'ca12b2320860e5dcda427b47c8edaeae8565b44a716e9299777f44a18077e2c8',
}

def select(names):
    if len(names)==1:return names[0]
    def dpis(name):
        return [int(d) for segment in name.split('/') if re.fullmatch(r'[0-9]+(?:-[0-9]+)*',segment)
                for d in segment.split('-') if 100<=int(d)<=1000]
    candidates=[n for n in names if dpis(n)]
    if not candidates:
        raise ValueError('Unrecognized variant layout '+repr(names))
    return min(candidates,key=lambda n:(min((abs(d-213),-d) for d in dpis(n)),n))

def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def extract(archive,root,mtg=None):
    if mtg is None:mtg=archive.with_name('mtg.zip')
    if digest(mtg)!='931498581745d664f76a39a7ec01396494f3e1000fbb57df2e2fb85485a93629':
        raise ValueError('Wrong MindTheGapps ARM Pie archive')
    if digest(archive)!=EXPECTED:raise ValueError('Open GApps archive digest mismatch')
    result={}
    with zipfile.ZipFile(archive) as z:
        for module,(name,package) in MODULES.items():
            path=root/'priv-app'/name/(name+'.apk')
            path.parent.mkdir(parents=True)
            if name=='Phonesky':
                with zipfile.ZipFile(mtg) as alternate:
                    candidates=[n for n in alternate.namelist() if n.lower().endswith('/phonesky.apk')]
                    if len(candidates)!=1:
                        raise ValueError([n for n in alternate.namelist() if n.endswith('.apk')])
                    member=candidates[0]
                    path.write_bytes(alternate.read(member))
            else:
                data=subprocess.run(['lzip','-dc'],input=z.read(module),capture_output=True,check=True).stdout
                with tarfile.open(fileobj=io.BytesIO(data)) as t:
                    names=[m.name for m in t if m.isfile() and m.name.endswith('.apk')]
                    member=select(names)
                    path.write_bytes(t.extractfile(member).read())
            badging=subprocess.check_output(['aapt','dump','badging',path],text=True,errors='replace')
            if not badging.startswith("package: name='"+package+"'"):
                raise ValueError('Unexpected package for '+name)
            sdk=re.search(r"^sdkVersion:'(\d+)'",badging,re.M)
            if sdk and int(sdk[1])>28:raise ValueError('Incompatible minSdk')
            if digest(path)!=APK_HASHES[name]:raise ValueError('APK changed: '+name)
            signer=verified_signer(path)
            if signer!=EXPECTED_SIGNER:raise ValueError('Unexpected signing certificate')
            result[name]=dict(package=package,variant=member,bytes=path.stat().st_size,
                sha256=digest(path),signer=signer,signature_verified_for_sdk28=True)
    verify(root,'aapt')
    return result

def stage(image,root,packages):
    def debug(cmd,write=False):
        return subprocess.run(['debugfs',*(['-w'] if write else []),'-R',cmd,image],
             stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,check=True).stdout
    if 'Type: directory' not in debug('stat /priv-app'):
        raise ValueError('Expected A-only system partition')
    for name,record in packages.items():
        directory='/priv-app/'+name
        apk=directory+'/'+name+'.apk'
        if 'Type:' in debug('stat '+directory):raise ValueError('Refusing duplicate '+name)
        debug('mkdir '+directory,True)
        debug('write '+str(root/apk[1:])+' '+apk,True)
        for dest,mode in [(directory,'040755'),(apk,'0100644')]:
            for key,value in [('uid','0'),('gid','0'),('mode',mode)]:
                debug('set_inode_field '+dest+' '+key+' '+value,True)
            debug('ea_set '+dest+' security.selinux u:object_r:system_file:s0',True)
            state=debug('stat '+dest)
            if 'security.selinux' not in state or not re.search(r'User:\s+0\s+Group:\s+0',state):
                raise ValueError('File metadata failed '+state)
        restored=root/(name+'-readback.apk')
        debug('dump '+apk+' '+str(restored))
        if digest(restored)!=record['sha256']:raise ValueError('Readback failed '+name)
        record['readback']=True
        print('APK_OK',record['package'],record['bytes'],flush=True)


if __name__=='__main__':
    import shutil, tempfile
    local=Path(__file__).resolve().parents[1]/'local'
    local.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        root=Path(work)
        apps=extract(Path(os.environ['A5500F_PICO_ZIP']),root,Path(os.environ['A5500F_MTG_ZIP']))
        for name in apps:
            shutil.copyfile(root/'priv-app'/name/(name+'.apk'),local/(name+'.apk'))
