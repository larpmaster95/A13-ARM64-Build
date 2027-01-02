"""Offline APK packaging checks. Only report metadata leaves the runner."""
import hashlib, io, os, re, subprocess, tarfile, zipfile
from pathlib import Path
from pico import EXPECTED
from check_apps import verify

MODULES={
    'Core/gsfcore-all.tar.lz':('GoogleServicesFramework','com.google.android.gsf'),
    'Core/gmscore-arm.tar.lz':('PrebuiltGmsCore','com.google.android.gms'),
    'Core/vending-arm.tar.lz':('Phonesky','com.android.vending'),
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

def extract(archive,root):
    if digest(archive)!=EXPECTED:raise ValueError('Open GApps archive digest mismatch')
    result={}
    with zipfile.ZipFile(archive) as z:
        for module,(name,package) in MODULES.items():
            path=root/'priv-app'/name/(name+'.apk')
            path.parent.mkdir(parents=True)
            if name=='Phonesky':
                with zipfile.ZipFile(archive.with_name('mtg.zip')) as alternate:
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
            cert=subprocess.check_output(['apksigner','verify','--min-sdk-version','28',
                    '--max-sdk-version','28','--print-certs',path],text=True)
            signer=re.search(r'certificate SHA-256 digest: ([0-9a-fA-F]{64})',cert)
            if not signer:raise ValueError('Missing signer information')
            print('APK_SIGNATURE',package,signer[1],path.stat().st_size,flush=True)
            if result and result['GoogleServicesFramework']['signer']!=signer[1]:
                raise ValueError('Mismatched APK signing certificate')
            result[name]=dict(package=package,variant=member,bytes=path.stat().st_size,
                sha256=digest(path),signer=signer[1],signature_verified_for_sdk28=True)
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
