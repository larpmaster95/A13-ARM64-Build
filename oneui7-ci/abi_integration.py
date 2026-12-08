"""Restore Alpha3 global ABI properties, preserving partition-specific hardware identity.
Only select mixed Zygote after checking its actual binaries and init service configuration.
"""
import hashlib, re, stat, struct
from pathlib import Path

ABI = {'ro.product.cpu.abilist':'arm64-v8a,armeabi-v7a,armeabi',
       'ro.product.cpu.abilist64':'arm64-v8a',
       'ro.product.cpu.abilist32':'armeabi-v7a,armeabi'}
TARGET = {**ABI, 'ro.zygote':'zygote64_32'}

def properties(data):
    out={}
    for line in data.decode('utf-8').splitlines():
        line=line.strip()
        if not line or line.startswith('#') or '=' not in line: continue
        k,v=line.split('=',1);out[k.strip()]=v.strip()
    return out

def rewrite(data, values):
    text=data.decode('utf-8'); end='\r\n' if '\r\n' in text else '\n'
    lines=text.splitlines(); seen=set(); out=[]
    for line in lines:
        k=line.split('=',1)[0].strip() if '=' in line else None
        if k in values:
            if k in seen: continue
            out.append(k+'='+values[k]);seen.add(k)
        else:out.append(line)
    out.extend(k+'='+v for k,v in values.items() if k not in seen)
    result=(end.join(out)+end).encode()
    assert all(properties(result).get(k)==v for k,v in values.items())
    assert {k:v for k,v in properties(data).items() if k not in values}=={k:v for k,v in properties(result).items() if k not in values}
    return result

def regular(root, rel):
    root=Path(root).resolve(); p=root/rel
    if p.resolve()!=p or not stat.S_ISREG(p.lstat().st_mode) or p.stat().st_nlink!=1:
        raise RuntimeError('Unexpected ABI property path: '+str(p))
    return p

def check_elf(root,rel,cls,machine):
    root=Path(root).resolve(); p=root/rel
    if p.resolve()!=p or not p.is_file(): raise RuntimeError('Missing actual Zygote executable: '+str(p))
    with p.open('rb') as f: h=f.read(64)
    if len(h)<20 or h[:4]!=b'\x7fELF' or h[4]!=cls or h[5]!=1 or struct.unpack_from('<H',h,18)[0]!=machine:
        raise RuntimeError('Wrong Zygote architecture: '+str(p))
    return {'path':rel,'elf_class':cls*32,'machine':machine}

def adapt(tree, partition):
    tree=Path(tree); rel='system/build.prop' if partition=='system' else 'etc/build.prop'
    checked=[]
    if partition=='system':
        checked=[check_elf(tree,'system/bin/app_process64',2,183),check_elf(tree,'system/bin/app_process32',1,40)]
        rc=tree/'system/etc/init/hw/init.zygote64_32.rc'
        if not rc.is_file() or rc.is_symlink():raise RuntimeError('Missing mixed Zygote init configuration: '+str(rc))
        s=rc.read_text()
        for service, exe in [('zygote','app_process64'),('zygote_secondary','app_process32')]:
            if not re.search(r'^\s*service\s+'+service+r'\s+/system/bin/'+exe+r'(?:\s|$)',s,re.M):
                raise RuntimeError('Mixed Zygote service mismatch: '+service)
    p=regular(tree,rel); old=p.read_bytes(); new=rewrite(old,TARGET);p.write_bytes(new)
    result={'path':rel,'before':{k:properties(old).get(k) for k in TARGET},'after':TARGET,'old_sha256':hashlib.sha256(old).hexdigest(),'sha256':hashlib.sha256(new).hexdigest(),'checked_elf':checked}
    print('ARM64 ABI integration:',partition,result,flush=True)
    return result
