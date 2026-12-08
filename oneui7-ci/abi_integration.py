"""Restore Alpha3 global ABI properties, preserving partition-specific hardware identity.
Only select mixed Zygote after checking its actual binaries and init service configuration.
"""
import hashlib, re, stat, struct, shlex, os
from collections import deque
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

def image_path(root, path):
    """Resolve device-absolute symlinks in the image, never on the runner."""
    root=Path(root).resolve()
    if not path.startswith('/system/bin/'):
        raise RuntimeError('Unsupported Zygote executable location: '+path)
    todo=deque(path.split('/')); done=[]; hops=0
    while todo:
        part=todo.popleft()
        if part in ('', '.'): continue
        if part=='..':
            if not done: raise RuntimeError('Zygote path escapes image root')
            done.pop(); continue
        p=root.joinpath(*done,part)
        if p.is_symlink():
            hops+=1
            if hops>40: raise RuntimeError('Zygote symlink loop')
            target=os.readlink(p)
            if target.startswith('/'): done=[]
            todo.extendleft(reversed(target.split('/')))
        else: done.append(part)
    if done[:2]!=['system','bin']:
        raise RuntimeError('Zygote executable resolved outside system/bin: '+path)
    return '/'.join(done)


def check_services(tree):
    tree=Path(tree).resolve()
    checked=[check_elf(tree,'system/bin/app_process64',2,183),check_elf(tree,'system/bin/app_process32',1,40)]
    declarations={}
    visited=set(); active=set()
    init_root=tree/'system/etc/init'

    def read_rc(device_path):
        if not device_path.startswith('/system/etc/init/') or '${' in device_path:
            raise RuntimeError('Unsupported Zygote init import: '+device_path)
        path=tree/device_path.lstrip('/')
        resolved=path.resolve()
        if not resolved.is_relative_to(init_root) or resolved!=path or not path.is_file():
            raise RuntimeError('Missing or unsafe Zygote init file: '+device_path)
        if path in active:
            raise RuntimeError('Cyclic Zygote init import: '+device_path)
        if path in visited:
            return
        active.add(path)
        content=path.read_text(encoding='utf-8-sig')
        print('Actual donor '+device_path+':\n'+content,flush=True)
        imports=[]
        for line in re.sub(r'\\\r?\n', ' ', content).splitlines():
            tokens=shlex.split(line,comments=True,posix=True)
            if not tokens: continue
            if tokens[0]=='import':
                if len(tokens)!=2: raise RuntimeError('Invalid init import: '+line)
                imports.append(tokens[1])
            elif len(tokens)>=2 and tokens[0]=='service' and tokens[1] in ('zygote','zygote_secondary'):
                if len(tokens)<3 or tokens[1] in declarations:
                    raise RuntimeError('Missing executable or duplicate Zygote service: '+device_path+': '+line)
                declarations[tokens[1]]=tokens[2:]
        for imported in imports:
            read_rc(imported)
        active.remove(path); visited.add(path)

    read_rc('/system/etc/init/hw/init.zygote64_32.rc')
    for service,cls,machine in [('zygote',2,183),('zygote_secondary',1,40)]:
        args=declarations.get(service)
        if not args: raise RuntimeError('Missing donor Zygote declaration: '+service)
        path=args[0]
        rel=image_path(tree,path)
        # Validate the actual executable, rather than requiring a particular spelling.
        info=check_elf(tree,rel,cls,machine)
        if not Path(rel).name.startswith('app_process'):
            raise RuntimeError('Unrecognized Zygote launcher: '+service+' '+path+' -> '+rel)
        info.update(service=service,declared_path=path)
        checked.append(info)
    print('Mixed Zygote executable checks:',checked,flush=True)
    return checked


def adapt(tree, partition):
    tree=Path(tree); rel='system/build.prop' if partition=='system' else 'etc/build.prop'
    checked=check_services(tree) if partition=='system' else []
    p=regular(tree,rel); old=p.read_bytes(); new=rewrite(old,TARGET);p.write_bytes(new)
    result={'path':rel,'before':{k:properties(old).get(k) for k in TARGET},'after':TARGET,'old_sha256':hashlib.sha256(old).hexdigest(),'sha256':hashlib.sha256(new).hexdigest(),'checked_elf':checked}
    print('ARM64 ABI integration:',partition,result,flush=True)
    return result
