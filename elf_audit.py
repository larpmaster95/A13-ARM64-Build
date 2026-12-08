"""Read-only ELF32 dependency/symbol audit. Does not modify ROM or device."""
import argparse, collections, hashlib, json, pathlib, struct, zipfile
P=pathlib.Path

def elf(b):
    if b[:6] != b'\x7fELF\x01\x01' or struct.unpack_from('<H',b,18)[0]!=40:
        raise ValueError('not little-endian ARM ELF32')
    off=struct.unpack_from('<I',b,32)[0]; es,n=struct.unpack_from('<HH',b,46)
    if es<40 or not n or off+es*n>len(b): raise ValueError('invalid section table')
    secs=[struct.unpack_from('<10I',b,off+i*es) for i in range(n)]
    def data(s):
        if s[4]+s[5]>len(b): raise ValueError('invalid section range')
        return b[s[4]:s[4]+s[5]]
    def string(t,i):
        if i>=len(t): raise ValueError('invalid string index')
        j=t.find(b'\0',i)
        return t[i:j if j>=0 else len(t)].decode('utf-8','replace')
    needed=[]; imports=set(); exports=set(); weak=set(); versioned=0
    for s in secs:
        if s[1]==6:
            strings=data(secs[s[6]])
            for tag,val in struct.iter_unpack('<II',data(s)):
                if tag==0: break
                if tag==1: needed.append(string(strings,val))
        if s[1]==11:
            strings=data(secs[s[6]])
            for name,value,size,info,other,ndx in struct.iter_unpack('<IIIBBH',data(s)):
                if not name: continue
                bind=info>>4; sym=string(strings,name)
                if ndx==0:
                    if bind==1: imports.add(sym)
                    if bind==2: weak.add(sym)
                elif bind in (1,2,10) and other&3 in (0,3): exports.add(sym)
        if s[1]==0x6fffffff: versioned=sum((v&0x7fff)>1 for (v,) in struct.iter_unpack('<H',data(s)))
    return {'needed':needed,'imports':imports,'exports':exports,'weak_imports':weak,'versioned_symbol_entries':versioned,'sha256':hashlib.sha256(b).hexdigest()}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--stock');a.add_argument('--dependencies');a.add_argument('--donor');a.add_argument('--runtime',default='runtime-libs');a.add_argument('--output',default='Alpha5-link-report.json');args=a.parse_args()
    def ask(v,label): return P((v or input(label+': ')).strip().strip('"'))
    stock=ask(args.stock,'Path to A13-DYK2-Alpha5-stock.zip');dep=ask(args.dependencies,'Path to Alpha5-vold-dependencies.zip');donor=ask(args.donor,'Path to A14-DXG1-flat-donor folder')
    mapping=json.loads(P(__file__).with_name('donor-map.json').read_text())
    objects={};missing={};origins={};pending=collections.deque(['vold'])
    with zipfile.ZipFile(stock) as sz,zipfile.ZipFile(dep) as dz:
        assert sz.testzip() is None and dz.testzip() is None, 'Corrupt input archive'
        report=json.loads(dz.read('Alpha5-dependency-report.json'))
        manifest=json.loads(sz.read('manifest.json'))
        for name,entry in manifest['files'].items():
            if hashlib.sha256(sz.read('system/'+name)).hexdigest()!=entry['sha256']: raise ValueError('Stock hash mismatch '+name)
        for name,entry in report['dependency_graph'].items():
            if 'sha256' in entry and hashlib.sha256(dz.read('system/lib/'+name)).hexdigest()!=entry['sha256']: raise ValueError('Dependency hash mismatch '+name)
        stocknames=set(dz.namelist())
        while pending:
            name=pending.popleft()
            if name in objects or name in missing: continue
            try:
                if name=='vold': b=sz.read('system/bin/vold');origin='stock'
                elif 'system/lib/'+name in stocknames: b=dz.read('system/lib/'+name);origin='stock'
                else:
                    ent=mapping.get(name,{})
                    if 'source' in ent:
                        p=donor/'system'/'flat'/ent['source']; b=p.read_bytes();origin='donor'
                    elif str(ent.get('symlink_target','')).startswith('/apex/com.android.runtime/'):
                        p=P(args.runtime)/name;b=p.read_bytes();origin='runtime-apex (user supplied)'
                    else: raise ValueError('No regular donor file; possible APEX or namespace dependency: '+str(ent))
                e=elf(b);objects[name]=e;origins[name]=origin;pending.extend(e['needed'])
            except (OSError,ValueError,KeyError,struct.error) as exc: missing[name]=str(exc)
    union=set().union(*(e['exports'] for e in objects.values()))
    details={}
    for name,e in objects.items():
        details[name]={'origin':origins[name],'sha256':e['sha256'],'needed':e['needed'],'strong_import_count':len(e['imports']),'export_count':len(e['exports']),'versioned_symbol_entries':e['versioned_symbol_entries'],'strong_imports_not_found_in_scanned_exports':sorted(e['imports']-union)}
    out={'status':'STATIC AUDIT ONLY - NOT FLASHABLE','objects_scanned':len(objects),'missing_objects':missing,'objects':details,'limitations':['Symbol name matching only; versions, namespaces, ABI semantics, SELinux and runtime behavior are not validated.','Unresolved names may be supplied by missing objects or runtime mechanisms.','No binaries were modified or executed.']}
    P(args.output).write_text(json.dumps(out,indent=2),encoding='utf-8')
    print('Scanned',len(objects),'objects;',len(missing),'missing. Report:',P(args.output).resolve())
if __name__=='__main__': main()
