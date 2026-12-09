#!/usr/bin/env python3
"""Windows-friendly, streaming merge of verified DSU partition replacements."""
import argparse,hashlib,json,pathlib,shutil,zipfile,os
P=pathlib.Path
NAMES=('system','product','system_ext','odm'); CHANGED=('system_ext','vendor'); BLOCK=8*1024**2

def require(v,msg):
    if not v:raise ValueError(msg)
def stream(src,dst=None):
    h=hashlib.sha256();n=0
    while b:=src.read(BLOCK):
        h.update(b);n+=len(b)
        if dst is not None:dst.write(b)
    return {'bytes':n,'sha256':h.hexdigest()}
def check(z,n,expected,dst=None):
    with z.open(n+'.img') as f:r=stream(f,dst)
    require(r['bytes']==expected['bytes'] and r['sha256']==expected['sha256'],'Image mismatch: '+n)
def merge(source,patch,output):
    require(source.is_file() and patch.is_file() and output not in (source,patch),'Invalid input or output')
    partial=output.with_suffix('.zip.partial');require(not output.exists() and not partial.exists(),'Output already exists')
    with zipfile.ZipFile(source) as base,zipfile.ZipFile(patch) as fix:
        require(len(base.namelist())==4 and set(base.namelist())=={n+'.img' for n in NAMES},'Expected original four-partition DSU ZIP')
        require(len(fix.namelist())==3 and set(fix.namelist())=={'manifest.json','system_ext.img','vendor.img'},'Unexpected patch archive contents')
        require(fix.getinfo('manifest.json').file_size<=65536,'Manifest too large');r=json.loads(fix.read('manifest.json'))
        require(r['kind']=='A13-DSU-SELINUX-DIAGNOSTIC-v1' and r['avb_flags']==0 and not r['enforcement_changes'],'Unexpected patch manifest')
        require(set(r['source'])==set(NAMES)|{'vendor'} and set(r['replacement'])==set(CHANGED),'Unexpected partition list')
        print('Checking source system_ext image...',flush=True);check(base,'system_ext',r['source']['system_ext'])
        total=sum((r['replacement'] if n in CHANGED else r['source'])[n]['bytes'] for n in (*NAMES,'vendor'))
        require(shutil.disk_usage(output.parent).free>=total+64*1024**2,'Not enough free space for a separate output ZIP (conservative bound)')
        try:
            with zipfile.ZipFile(partial,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=1,allowZip64=True) as z:
                for n in (*NAMES,'vendor'):
                    src=fix if n in CHANGED else base;e=(r['replacement'] if n in CHANGED else r['source'])[n];i=zipfile.ZipInfo(n+'.img');i.file_size=e['bytes'];i.compress_type=zipfile.ZIP_DEFLATED;i._compresslevel=1
                    print('Copying and verifying '+n+'...',flush=True)
                    with z.open(i,'w',force_zip64=i.file_size>=zipfile.ZIP64_LIMIT) as dest:check(src,n,e,dest)
            print('Final ZIP readback...',flush=True)
            with zipfile.ZipFile(partial) as z:
                for n in (*NAMES,'vendor'):check(z,n,(r['replacement'] if n in CHANGED else r['source'])[n])
            partial.rename(output)
        except BaseException:partial.unlink(missing_ok=True);raise
    print('Created '+str(output),flush=True)
    print('Experimental diagnostic: strict policy source audit did not pass; actual device trust and boot not tested.',flush=True)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=P,nargs='?');p.add_argument('patch',type=P,nargs='?');p.add_argument('--out',type=P);a=p.parse_args()
    s=(a.source or P(input('Drag original One UI 7 DSU ZIP here: ').strip().strip('"'))).resolve();f=(a.patch or P(input('Drag downloaded SELinux patch ZIP here: ').strip().strip('"'))).resolve();o=(a.out or s.with_name('A13_OneUI7_SELinux_Diagnostic_DSU.zip')).resolve();merge(s,f,o)
if __name__=='__main__':main()
