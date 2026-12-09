#!/usr/bin/env python3
"""Verify and reconstruct a new offline AP without touching the original."""
import argparse,hashlib,json,pathlib,shutil,subprocess,os,tarfile
P=pathlib.Path

def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def require(test,message):
    if not test:raise RuntimeError(message)
def main():
    p=argparse.ArgumentParser();p.add_argument('original',type=P);p.add_argument('--delta',type=P,default=P('A13-BPF-DIAGNOSTIC.xdelta'));p.add_argument('--report',type=P,default=P('repair-report.json'));p.add_argument('--xdelta',default='xdelta3');p.add_argument('--out',type=P,default=P('A136B_OneUI7_BPF_DIAGNOSTIC_AP.tar'));a=p.parse_args()
    original=a.original.resolve();out=a.out.resolve();delta=a.delta.resolve();r=json.loads(a.report.read_text());require(r.get('roundtrip_verified') and r.get('delta_verified'),'CI did not finish verification');require(original!=out and not out.exists(),'Choose a new output path');require(original.stat().st_size==r['source_bytes'] and sha(original)==r['source_sha256'],'Wrong original AP');require(delta.stat().st_size==r['delta_bytes'] and sha(delta)==r['delta_sha256'],'Wrong delta');require(shutil.disk_usage(out.parent).free>=r['target_bytes']+16*1024**2,'Not enough space for a second AP');partial=out.with_name(out.name+'.partial');require(not partial.exists(),'Partial output already exists');
    try:
        subprocess.run([a.xdelta,'-d','-s',str(original),str(delta),str(partial)],check=True)
        require(partial.stat().st_size==r['target_bytes'] and sha(partial)==r['target_sha256'],'Reconstructed AP checksum mismatch')
        with tarfile.open(partial,'r:') as t:require(t.getnames()==['boot.img','super.img','vbmeta.img','vbmeta_system.img'],'Unexpected TAR structure')
        os.replace(partial,out)
    except BaseException:partial.unlink(missing_ok=True);raise
    print('Offline AP SHA256 verified:',out)
    print('Original AP preserved. Device boot and trust not established.')
if __name__=='__main__':main()
