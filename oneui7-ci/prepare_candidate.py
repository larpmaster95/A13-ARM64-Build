#!/usr/bin/env python3
"""Prepare exact A136B/One UI 7 inputs on Linux. No device writes."""
import argparse, contextlib, hashlib, json, os, pathlib, shutil, stat, subprocess, tempfile, zipfile
from alpha62_super import ROOT, NAMES, capacity, require, verify, aligned
from legacy_inventory import inventory, features
from verified_copy import verify_roundtrip
from manifest_rebuild import stage_with_manifest, rebuild_from_manifest
from device_identity import change_product_tree
from abi_integration import adapt as adapt_abi, check_services
from usb_restore import restore as restore_usb
from odm_patch import patch as patch_odm
from boot_image import parse_boot
P=pathlib.Path
E=json.loads((ROOT/'expected-stage.json').read_text())
BOOT=json.loads((ROOT/'boot-report.json').read_text())
REMOVE={
 'system': ['system/app/SmartSwitchStub','system/priv-app/OneDrive_Samsung_v3','system/priv-app/AREmoji','system/priv-app/Routines','system/priv-app/DressRoom','system/priv-app/PhotoEditor_Lite']+['system/app/SamsungTTSVoice_'+s for s in ['th_TH_f00','ru_RU_f00','it_IT_f00','hi_IN_f00','vi_VN_f00','pl_PL_f00','de_DE_f00']],
 'product':['app/Gmail2','app/Maps','app/YouTube','priv-app/Velvet','app/Chrome'], 'system_ext':[]}
from network_merge import apply_network, load_patch
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def run(*a):
 print('+', *a,flush=True);subprocess.run([str(x) for x in a],check=True)
def info(p):return {'bytes':p.stat().st_size,'sha256':sha(p)}
@contextlib.contextmanager
def mount(image,point,typ):
 point.mkdir();run('mount','-t',typ,'-o','loop,ro,nosuid,nodev,noexec'+(',noload' if typ=='ext4' else ''),image,point)
 try:yield point
 finally:run('umount',point)
def inside(root,name):
 p=root/name; require(p.resolve()==p.absolute(),'Symlink or escaping path: '+name);return p

def build(src,dst,n,base,work):
 with tempfile.TemporaryDirectory(dir=work,prefix=n+'-') as tmp:
  t=P(tmp); staging=t/'tree'; outmount=t/'outmount'
  with mount(src,t/'srcmount','erofs') as m:
   if n=='system': check_services(m)
   original=stage_with_manifest(m, staging, work/'metadata-reports'/f'{n}-copy.json')
  deleted=[]
  for rel in REMOVE[n]:
   p=inside(staging,rel)
   if p.is_dir():shutil.rmtree(p);deleted.append(rel)
   elif p.exists():raise RuntimeError('Unexpected removable file: '+rel)
  identity=None
  if n=='product':
   with mount(base/'vendor.img',t/'vendor','ext4') as vm:identity=change_product_tree(staging,vm)
  abi=adapt_abi(staging,n) if n in ('system','product') else None
  usb=restore_usb(staging) if n=='system' else None
  network=None
  if n=='system':network=apply_network(staging,t,work/'networking',original)
  expected=rebuild_from_manifest(staging,original,dst,report=work/'metadata-reports'/f'{n}-roundtrip.json')
 return {**info(dst),'removed':deleted,'identity':identity,'abi':abi,'usb':usb,'verified_entries':len(expected),'networking':network}

def main():
 p=argparse.ArgumentParser();p.add_argument('--inputs',type=P,required=True);p.add_argument('--out',type=P,required=True);a=p.parse_args();root=a.inputs.resolve();out=a.out.resolve();out.mkdir(exist_ok=False)
 load_patch()
 for n in NAMES:
  e=E['donor_images' if n in ('system','product','system_ext') else 'base_images'][n];verify(root/(n+'.img'),e['bytes'],e['sha256'])
 shutil.copyfile(root/'vendor.img',out/'vendor.img')
 odm_edit=patch_odm(root/'odm.img',out/'odm.img')
 run('e2fsck','-fn',out/'odm.img')
 boot=ROOT/'boot-v08-OFFLINE-NOT-FLASHABLE.bin';verify(boot,BOOT['bytes'],BOOT['sha256']);parse_boot(boot.read_bytes());shutil.copyfile(boot,out/'boot.img')
 parts={}
 for n in ('system','product','system_ext'):
  parts[n]=build(root/(n+'.img'),out/(n+'.img'),n,root,out)
 for n in ('vendor','odm'):parts[n]=info(out/(n+'.img'))
 cap=capacity({n:x['bytes'] for n,x in parts.items()})
 # Same size allocation as the reused signer, checked before starting it.
 signed={n:aligned(x['bytes']+x['bytes']//25+4*1024**2,4096) if n!='odm' else 4349952 for n,x in parts.items()}
 signed_cap=capacity(signed)
 report={'full_content_verified':True,'networking_overlay_applied':bool(parts['system']['networking']),'networking_runtime_validated':False,'storage_runtime_validated':False,'device_trust_validated':False,'odm_abi_edit':odm_edit,'partitions':parts,'boot':info(out/'boot.img'),'allocated_before_signing':cap,'estimated_signed_aligned_allocation':signed_cap}
 (out/'candidate-report.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
