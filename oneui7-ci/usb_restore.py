"""Restore the exact A136B configfs init file used by Alpha2/Alpha64.
No changes to USB authorization or other init files. Offline staging only.
"""
import hashlib
import stat
from pathlib import Path

REFERENCE=Path(__file__).resolve().parent/'usb-reference/init.usb.configfs.rc'
REFERENCE_SHA='756882e61e7d1fe43386d935529be13d86761f7061ab5cc1d365b59836beb9c0'
COMPANION_SHA='91e79aab1c819397fc050c27b21853253c0e1711423760c9ee3f5af7ed10d59b'
TARGET='system/etc/init/hw/init.usb.configfs.rc'
COMPANION='system/etc/init/hw/init.usb.rc'

def sha(data): return hashlib.sha256(data).hexdigest()

def reference():
    data=REFERENCE.read_bytes()
    if sha(data)!=REFERENCE_SHA: raise RuntimeError('Alpha2 USB reference hash mismatch')
    return data

def regular(tree,rel):
    p=tree/rel
    if p.resolve()!=p or not stat.S_ISREG(p.lstat().st_mode) or p.stat().st_nlink!=1:
        raise RuntimeError('Unexpected USB config path: '+str(p))
    return p

def restore(tree):
    tree=Path(tree).resolve()
    data=reference(); p=regular(tree,TARGET); companion=regular(tree,COMPANION)
    old=p.read_bytes(); other=companion.read_bytes()
    p.write_bytes(data)
    if p.read_bytes()!=data or companion.read_bytes()!=other: raise RuntimeError('USB file verification failed')
    result={'path':TARGET,'before_sha256':sha(old),'after_sha256':sha(data),'before_bytes':len(old),'after_bytes':len(data),'companion_sha256':sha(other),'companion_matches_alpha2':sha(other)==COMPANION_SHA,'companion_changed':False,'runtime_test':'not performed'}
    print('Alpha2 USB restore:',result,flush=True)
    return result
