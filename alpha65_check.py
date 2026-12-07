#!/usr/bin/env python3
"""Read-only structural checks for the supplied boot pair."""
import argparse, gzip, hashlib, struct, pathlib, json
ROOT=pathlib.Path(__file__).resolve().parent
ORIG='f97ecf44413374ec36539912fd5a598dc7f5f6aafd65bdbebee85ed846a88976'
PATCH='e5c2d8ded3f935e6de95a5f070e72fc9d61d634c5eefc95d150dc1236f2a8a35'
def req(v,m):
    if not v: raise ValueError(m)
def sha(x):return hashlib.sha256(x).hexdigest()
def unpack(x):
    req(x[:8]==b'ANDROID!' and len(x)==17477632,'Unexpected boot image')
    k,ka,r,ra,s,sa,t,p,v,o=struct.unpack_from('<10I',x,8)
    req(p==2048 and v==2 and s==0,'Unexpected boot layout')
    align=lambda n:(n+p-1)//p*p
    ro=p+align(k); end=ro+align(r)
    recsz, recoff, hs=struct.unpack_from('<IQI',x,1632)
    dsz,da=struct.unpack_from('<IQ',x,1648)
    req(recsz==0 and end+dsz<=len(x),'Unexpected recovery DTBO or DTB bounds')
    return gzip.decompress(x[p:p+k]),gzip.decompress(x[ro:ro+r]),x[end:end+dsz],(ka,ra,sa,t,p,v,o,da)
def cpio(x):
    out={};pos=0
    while pos+110<=len(x):
        req(x[pos:pos+6] in (b'070701',b'070702'),'Bad cpio header')
        vals=[int(x[pos+6+8*i:pos+14+8*i],16) for i in range(13)];sz,ns=vals[6],vals[11]
        req(ns>0 and pos+110+ns<=len(x),'Bad cpio name');name=x[pos+110:pos+110+ns-1].decode();start=(pos+110+ns+3)&~3;end=start+sz
        req(end<=len(x),'Bad cpio file bounds');pos=(end+3)&~3
        if name=='TRAILER!!!':return out
        req(name not in out,'Duplicate cpio entry');out[name]=x[start:end]
    raise ValueError('No cpio trailer')
def inspect_pair(a,b):
    req(sha(a)==ORIG and sha(b)==PATCH,'Boot source hashes differ')
    ak,ar,ad,ah=unpack(a);bk,br,bd,bh=unpack(b)
    req(ad==bd and ah==bh,'DTB or boot addresses changed');req(len(ak)==len(bk),'Kernel size changed')
    x,y=cpio(ar),cpio(br)
    for n in ('fstab.emmc','fstab.mt6833'):req(x[n]==y[n],'Fstab changed: '+n)
    req(all(x[n]==y.get(n) for n in x if n!='init'),'Original ramdisk entry changed outside init')
    cfg=y['.backup/.magisk'].decode().splitlines();req('KEEPVERITY=true' in cfg and 'KEEPFORCEENCRYPT=true' in cfg,'Magisk preservation options not set')
    req(x['init']!=y['init'] and 'overlay.d/sbin/magisk.xz' in y,'Magisk init/payload missing')
    return {'original_boot_sha256':sha(a),'patched_boot_sha256':sha(b),'kernel_bytes_changed':sum(u!=v for u,v in zip(ak,bk)),'dtb_unchanged':True,'fstab_unchanged':True,'magisk_keepverity':True,'magisk_keepforceencrypt':True,'boot_runtime_validated':False}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--self-test',action='store_true');p.add_argument('--original',type=pathlib.Path);a=p.parse_args();b=(ROOT/'alpha65-inputs/magisk-boot.img').read_bytes();req(sha(b)==PATCH,'Patched boot hash mismatch');unpack(b)
    if a.original:print(json.dumps(inspect_pair(a.original.read_bytes(),b),indent=2))
    else:print('Pinned Magisk boot header and hash passed.')
