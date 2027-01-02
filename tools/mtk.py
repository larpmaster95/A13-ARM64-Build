"""A5500-F v0 boot container. Operates only on local files."""
import argparse, gzip, hashlib, struct
from pathlib import Path

STOCK = 'cd084135e6c5ba6c7a6c8f499fee1d3e2b5a8add0ddfce76a2a1325273294ac5'
PAGE = 2048
LIMIT = 16 * 1024**2
MAGIC = 0x58881688
ROOT = Path(__file__).resolve().parents[1]

def pad(data):
    return data + bytes(-len(data) % PAGE)

def header(label, data):
    return struct.pack('<II32s', MAGIC, len(data), label) + bytes(472)

def validate(data, label):
    if len(data) < 512 or struct.unpack_from('<II', data) != (MAGIC,len(data)-512) or data[8:40].rstrip(b'\0') != label:
        raise ValueError('Invalid MTK header for ' + repr(label))

def split(image):
    if image[:8]!=b'ANDROID!' or len(image)>LIMIT:
        raise ValueError('Not an A5500-F boot container')
    ks,ka,rs,ra,ss,sa,ta,page=struct.unpack_from('<8I', image,8)
    if (ka,ra,ta,page,ss)!=(0x10008000,0x11000000,0x10000100,PAGE,0):
        raise ValueError('Wrong boot geometry')
    off=PAGE+((ks+PAGE-1)//PAGE)*PAGE
    kernel=image[PAGE:PAGE+ks]
    root=image[off:off+rs]
    if (len(kernel),len(root))!=(ks,rs):
        raise ValueError('Truncated image')
    validate(kernel,b'KERNEL')
    validate(root,b'ROOTFS')
    return image[:PAGE],kernel,root[:512],root[512:]

def pack(template,kernel,mtk,rd):
    validate(kernel,b'KERNEL')
    if not gzip.decompress(rd).startswith((b'070701',b'070702')):
        raise ValueError('Expected gzip newc ramdisk')
    rh=bytearray(mtk)
    struct.pack_into('<I',rh,4,len(rd))
    root=bytes(rh)+rd
    validate(root,b'ROOTFS')
    h=bytearray(template)
    struct.pack_into('<I',h,8,len(kernel))
    struct.pack_into('<I',h,16,len(root))
    # Legacy boot ID as required by the Android boot image v0 format.
    digest=hashlib.sha1()
    for part in (kernel,root,b''):
        digest.update(part)
        digest.update(struct.pack('<I',len(part)))
    h[576:608]=digest.digest()+bytes(12)
    image=bytes(h)+pad(kernel)+pad(root)
    if len(image)>LIMIT:
        raise ValueError('Boot partition overflow')
    if split(image)[3]!=rd:
        raise ValueError('Ramdisk verification failed')
    return image

def stock(path):
    data=path.read_bytes()
    if hashlib.sha256(data).hexdigest()!=STOCK:
        raise ValueError('Expected unchanged 000_013_140526_ROW Wi-Fi boot image')
    parts=split(data)
    if pack(*parts)!=data:
        raise ValueError('Stock image did not round-trip')
    return parts

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('boot',type=Path)
    p.add_argument('--prepare',action='store_true')
    p.add_argument('--ramdisk',type=Path)
    p.add_argument('--output',type=Path)
    a=p.parse_args()
    h,k,m,r=stock(a.boot)
    print('Verified exact stock SHA-256 and byte-identical repack')
    if a.prepare:
        (ROOT/'local').mkdir(exist_ok=True)
        (ROOT/'local/kernel.mtk').write_bytes(k)
    if a.ramdisk and a.output:
        data=pack(h,k,m,a.ramdisk.read_bytes())
        with a.output.open('xb') as out:
            out.write(data)
        print('Experimental boot container',len(data),'bytes')
    elif a.ramdisk or a.output:
        p.error('Specify both --ramdisk and --output')
