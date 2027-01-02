#!/usr/bin/env python3
"""Prepare an offline ColorOS 16 USB compatibility intermediate.
Requires the owner's previously saved A13-working-usb.configfs.rc and
init.mt6833.usb.rc from the working Samsung installation.
No live device, root, partition flashing, signature or auth changes.
Output is not a boot-ready DSU. Modified image needs an accepted signing path.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

DONOR_HASH = "596a6e35820adf6fa36d80c2939ea0ae09593e53a88b7038ca257fd29bf0cba0"
USB_HASH = "87ffc530d89c587a8b3751e1ad66ec0bae365753421d4a0c72af20eab62b8d6b"
REF_HASH = "756882e61e7d1fe43386d935529be13d86761f7061ab5cc1d365b59836beb9c0"
VENDOR_USB_HASH = "d429849a149f984c1b23106f61abc3e5bb59b6012b91ed6ced8f260f2704554e"
TARGET = "/system/etc/init/hw/init.usb.configfs.rc"

def sha(data): return hashlib.sha256(data).hexdigest()

def file_sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda:f.read(2**20),b""): h.update(b)
    return h.hexdigest()

def require(ok, msg):
    if not ok: raise ValueError(msg)

def regular(path):
    require(not path.is_symlink() and stat.S_ISREG(path.stat().st_mode),
            "Only ordinary local files are accepted: "+str(path))

def run(args, timeout=180):
    r=subprocess.run([str(a) for a in args],capture_output=True,text=True,errors="replace",timeout=timeout)
    require(r.returncode==0, "Tool failed: "+str(args[0])+"\n"+r.stdout[-2000:]+"\n"+r.stderr[-2000:])
    return r.stdout

def dbg(image, command):
    return run(["debugfs","-R",command,image])

def dump(image, path, out):
    dbg(image,"dump "+path+" "+str(out))
    require(out.is_file(), "debugfs did not extract "+path)
    return out.read_bytes()

def filesystem(image):
    out=run(["dumpe2fs","-h",image])
    fields=dict(line.split(":",1) for line in out.splitlines() if ":" in line)
    features=fields.get("Filesystem features","").split()
    require("extent" in features and not set(features)&{"shared_blocks","needs_recovery","bigalloc","meta_bg"},
            "Unsupported shared, dirty, or nonstandard ext4 feature layout.")
    bs=int(fields["Block size"].strip())
    require(bs in {1024,2048,4096}, "Unsupported ext4 block size")
    return bs

def patch_same_inode(image, target, replacement, expected):
    """Strict in-place same-length edit on a private copy; no metadata edits."""
    bs=filesystem(image)
    with tempfile.TemporaryDirectory(prefix="glass-usb-") as d:
        p=Path(d)
        old=dump(image,target,p/"before")
        require(sha(old)==expected,"Target preimage mismatch")
        require(len(replacement)<=len(old),"Replacement cannot fit")
        next_bytes=replacement+b"\n"*(len(old)-len(replacement))
        info=dbg(image,"stat "+target)
        require("Type: regular" in info and re.search(r"Links:\s*1\b",info),"Unexpected target inode")
        m=re.search(r"Flags:\s*0x([0-9a-fA-F]+)",info)
        require(m is not None,"Unknown inode flags")
        flags=int(m.group(1),16)
        require(flags&0x80000 and not flags&(0x4|0x800|0x100000|0x10000000),
                "Target must be a regular non-verity extent file")
        blocks=[]
        for i in range((len(old)+bs-1)//bs):
            raw=dbg(image,f"bmap {target} {i}").strip()
            require(raw.isdecimal() and int(raw)>0,"Unmapped target block")
            blocks.append(int(raw))
        require(len(set(blocks))==len(blocks),"Overlapping target blocks")
        with image.open("r+b") as f:
            for i,block in enumerate(blocks):
                offset=block*bs
                before=old[i*bs:(i+1)*bs]
                after=next_bytes[i*bs:(i+1)*bs]
                require(offset+len(before)<=image.stat().st_size,"Block outside image")
                f.seek(offset);require(f.read(len(before))==before,"Block readback mismatch before write")
                f.seek(offset);f.write(after)
            f.flush();os.fsync(f.fileno())
        require(dump(image,target,p/"after")==next_bytes,"Independent readback failed")
        require(dbg(image,"stat "+target)==info,"Inode metadata changed")
    return {"target":target,"before_sha256":expected,"after_sha256":sha(next_bytes),
            "changed_bytes":sum(a!=b for a,b in zip(old,next_bytes)),"original_size":len(old),
            "replacement_size":len(replacement),"same_inode":True}

ABI_VALUES = {"ro.product.cpu.abilist":"arm64-v8a,armeabi-v7a,armeabi",
              "ro.product.cpu.abilist64":"arm64-v8a",
              "ro.product.cpu.abilist32":"armeabi-v7a,armeabi"}
ELF_TARGETS = {
    "/system/bin/app_process64":("afd7791f44887f79ea8f976c7e90065f1df9bd1416a0e12c67297ad0906bf05c",2,183),
    "/system/bin/app_process32":("1e4a473d0829ac110b4f2a6f173217c1c9657a7e1223a81f6e496f3401a582a8",1,40)}
ZYGOTE_INIT_HASH = "600553236e21eb61e68ab6e478d90ec1fac281df71562e3793e14b34f1509b52"

def abi_replacement(raw):
    """Only repair mixed-ABI declarations; preserve all unrelated properties."""
    text=raw.decode("utf-8",errors="strict")
    require("\x00" not in text,"Invalid property file")
    def key(row):
        t=row.strip()
        return t.split("=",1)[0].strip() if "=" in t and not t.startswith("#") else ""
    rows=text.splitlines()
    existing=[row for row in rows if key(row) and key(row) not in ABI_VALUES]
    kept=[row for row in rows if key(row) not in ABI_VALUES]
    while kept and not kept[-1].strip(): kept.pop()
    wanted=[f"{k}={v}" for k,v in ABI_VALUES.items()]
    def encode(): return ("\n".join(kept+wanted)+"\n").encode("utf-8")
    out=encode()
    if len(out)>len(raw):
        # Comments are not consumed by Android's property parser.
        kept=[row for row in kept if row.strip() and not row.lstrip().startswith("#")]
        out=encode()
    require(len(out)<=len(raw),"Mixed ABI properties do not fit existing inode")
    require([row for row in out.decode("utf-8").splitlines() if key(row) and key(row) not in ABI_VALUES]==existing,
            "Unexpected non-ABI property change")
    return out

def repair_mixed_abi(image):
    with tempfile.TemporaryDirectory(prefix="glass-abi-") as d:
        p=Path(d)
        for target,(digest,cls,machine) in ELF_TARGETS.items():
            data=dump(image,target,p/("app"+str(cls)))
            require(sha(data)==digest and data[:4]==b"\x7fELF" and data[4]==cls and data[5]==1 and int.from_bytes(data[18:20],"little")==machine,
                    "Unexpected app_process cohort")
        for cls,base,machine in ((1,"lib",40),(2,"lib64",183)):
            data=dump(image,"/system/"+base+"/libandroid_runtime.so",p/("runtime"+str(cls)))
            require(data[:4]==b"\x7fELF" and data[4]==cls and data[5]==1 and int.from_bytes(data[18:20],"little")==machine,
                    "Mixed Android runtime incomplete")
        rc=dump(image,"/system/etc/init/hw/init.zygote64_32.rc",p/"zygote")
        require(sha(rc)==ZYGOTE_INIT_HASH,"Mixed Zygote init does not match inspected donor")
        target="/system/build.prop"
        original=dump(image,target,p/"build.prop")
        require(b"ro.system.build.fingerprint=oplus/ossi/ossi:16/BP2A.250605.015/1765293415996:user/release-keys" in original,
                "Unexpected donor fingerprint")
        next_bytes=abi_replacement(original)
        return patch_same_inode(image,target,next_bytes,sha(original))

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--system",required=True,type=Path)
    ap.add_argument("--reference",required=True,type=Path)
    ap.add_argument("--vendor-usb",required=True,type=Path)
    ap.add_argument("--out",required=True,type=Path)
    a=ap.parse_args()
    for p in (a.system,a.reference,a.vendor_usb): regular(p)
    require(not a.out.exists() and not a.out.is_symlink(),"Choose a new output filename")
    require(a.out.resolve()!=a.system.resolve(),"Original must remain unchanged")
    require(file_sha(a.system)==DONOR_HASH,"Not the exact previously inspected ColorOS 16 donor")
    ref=a.reference.read_bytes()
    require(len(ref)==5674 and sha(ref)==REF_HASH,"Samsung configuration reference mismatch")
    require(file_sha(a.vendor_usb)==VENDOR_USB_HASH,"Samsung vendor USB script mismatch")
    # Keep Android 16 init.usb.rc and signed adbd APEX unchanged. The known
    # Samsung configfs script delegates MTP/PTP gadget setup to mt6833 vendor init.
    require(shutil.disk_usage(a.out.parent).free>a.system.stat().st_size+128*1024*1024,"Insufficient space for private image copy")
    intermediate=a.out.with_name(a.out.name+".partial")
    require(not intermediate.exists() and not intermediate.is_symlink(),"Remove or rename existing partial file")
    try:
        with a.system.open("rb") as src,intermediate.open("xb") as dst:
            shutil.copyfileobj(src,dst,16*1024*1024)
        run(["e2fsck","-fn",intermediate],timeout=900)
        result=patch_same_inode(intermediate,TARGET,ref,USB_HASH)
        result["mixed_abi"]=repair_mixed_abi(intermediate)
        run(["e2fsck","-fn",intermediate],timeout=900)
        require(file_sha(a.system)==DONOR_HASH,"Original image changed unexpectedly")
        result["output_sha256"]=file_sha(intermediate)
        result["status"]="USB compatibility intermediate; not boot validated"
        result["remaining"]=["matching Android 16 BPF/kernel support","SELinux vendor policy compile and runtime check","host must already use mixed Zygote; Zygote and SystemServer runtime","trusted image signing and DSU acceptance"]
        intermediate.rename(a.out)
        print(json.dumps(result,indent=2))
    except BaseException:
        intermediate.unlink(missing_ok=True)
        raise

if __name__=="__main__":
    main()
