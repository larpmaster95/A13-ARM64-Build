#!/usr/bin/env python3
"""Static structural/ABI check only; not an authentication or boot test."""
from pathlib import Path
import argparse
import json
from stock_image import parse, ramdisk_files, recovery_arch, elf_arch, require, read_image

def check(path, reference, arch):
    meta,c = parse(read_image(path))
    stock = json.loads(reference.read_text())
    for key in ("kernel_addr","ramdisk_addr","tags_addr","dtb_addr","header_version","page_size","name","cmdline","second_size"):
        require(meta[key] == stock[key], f"{key}: expected {stock[key]!r}, got {meta[key]!r}")
    for key in ("kernel","dtb","dtbo"):
        require(meta["sha256"][key] == stock["sha256"][key], key+" changed")
    require("avb" in meta and meta["avb"]["flags"] == 0 and meta["avb"]["algorithm"] != 0,
            "Missing signed AVB envelope or unexpected flags")
    fs = dict(ramdisk_files(c["ramdisk"]))
    require(recovery_arch(fs) == arch, "Wrong recovery executable architecture")
    for key in ("system/bin/init","system/bin/adbd","system/bin/sh"):
        if key in fs and elf_arch(fs[key]):
            require(elf_arch(fs[key]) == arch, key+" is the wrong architecture")
    # Check whether the ramdisk contains TWRP resources; stock Android recovery must not pass.
    require(any("/twres/" in "/"+x or x.startswith("twres/") for x in fs), "No TWRP resources in ramdisk")
    meta.update({"requested_userspace":arch, "structural_check":"PASS",
                 "boot_or_signature_trust_verified":False})
    return meta

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image",type=Path)
    parser.add_argument("stock_json",type=Path)
    parser.add_argument("arch",choices=["arm","arm64"])
    args = parser.parse_args()
    try:
        print(json.dumps(check(args.image,args.stock_json,args.arch),indent=2))
    except (ValueError, OSError, KeyError, ImportError) as e:
        parser.exit(1,"ERROR: "+str(e)+"\n")
