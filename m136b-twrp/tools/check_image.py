#!/usr/bin/env python3
"""Static structural/ABI check only; not an authentication or boot test."""
from pathlib import Path
import argparse
import json
from stock_image import parse, ramdisk_files, recovery_arch, elf_arch, require, read_image

def header_issues(meta, stock):
    """Check all independent header and payload requirements in one pass."""
    issues = []
    for key in ("kernel_addr","ramdisk_addr","tags_addr","dtb_addr","header_version","page_size","name","second_size"):
        if meta[key] != stock[key]:
            issues.append(f"{key}: expected {stock[key]!r}, got {meta[key]!r}")
    # Android's eng build appends exactly this marker. Keep every stock
    # token, in order, and accept no other added or replaced kernel arguments.
    expected = stock["cmdline"]
    if meta["cmdline"] not in (expected, expected + " buildvariant=eng"):
        issues.append(f"cmdline: expected stock or stock + ' buildvariant=eng', got {meta['cmdline']!r}")
    for key in ("kernel","dtb","dtbo"):
        if meta["sha256"][key] != stock["sha256"][key]:
            issues.append(key + " changed")
    if ("avb" not in meta or meta["avb"]["flags"] != 0
            or meta["avb"]["algorithm"] == 0):
        issues.append("Missing signed AVB envelope or unexpected flags")
    return issues

def check(path, reference, arch):
    meta,c = parse(read_image(path))
    stock = json.loads(reference.read_text())
    issues = header_issues(meta, stock)
    try:
        fs = dict(ramdisk_files(c["ramdisk"]))
        if recovery_arch(fs) != arch:
            issues.append("Wrong recovery executable architecture")
        for key in ("system/bin/init","system/bin/adbd","system/bin/sh"):
            if key in fs and elf_arch(fs[key]) and elf_arch(fs[key]) != arch:
                issues.append(key + " is the wrong architecture")
        if not any("/twres/" in "/"+x or x.startswith("twres/") for x in fs):
            issues.append("No TWRP resources in ramdisk")
    except (ValueError, OSError, KeyError, ImportError) as exc:
        issues.append("Ramdisk: " + str(exc))
    if issues:
        raise ValueError("Structural validation failed:\n  - " + "\n  - ".join(issues))
    meta.update({"requested_userspace":arch, "structural_check":"PASS",
                 "stock_cmdline_preserved":True,
                 "eng_buildvariant_suffix":meta["cmdline"] != stock["cmdline"],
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
