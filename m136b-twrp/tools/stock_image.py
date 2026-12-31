#!/usr/bin/env python3
"""Inspect a stock Android boot v2 image; never writes to a device."""
from __future__ import annotations
import gzip
import hashlib
import json
import struct
import sys
from pathlib import Path
import zipfile

PARTITION_LIMIT = 40 * 1024 * 1024
EXPECTED_MODEL = "SM-M136B"
EXPECTED_BUILD = "M136BXXSCDYG1"
EXPECTED_KERNEL_SHA = "a6be48400b67e36607b7079c762063daa5fc2e475d0f3e1156287ba28e00f1b5"
EXPECTED_DTB_SHA = "15bab80895c9c7b7ac119e822f4972a4375afdf170b3883b6b90f67db9e44468"
EXPECTED_DTBO_SHA = "88b7060639fb9c3903874c884fa56786fa7bdff2bb2e4ea5ea502b7920b391cf"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def align(n, p):
    return (n + p - 1) // p * p

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read_image(path: Path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if n.rsplit("/", 1)[-1] in ("recovery.img.lz4", "recovery.img")]
            require(len(names) == 1, f"Expected one stock recovery member, found {len(names)}")
            require(z.getinfo(names[0]).file_size <= PARTITION_LIMIT, "Oversize ZIP member")
            b = z.read(names[0])
    else:
        require(path.stat().st_size <= PARTITION_LIMIT, "Input larger than expected partition")
        b = path.read_bytes()
    if b[:4] == b"\x04\x22\x4d\x18":
        try:
            import lz4.frame
        except ImportError as e:
            raise ValueError("Install python3-lz4 (or pip install lz4) for Samsung LZ4 input") from e
        b = lz4.frame.decompress(b)
    require(len(b) <= PARTITION_LIMIT, "Image exceeds 40 MiB")
    return b

def parse(b):
    require(len(b) >= 2048 and b[:8] == b"ANDROID!", "Not an Android boot image")
    ks, ka, rs, ra, ss, sa, ta, p, ver, osv = struct.unpack_from("<10I", b, 8)
    require(p == 2048 and ver == 2, "Expected v2 header, 2048-byte page")
    dts, dto, hs, ds, da = struct.unpack_from("<IQIIQ", b, 1632)
    require(hs == 1660, "Unexpected header size")
    ko = p
    ro = ko + align(ks, p)
    so = ro + align(rs, p)
    calc_dto = so + align(ss, p)
    require((not dts and dto == 0) or dto == calc_dto, "Incorrect recovery DTBO offset")
    do = calc_dto + align(dts, p)
    require(ks > 0 and rs > 0 and ds > 0 and do + ds <= len(b), "Invalid section bounds")
    comp = {"kernel": b[ko:ko+ks], "ramdisk": b[ro:ro+rs], "dtbo": b[calc_dto:calc_dto+dts], "dtb": b[do:do+ds]}
    cmd = (b[64:576].split(b"\0")[0] + b[608:1632].split(b"\0")[0]).decode("ascii")
    meta = {
        "image_size": len(b), "image_sha256": sha(b), "header_version": ver, "header_size": hs,
        "page_size": p, "name": b[48:64].split(b"\0")[0].decode("ascii"), "cmdline": cmd,
        "kernel_addr": hex(ka), "ramdisk_addr": hex(ra), "tags_addr": hex(ta), "dtb_addr": hex(da),
        "kernel_size": ks, "ramdisk_size": rs, "second_size": ss, "recovery_dtbo_size": dts,
        "recovery_dtbo_offset": dto, "dtb_size": ds,
        "header_android_version": f"{osv>>25}.{(osv>>18)&127}.{(osv>>11)&127}",
        "header_security_patch": f"{2000+((osv>>4)&127):04d}-{osv&15:02d}",
        "sha256": {k: sha(v) for k,v in comp.items()},
    }
    if b[-64:-60] == b"AVBf":
        _, major, minor, orig, vo, vs = struct.unpack_from(">4sIIQQQ", b, len(b)-64)
        require(orig <= vo and vo + vs <= len(b)-64 and vs >= 256 and orig >= do + ds, "Bad AVB footer")
        v = b[vo:vo+vs]
        require(v[:4] == b"AVB0", "Bad vbmeta header")
        meta["avb"] = {"footer_version": f"{major}.{minor}", "original_size": orig,
                       "algorithm": struct.unpack_from(">I", v, 28)[0],
                       "flags": struct.unpack_from(">I", v, 120)[0],
                       "rollback_index": struct.unpack_from(">Q", v, 112)[0],
                       "rollback_index_location": struct.unpack_from(">I", v, 124)[0]}
    return meta, comp

def ramdisk_files(r):
    if r[:2] == b"\x1f\x8b":
        r = gzip.decompress(r)
    elif r[:4] == b"\x04\x22\x4d\x18":
        import lz4.frame
        r = lz4.frame.decompress(r)
    require(r[:6] in (b"070701", b"070702"), "Expected gzip/newc or LZ4/newc ramdisk")
    pos = 0
    while pos + 110 <= len(r):
        require(r[pos:pos+6] in (b"070701", b"070702"), "Invalid cpio record")
        fields = [int(r[pos+6+8*i:pos+14+8*i], 16) for i in range(13)]
        size, namesize = fields[6], fields[11]
        require(namesize > 0, "Invalid cpio name length")
        name = r[pos+110:pos+110+namesize-1].decode("utf-8")
        off = align(pos + 110 + namesize, 4)
        require(off+size <= len(r), "Invalid cpio file bounds")
        if name == "TRAILER!!!":
            return
        yield name.removeprefix("./"), r[off:off+size]
        pos = align(off+size, 4)
    raise ValueError("Missing cpio trailer")

def elf_arch(data):
    if data[:4] != b"\x7fELF" or len(data) < 20 or data[5] != 1:
        return None
    return { (1, 40): "arm", (2, 183): "arm64" }.get((data[4], struct.unpack_from("<H", data, 18)[0]))

def recovery_arch(files):
    for key in ("system/bin/recovery", "sbin/recovery", "recovery"):
        if key in files and elf_arch(files[key]):
            return elf_arch(files[key])
    raise ValueError("No recovery ELF found")

def extract_stock(path: Path, destination: Path):
    meta, c = parse(read_image(path))
    f = dict(ramdisk_files(c["ramdisk"]))
    prop = dict(line.split("=",1) for line in f["prop.default"].decode().splitlines() if "=" in line and not line.startswith("#"))
    require(prop.get("ro.product.system.model") == EXPECTED_MODEL, "Wrong model")
    require(prop.get("ro.build.version.incremental") == EXPECTED_BUILD, "Different stock build; review before reusing this R1 tree")
    require(sha(c["kernel"]) == EXPECTED_KERNEL_SHA and sha(c["dtb"]) == EXPECTED_DTB_SHA, "Unexpected kernel/DTB")
    require(meta["image_size"] == PARTITION_LIMIT and meta["avb"]["flags"] == 0, "Unexpected stock envelope")
    require(meta["recovery_dtbo_size"] == 106638 and sha(c["dtbo"]) == EXPECTED_DTBO_SHA, "Wrong recovery DTBO")
    kernel = gzip.decompress(c["kernel"])
    require(kernel[56:60] == b"ARM\x64", "Expected AArch64 kernel")
    config_start = kernel.index(b"IKCFG_ST") + 8
    config_end = kernel.index(b"IKCFG_ED", config_start)
    config = gzip.decompress(kernel[config_start:config_end]).decode()
    require("CONFIG_ARM64=y\n" in config and "CONFIG_COMPAT=y\n" in config, "Kernel lacks required ABI support")
    require(recovery_arch(f) == "arm", "Unexpected stock recovery ABI")
    destination.mkdir(parents=True, exist_ok=True)
    (destination/"dtb").mkdir(exist_ok=True)
    (destination/"kernel").write_bytes(c["kernel"])
    (destination/"dtb"/"stock.dtb").write_bytes(c["dtb"])
    (destination/"recovery_dtbo.img").write_bytes(c["dtbo"])
    meta.update({"model": EXPECTED_MODEL, "firmware": EXPECTED_BUILD, "stock_device": prop["ro.product.system.device"],
                 "kernel_arch": "arm64", "stock_recovery_arch": "arm", "compat": True,
                 "vendor_sdk": prop["ro.product.vndk.version"], "stock_platform": prop["ro.vendor.mediatek.platform"]})
    (destination/"stock.json").write_text(json.dumps(meta, indent=2)+"\n")
    return meta

if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("Usage: stock_image.py STOCK.zip PREBUILT_DIR")
        print(json.dumps(extract_stock(Path(sys.argv[1]), Path(sys.argv[2])), indent=2))
    except (ValueError, OSError, KeyError, ImportError) as e:
        sys.exit("ERROR: "+str(e))
