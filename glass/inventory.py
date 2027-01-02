#!/usr/bin/env python3
"""Read-only Galaxy A13 compatibility inventory. Outputs metadata only."""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import zipfile

IMAGE = pathlib.Path(sys.argv[1]).resolve()
def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(2**20), b""):
            h.update(block)
    return h.hexdigest()

def debug(image, command):
    result = subprocess.run(["debugfs", "-R", command, str(image)],
                            capture_output=True, text=True, errors="replace", timeout=90)
    return result.stdout

def listing(image, path):
    entries = []
    for line in debug(image, "ls -p " + path).splitlines():
        fields = line.split("/")
        if len(fields) >= 7 and fields[5] not in ("", ".", ".."):
            entries.append({"name": fields[5], "mode": fields[2], "size": fields[6]})
    return entries

def dump(image, path, destination):
    destination.unlink(missing_ok=True)
    debug(image, "dump " + path + " " + str(destination))
    return destination.is_file() and destination.stat().st_size > 0

def summarize_binary(path):
    r = subprocess.run(["readelf","-h","-d",str(path)],capture_output=True,text=True,errors="replace",timeout=45)
    return [line.strip() for line in r.stdout.splitlines()
            if re.search(r"Class:|Machine:|NEEDED|SONAME", line)]

def record(image, path, temporary, inspect_text=False):
    dest = temporary / "file"
    if not dump(image,path,dest): return {"path": path, "present": False}
    result = {"path":path,"present":True,"bytes":dest.stat().st_size,"sha256":sha(dest)}
    with dest.open("rb") as f: magic=f.read(4)
    if magic==b"\x7fELF": result["elf"]=summarize_binary(dest)
    if inspect_text:
        data=dest.read_text(errors="replace")
        result["counts"]={ "usb_gadget_bind":len(re.findall(r"(?m)^\s*write\s+\S*/UDC\s+[^\n]+",data)),
                           "configfs":len(re.findall(r"configfs",data)),
                           "adb_service_start":len(re.findall(r"(?m)^\s*start\s+adbd\s*$",data)),
                           "bpf_loader_reference":len(re.findall(r"bpfloader|netbpfload",data)),
                           "genfscon":len(re.findall(r"\(genfscon\s",data)),
                           "permissive_declarations":len(re.findall(r"\(typepermissive\s",data))}
    return result

def unpack_member(zip_path, name, out):
    with zipfile.ZipFile(zip_path) as z:
        if name not in z.namelist(): return False
        with z.open(name) as src, out.open("wb") as dst:
            while block:=src.read(2**20):
                dst.write(block)
    return True

def main():
    report={"image_bytes":IMAGE.stat().st_size,"image_sha256":sha(IMAGE),"targets":[],"apex":[]}
    with tempfile.TemporaryDirectory(prefix="a13glass-") as name:
        t=pathlib.Path(name)
        paths=[
            "/system/bin/bpfloader","/system/bin/netbpfload","/system/lib64/libbpf_android.so",
            "/system/lib/libbpf_android.so","/system/etc/init/netbpfload.rc",
            "/system/etc/init/hw/init.usb.configfs.rc","/system/etc/init/hw/init.usb.rc",
            "/system/etc/init/hw/init.zygote64_32.rc","/system/etc/init/hw/init.zygote64.rc",
            "/system/bin/app_process64","/system/bin/app_process32",
            "/system/etc/selinux/plat_sepolicy.cil","/system/etc/selinux/mapping/31.0.cil",
            "/system/system_ext/etc/selinux/system_ext_sepolicy.cil",
            "/system/product/etc/selinux/product_sepolicy.cil",
            "/system/apex/com.android.tethering.apex","/system/apex/com.android.vndk.v31.apex"]
        for path in paths: report["targets"].append(record(IMAGE,path,t,path.endswith((".rc",".cil"))))
        report["mapping_files"]=listing(IMAGE,"/system/etc/selinux/mapping")
        report["init_usb_files"]=[e for e in listing(IMAGE,"/system/etc/init/hw") if "usb" in e["name"]]
        for entry in listing(IMAGE,"/system/apex"):
            n=entry["name"]
            if not re.search(r"(tethering|adbd|vndk.v31)",n): continue
            src=t/"outer.zip"; original=t/"original.apex"; payload=t/"payload.img"
            item=record(IMAGE,"/system/apex/"+n,t)
            if not dump(IMAGE,"/system/apex/"+n,src):
                report["apex"].append(item); continue
            try:
                original.unlink(missing_ok=True); payload.unlink(missing_ok=True)
                if unpack_member(src,"original_apex",original): src_apex=original
                else: src_apex=src
                with zipfile.ZipFile(src_apex) as z:
                    item["container_members"]=[i.filename for i in z.infolist()]
                if unpack_member(src_apex,"apex_payload.img",payload):
                    item["payload_sha256"]=sha(payload)
                    item["payload_entries"]={}
                    for d in ("/","/bin","/etc","/etc/bpf","/lib","/lib64","/etc/init"):
                        item["payload_entries"][d]=listing(payload,d)
                    if "tethering" in n:
                        item["bpf_components"]=[]
                        for d in ("/bin","/lib64","/lib","/etc/bpf"):
                            for e in listing(payload,d):
                                if re.search(r"bpf|netd|clat|tether",e["name"],re.I):
                                    item["bpf_components"].append(record(payload,d+"/"+e["name"],t))
            except (OSError,zipfile.BadZipFile,subprocess.TimeoutExpired) as exc:
                item["error"]=type(exc).__name__
            report["apex"].append(item)
    print(json.dumps(report,indent=2,sort_keys=True))

if __name__=="__main__":
    main()
