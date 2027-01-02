#!/usr/bin/env python3
"""Copy the BPF components out of an ext4 system image, without mounting or running it."""
import hashlib, re, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path

APEX_DIR = "/system/apex"
SYSTEM_FILES = [
    "/system/bin/bpfloader", "/system/bin/netbpfload",
    "/system/lib64/libbpf_android.so", "/system/lib64/liblibbpf_rs.dylib.so",
    "/system/etc/init/netbpfload.rc", "/system/etc/init/bpfloader.rc",
]
SYSTEM_DIRS = ["/system/etc/bpf"]
APEX_FILES = [
    "/bin/netbpfload", "/lib64/libnetd_updatable.so", "/lib64/libbpf.so",
    "/lib64/libcom.android.tethering.connectivity_native.so",
    "/lib64/libservice-connectivity.so", "/javalib/service-connectivity.jar",
    "/etc/netbpfload.rc", "/etc/netbpfload.33rc", "/etc/netbpfload.35rc",
]
APEX_DIRS = ["/etc/bpf"]

def debugfs(image, command):
    return subprocess.run(["debugfs", "-R", command, str(image)], capture_output=True,
                          text=True, errors="replace", timeout=180, check=True).stdout

def entry_type(image, path):
    m = re.search(r"Type:\s*(\w+)", debugfs(image, "stat " + path))
    return m.group(1) if m else None

def copy(image, path, out):
    kind = entry_type(image, path)
    dest = out / path.lstrip("/")
    if kind == "regular":
        dest.parent.mkdir(parents=True, exist_ok=True)
        debugfs(image, f"dump {path} {dest}")
    elif kind == "directory":
        for line in debugfs(image, "ls -p " + path).splitlines():
            f = line.split("/")
            if len(f) >= 7 and f[5] not in ("", ".", ".."):
                copy(image, path + "/" + f[5], out)

def payload_from(apex, work):
    """Handles both a plain APEX and a compressed one (which wraps original_apex)."""
    with zipfile.ZipFile(apex) as z:
        if "original_apex" in z.namelist():
            inner = work / "original.apex"
            with z.open("original_apex") as s, inner.open("wb") as d:
                shutil.copyfileobj(s, d)
            return payload_from(inner, work)
        payload = work / "payload.img"
        with z.open("apex_payload.img") as s, payload.open("wb") as d:
            shutil.copyfileobj(s, d)
        return payload

def main(image, out):
    image, out = Path(image).resolve(), Path(out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    for path in SYSTEM_FILES + SYSTEM_DIRS:
        copy(image, path, out / "system_image")
    names = [l.split("/")[5] for l in debugfs(image, "ls -p " + APEX_DIR).splitlines()
             if len(l.split("/")) >= 7]
    found = [n for n in names if "tethering" in n and n.endswith("apex")]
    if len(found) != 1:
        raise SystemExit(f"Expected one tethering APEX, found {found}")
    with tempfile.TemporaryDirectory() as t:
        work = Path(t)
        apex = out / "apex" / found[0]
        apex.parent.mkdir()
        debugfs(image, f"dump {APEX_DIR}/{found[0]} {apex}")
        payload = payload_from(apex, work)
        for path in APEX_FILES + APEX_DIRS:
            copy(payload, path, out / "tethering")
    if not (out / "tethering/bin/netbpfload").is_file():
        raise SystemExit("netbpfload was not extracted")
    report = []
    for f in sorted(p for p in out.rglob("*") if p.is_file()):
        report.append(f"== {f.relative_to(out)} {f.stat().st_size} "
                      f"{hashlib.sha256(f.read_bytes()).hexdigest()}")
        data = f.read_bytes()
        if data[:4] == b"\x7fELF":
            if f.suffix in (".o", ".bpf"):
                report.append(subprocess.run(["readelf", "-SW", "-sW", str(f)],
                              capture_output=True, text=True, errors="replace").stdout)
            else:
                words = re.findall(rb"[\x20-\x7e]{6,200}", data)
                report += [w.decode() for w in words
                           if re.search(rb"kernel|kver|uname|[45]\.\d+\+|unsupported", w, re.I)]
    (out / "report.txt").write_text("\n".join(report) + "\n")
    print(f"Extracted {sum(1 for p in out.rglob('*') if p.is_file())} files")

if __name__ == "__main__":
    main(*sys.argv[1:3])
