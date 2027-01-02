#!/usr/bin/env python3
"""Patch the audited ColorOS tethering APEX so stock checks accept a 4.14 kernel, then re-sign it.
EXPERIMENTAL: relaxes two version checks per binary. It does not add kernel features."""
import argparse, hashlib, shutil, subprocess, sys, tempfile, zipfile
from pathlib import Path

NOP = bytes.fromhex("1f2003d5")
# path: (sha256 before, [(file offset, expected instruction, purpose)])
PATCHES = {
    "/bin/netbpfload": ("7426c8b81ea45f2e8d970862b94c9f052f703406b8f2d467540e7ba792dda5c2",
        [(0xdcf0, "69170054", "4.19 requirement"), (0xdd14, "e0160036", "5.4 requirement")]),
    "/lib64/libnetd_updatable.so": ("210eeed0818673063e17a9c55e0cf90cb8a75761989c172df90f02be4886f94a",
        [(0x4b88, "493e0054", "4.19 requirement"), (0x4bb0, "e9430054", "5.4 requirement")]),
}

def run(*args):
    return subprocess.run([str(a) for a in args], check=True, capture_output=True, text=True,
                          errors="replace", timeout=600).stdout

def patch_bytes(data, path):
    digest, edits = PATCHES[path]
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f"{path}: not the analyzed file, refusing to patch")
    out = bytearray(data)
    for offset, expected, _ in edits:
        if out[offset:offset + 4].hex() != expected:
            raise SystemExit(f"{path}: unexpected instruction at {offset:#x}")
        out[offset:offset + 4] = NOP
    return bytes(out)

def dump(image, path, out):
    run("debugfs", "-R", f"dump {path} {out}", image)
    return out.read_bytes()

def write_in_place(image, path, old, new, work):
    """Rewrite only the changed 4-byte words inside the ext4 payload."""
    block = int(next(l for l in run("dumpe2fs", "-h", image).splitlines()
                     if l.startswith("Block size:")).split()[-1])
    with open(image, "r+b") as f:
        for i in range(0, len(old), 4):
            if old[i:i + 4] == new[i:i + 4]:
                continue
            physical = int(run("debugfs", "-R", f"bmap {path} {i // block}", image).strip())
            f.seek(physical * block + i % block)
            if physical <= 0 or f.read(4) != old[i:i + 4]:
                raise SystemExit("Block mapping mismatch")
            f.seek(-4, 1)
            f.write(new[i:i + 4])
    if dump(image, path, work / "check") != new:
        raise SystemExit("Readback failed")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--capex", required=True, type=Path)
    ap.add_argument("--avbtool", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    avb = [sys.executable, a.avbtool.resolve()]
    with tempfile.TemporaryDirectory() as t:
        w = Path(t)
        with zipfile.ZipFile(a.capex) as z:
            (w / "orig.apex").write_bytes(z.read("original_apex"))
        with zipfile.ZipFile(w / "orig.apex") as z:
            entries = {n: z.read(n) for n in z.namelist() if not n.startswith("META-INF/")}
            stored = {i.filename for i in z.infolist() if i.compress_type == zipfile.ZIP_STORED}
        image = w / "apex_payload.img"
        image.write_bytes(entries["apex_payload.img"])
        info = run(*avb, "info_image", "--image", image)
        salt = next(l.split()[-1] for l in info.splitlines() if l.strip().startswith("Salt:"))
        run(*avb, "erase_footer", "--image", image)
        for path in PATCHES:
            old = dump(image, path, w / "before")
            write_in_place(image, path, old, patch_bytes(old, path), w)
        run("openssl", "genrsa", "-out", w / "avb.pem", "4096")
        run(*avb, "add_hashtree_footer", "--image", image, "--key", w / "avb.pem",
            "--algorithm", "SHA256_RSA4096", "--hash_algorithm", "sha256", "--salt", salt,
            "--do_not_generate_fec", "--prop", "apex.key:com.android.tethering")
        run(*avb, "verify_image", "--image", image, "--key", w / "avb.pem")
        run(*avb, "extract_public_key", "--key", w / "avb.pem", "--output", w / "pubkey")
        entries["apex_payload.img"] = image.read_bytes()
        entries["apex_pubkey"] = (w / "pubkey").read_bytes()
        with zipfile.ZipFile(w / "unsigned.apex", "w") as z:
            for name, data in entries.items():
                z.writestr(name, data, zipfile.ZIP_STORED if name in stored else zipfile.ZIP_DEFLATED)
        run("zipalign", "-f", "4096", w / "unsigned.apex", w / "aligned.apex")
        run("openssl", "req", "-x509", "-newkey", "rsa:4096", "-nodes", "-days", "10000",
            "-subj", "/CN=A13 local test", "-keyout", w / "c.pem", "-out", w / "c.crt")
        run("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", w / "c.pem", "-outform", "DER", "-out", w / "c.pk8")
        result = out / "com.google.android.tethering.apex"
        run("apksigner", "sign", "--min-sdk-version", "31", "--key", w / "c.pk8",
            "--cert", w / "c.crt", "--out", result, w / "aligned.apex")
        run("apksigner", "verify", "--min-sdk-version", "31", result)
        run("zipalign", "-c", "4096", result)
    digest = hashlib.sha256(result.read_bytes()).hexdigest()
    (out / "SHA256SUMS.txt").write_text(f"{digest}  {result.name}\n")
    print("Patched and verified:", result.name, digest)

if __name__ == "__main__":
    main()
