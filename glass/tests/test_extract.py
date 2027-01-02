import shutil, subprocess, sys, tempfile, unittest, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import extract_bpf

def ext4(root, image):
    with open(image, "wb") as f:
        f.truncate(24 * 1024 * 1024)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", str(root), str(image)], check=True)

@unittest.skipUnless(shutil.which("mke2fs") and shutil.which("debugfs"), "needs e2fsprogs")
class Extract(unittest.TestCase):
    def test_compressed_apex(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "p/bin").mkdir(parents=True); (d / "p/etc/bpf/mainline").mkdir(parents=True)
            (d / "p/bin/netbpfload").write_bytes(b"requires kernel 5.4")
            (d / "p/etc/bpf/mainline/a.o").write_bytes(b"obj")
            ext4(d / "p", d / "payload.img")
            with zipfile.ZipFile(d / "inner.apex", "w") as z:
                z.write(d / "payload.img", "apex_payload.img")
            (d / "s/system/apex").mkdir(parents=True)
            with zipfile.ZipFile(d / "s/system/apex/x.tethering_compressed.apex", "w") as z:
                z.write(d / "inner.apex", "original_apex")
            ext4(d / "s", d / "system.img")
            extract_bpf.main(d / "system.img", d / "out")
            self.assertEqual((d / "out/tethering/bin/netbpfload").read_bytes(), b"requires kernel 5.4")
            self.assertTrue((d / "out/tethering/etc/bpf/mainline/a.o").is_file())
            self.assertTrue((d / "out/report.txt").is_file())

if __name__ == "__main__":
    unittest.main()
