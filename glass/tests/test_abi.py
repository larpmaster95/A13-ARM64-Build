import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import usb_compat as u

PAD = b"# filler comment so the ABI lines fit the original size\n" * 4

class AbiReplacement(unittest.TestCase):
    def test_sets_mixed_abi_and_keeps_other_properties(self):
        raw = PAD + b"ro.a=1\nro.product.cpu.abilist=arm64-v8a\nro.product.cpu.abilist32=\nro.b=x=y\n"
        out = u.abi_replacement(raw)
        self.assertLessEqual(len(out), len(raw))
        rows = out.decode().splitlines()
        for key, value in u.ABI_VALUES.items():
            self.assertEqual(rows.count(f"{key}={value}"), 1)
        self.assertIn("ro.a=1", rows)
        self.assertIn("ro.b=x=y", rows)

    def test_rejects_file_with_no_room(self):
        with self.assertRaises(ValueError):
            u.abi_replacement(b"ro.a=1\n")

    def test_rejects_binary(self):
        with self.assertRaises(ValueError):
            u.abi_replacement(PAD + b"\x00")

if __name__ == "__main__":
    unittest.main()
