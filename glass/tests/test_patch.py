import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import patch_tethering as p

class Refuses(unittest.TestCase):
    def test_unknown_binary_is_not_patched(self):
        for path in p.PATCHES:
            with self.assertRaises(SystemExit):
                p.patch_bytes(b"\0" * 0x10000, path)

if __name__ == "__main__":
    unittest.main()
