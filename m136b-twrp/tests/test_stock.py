import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"tools"))
from stock_image import extract_stock, parse, read_image, ramdisk_files, recovery_arch
from check_image import check

class StockTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("M136B_STOCK"):
            raise unittest.SkipTest("Set M136B_STOCK to original ZIP for fixture tests")
        cls.path = Path(os.environ["M136B_STOCK"])
        cls.b = read_image(cls.path)

    def test_header(self):
        m,c = parse(self.b)
        self.assertEqual(m["header_version"], 2)
        self.assertEqual(m["recovery_dtbo_size"], 106638)
        self.assertEqual(m["dtb_size"], 142697)
        self.assertEqual(m["image_size"], 41943040)
        self.assertEqual(recovery_arch(dict(ramdisk_files(c["ramdisk"]))), "arm")

    def test_extraction_exact(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            result = extract_stock(self.path, p)
            self.assertEqual(result, json.loads((ROOT/"stock-audit.json").read_text()))
            _,c = parse(self.b)
            self.assertEqual((p/"kernel").read_bytes(), c["kernel"])
            self.assertEqual((p/"dtb"/"stock.dtb").read_bytes(), c["dtb"])
            self.assertEqual((p/"recovery_dtbo.img").read_bytes(), c["dtbo"])

    def test_bad_image(self):
        for data in (b"not an image", self.b[:100000], b"INVALID!"+self.b[8:]):
            with self.assertRaises(ValueError):
                parse(data)

    def test_stock_not_accepted_as_twrp(self):
        for arch in ("arm","arm64"):
            with self.assertRaises(ValueError):
                check(self.path, ROOT/"stock-audit.json", arch)

if __name__ == "__main__":
    unittest.main()
