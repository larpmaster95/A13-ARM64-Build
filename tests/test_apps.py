import subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import check_apps

class GooglePackages(unittest.TestCase):
    def test_inputs(self):
        projects=ElementTree.parse(ROOT/'manifests/opengapps.xml').findall('project')
        self.assertEqual({p.get('path') for p in projects},
            {'vendor/opengapps/'+p for p in ('build','sources/arm','sources/all')})
        text=(ROOT/'device.mk').read_text()
        self.assertIn('GAPPS_VARIANT := pico',text)
        self.assertIn('inherit-product, vendor/opengapps/build/opengapps-packages.mk',text)

    def test_missing_and_duplicate_store(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            d=root/'priv-app'
            d.mkdir()
            def fake(cmd,**kw):
                return subprocess.CompletedProcess(cmd,0,"package: name='%s'" % Path(cmd[-1]).stem)
            with patch('check_apps.subprocess.run',side_effect=fake):
                for name in ('com.google.android.gsf','com.google.android.gms'):
                    (d/(name+'.apk')).touch()
                with self.assertRaisesRegex(ValueError,'com.android.vending'):
                    check_apps.verify(root,'aapt')
                (d/'com.android.vending.apk').touch()
                self.assertEqual(len(check_apps.verify(root,'aapt')),3)
                (root/'app').mkdir()
                (root/'app/com.android.vending.apk').touch()
                with self.assertRaisesRegex(ValueError,'Duplicate'):
                    check_apps.verify(root,'aapt')

class Variants(unittest.TestCase):
    def test_dpi(self):
        from play_stage import select
        self.assertEqual(select(['nodpi/store.apk']),'nodpi/store.apk')
        candidates=['./160/core.apk','./240-320/core.apk','./480/core.apk']
        self.assertEqual(select(candidates),candidates[1])
        with self.assertRaises(ValueError):select(['other/a.apk','other/b.apk'])
