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

class FitFlow(unittest.TestCase):
    def test_space_before_staging(self):
        import runpy, json
        from check_system import LIMIT
        with tempfile.TemporaryDirectory() as td:
            work=Path(td)
            original=work/'original'
            original.write_bytes(b'test')
            dropped=[]
            def host(cmd,**kw):
                result=''
                if cmd[0]=='dumpe2fs':
                    result='Block size: 4096\nFree blocks: %d\n' % (55000 if dropped else 40000)
                elif cmd[0]=='resize2fs' and '-f' in cmd:
                    with open(cmd[2],'r+b') as f:f.truncate(LIMIT)
                elif cmd[0]=='debugfs':
                    if cmd[-2]=='stat /priv-app/Eleven':result='Type: directory'
                    if cmd[-2].startswith('rmdir '):dropped.append(cmd[-2])
                return subprocess.CompletedProcess(cmd,0,result)
            with patch.object(sys,'argv',['fit.py',str(original),td,'fake.zip']), patch('subprocess.run',side_effect=host), patch('play_stage.extract',return_value={'stub':{'bytes':190000000}}), patch('play_stage.stage') as stage:
                runpy.run_path(str(ROOT/'tools/fit.py'))
                stage.assert_called_once()
            self.assertEqual(json.loads((work/'play-fit.json').read_text())['omitted'],['/priv-app/Eleven'])
            self.assertEqual(original.read_bytes(),b'test')

class SignatureCheck(unittest.TestCase):
    def test_signers(self):
        files={'gsf':'gsf.apk','gms':'gms.apk','store':'store.apk'}
        with patch('check_apps.verified_signer',side_effect=['a','a','b']):
            with self.assertRaisesRegex(ValueError,'certificates differ'):
                check_apps.check_signatures(ROOT,files)
        with patch('check_apps.verified_signer',return_value='a'):
            with self.assertRaisesRegex(ValueError,'Unexpected signer'):
                check_apps.check_signatures(ROOT,files)
        with patch('check_apps.verified_signer',return_value=check_apps.EXPECTED_SIGNER):
            self.assertEqual(check_apps.check_signatures(ROOT,files),check_apps.EXPECTED_SIGNER)
        with patch('check_apps.subprocess.check_output',side_effect=subprocess.CalledProcessError(1,['apksigner'])):
            with self.assertRaises(subprocess.CalledProcessError):
                check_apps.verified_signer('broken.apk')

    def test_distinguishes_source_stamp_from_package_signer(self):
        a='Signer #1 certificate SHA-256 digest: '+'a'*64+'\n'
        b='Source Stamp Signer certificate SHA-256 digest: '+'b'*64+'\n'
        with patch('check_apps.subprocess.check_output',return_value=a+b):
            self.assertEqual(check_apps.verified_signer('sample.apk'),'a'*64)
        for output in (b,a+a.replace('#1','#2')):
            with patch('check_apps.subprocess.check_output',return_value=output):
                with self.assertRaises(ValueError):
                    check_apps.verified_signer('sample.apk')

    def test_sdk_signer_ranges(self):
        a='Signer (minSdkVersion=24, maxSdkVersion=32) certificate SHA-256 digest: '+'a'*64+'\n'
        b='Signer (minSdkVersion=33, maxSdkVersion=35) certificate SHA-256 digest: '+'b'*64+'\n'
        with patch('check_apps.subprocess.check_output',return_value=a+b):
            self.assertEqual(check_apps.verified_signer('sample.apk'),'a'*64)

    def test_versioned_signer_prefix(self):
        for prefix in ['V3.0 Signer:', 'V2 Signer #1:', 'V1 Signer #1']:
            line=prefix+' certificate SHA-256 digest: '+check_apps.EXPECTED_SIGNER
            with patch('check_apps.subprocess.check_output',return_value=line):
                self.assertEqual(check_apps.verified_signer('sample.apk'),check_apps.EXPECTED_SIGNER)
