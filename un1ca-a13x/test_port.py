import os
import subprocess
import tempfile
import unittest
import port

class PortTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = port.P(tmp.name)

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        return path

    def stock(self):
        self.put('vendor/build.prop', 'ro.product.vendor.model=SM-A136B\nro.product.vendor.device=a13x\nro.vndk.version=31\nro.vendor.build.version.sdk=31\n')
        self.put('system/system/etc/vintf/compatibility_matrix.device.xml', '<compatibility-matrix type="framework"/>')
        self.put('system/system/cameradata/camera-feature.xml', '<camera/>')
        self.put('policies.json','{"dvfs":"example","ssrm":"example_ssrm"}')
        for name in ('example','siop_model'):
            self.put('dvfs/'+name+'.xml','<policy/>')

    def test_model(self):
        self.stock()
        self.put('vendor/build.prop','ro.product.vendor.model=SM-A146P')
        with self.assertRaisesRegex(ValueError,'SM-A136B'):
            port.import_stock(self.root,self.root/'target')

    def test_matrix(self):
        self.stock()
        self.put('system/system/etc/vintf/compatibility_matrix.device.xml','<manifest/>')
        with self.assertRaisesRegex(ValueError,'VINTF'):
            port.import_stock(self.root,self.root/'target')

    def test_source_lock(self):
        self.put('buildenv.sh','changed')
        with self.assertRaisesRegex(ValueError,'mismatch'):
            port.read_checked(self.root,'buildenv.sh')

    def test_capacity(self):
        for name in ('system','system_ext','product','vendor','odm'):
            (self.root/(name+'.img')).write_bytes(bytes(1080)+bytes.fromhex('53ef'))
        self.assertEqual(port.capacity(self.root)['native_remaining_bytes'],port.GROUP-5*1048576)
        with (self.root/'system.img').open('r+b') as f:
            f.truncate(port.GROUP)
        with self.assertRaisesRegex(ValueError,'exceeded'):
            port.capacity(self.root)
        (self.root/'system.img').write_bytes(bytes.fromhex('3aff26ed'))
        with self.assertRaisesRegex(ValueError,'sparse'):
            port.capacity(self.root)

    @unittest.skipUnless(os.getenv('UN1CA_SOURCE'),'set UN1CA_SOURCE for offline integration')
    def test_patch(self):
        self.stock()
        out = self.root/'out'
        source = port.P(os.environ['UN1CA_SOURCE']).resolve()
        port.prepare(out,source,self.root)
        subprocess.run(['git','apply','--check',str(out/'a13x.patch')],cwd=source,check=True)
        self.assertIn('CONFIG_SSRM_POLICY_FILENAME=example_ssrm',(out/'target/a13x/config.sh').read_text())
        self.assertTrue((out/'target/a13x/dvfs/example.xml').is_file())
