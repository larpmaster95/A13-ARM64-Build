import tempfile, unittest, struct
from pathlib import Path
from abi_integration import rewrite, properties, TARGET, adapt, check_services

class Tests(unittest.TestCase):
 def test_restore(self):
  src=b'# donor\nro.system.product.cpu.abilist=arm64-v8a,armeabi-v7a,armeabi\nro.build.version.sdk=35\n'
  dst=rewrite(src,TARGET);self.assertEqual({k:properties(dst)[k] for k in TARGET},TARGET);self.assertEqual(properties(dst)['ro.build.version.sdk'],'35')
 def test_duplicate(self):
  dst=rewrite(b'ro.zygote=zygote32\nro.zygote=zygote32\n',TARGET);self.assertEqual(dst.count(b'ro.zygote='),1);self.assertEqual(properties(dst)['ro.zygote'],'zygote64_32')
 def test_idempotent(self):
  dst=rewrite(b'',TARGET);self.assertEqual(rewrite(dst,TARGET),dst)
 def test_product(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'etc';p.mkdir();(p/'build.prop').write_text('ro.product.product.device=a13x\n');adapt(Path(t),'product');self.assertEqual(properties((p/'build.prop').read_bytes())['ro.product.product.device'],'a13x')
 def test_system(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t)/'system';(p/'bin').mkdir(parents=True);(p/'etc/init/hw').mkdir(parents=True);(p/'build.prop').write_text('ro.build.version.sdk=35\n')
   for name,cls,m in [('app_process64',2,183),('app_process32',1,40)]:
    h=bytearray(64);h[:4]=b'\x7fELF';h[4:6]=bytes([cls,1]);struct.pack_into('<H',h,18,m);(p/'bin'/name).write_bytes(h)
   (p/'etc/init/hw/init.zygote64_32.rc').write_text('service zygote /system/bin/app_process64 -Xzygote\nservice zygote_secondary /system/bin/app_process32 -Xzygote\n');adapt(Path(t),'system');self.assertEqual(properties((p/'build.prop').read_bytes())['ro.product.cpu.abilist64'],'arm64-v8a')
   (p/'bin/app_process64').write_bytes(b'bad');self.assertRaises(RuntimeError,adapt,Path(t),'system')
 def fixture(self,t):
  p=Path(t)/'system';(p/'bin').mkdir(parents=True);(p/'etc/init/hw').mkdir(parents=True);(p/'build.prop').write_text('ro.build.version.sdk=35\n')
  for name,cls,m in [('app_process64',2,183),('app_process32',1,40)]:
   h=bytearray(64);h[:4]=b'\x7fELF';h[4:6]=bytes([cls,1]);struct.pack_into('<H',h,18,m);(p/'bin'/name).write_bytes(h)
  return p,p/'etc/init/hw/init.zygote64_32.rc'
 def test_aliases_quotes_and_continuation(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);(p/'bin/app_process').symlink_to('/system/bin/app_process64');(p/'bin/app_process_secondary').symlink_to('app_process32')
   rc.write_text('service zygote "/system/bin/app_process" '+chr(92)+'\n -Xzygote --zygote\nservice zygote_secondary /system/bin/app_process_secondary -Xzygote\n')
   original=rc.read_bytes();out=adapt(Path(t),'system');self.assertEqual(out['checked_elf'][2]['path'],'system/bin/app_process64');self.assertEqual(rc.read_bytes(),original)
 def test_wrong_alias(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);(p/'bin/app_process').symlink_to('app_process32');rc.write_text('service zygote /system/bin/app_process\nservice zygote_secondary /system/bin/app_process32\n');self.assertRaisesRegex(RuntimeError,'Wrong Zygote architecture',check_services,Path(t))
 def test_missing_service(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);rc.write_text('service zygote /system/bin/app_process64\n');self.assertRaisesRegex(RuntimeError,'Missing donor Zygote declaration',check_services,Path(t))
 def test_escape(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);(p/'bin/app_process').symlink_to('/bin/sh');rc.write_text('service zygote /system/bin/app_process\nservice zygote_secondary /system/bin/app_process32\n');self.assertRaisesRegex(RuntimeError,'outside system/bin',check_services,Path(t))
 def test_samsung_import_layout(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t); primary=rc.with_name('init.zygote64.rc')
   rc.write_text('import /system/etc/init/hw/init.zygote64.rc\nservice zygote_secondary /system/bin/app_process32 -Xzygote /system/bin --zygote --socket-name=zygote_secondary --enable-lazy-preload\n   class main\n   priority -20\n   user root\n   group root readproc reserved_disk\n   socket zygote_secondary stream 660 root system\n   socket usap_pool_secondary stream 660 root system\n   onrestart restart zygote\n   task_profiles ProcessCapacityHigh MaxPerformance\n')
   primary.write_text('service zygote /system/bin/app_process64 -Xzygote /system/bin --zygote --start-system-server\n   class main\n')
   before=(rc.read_bytes(),primary.read_bytes()); result=adapt(Path(t),'system');self.assertEqual(result['checked_elf'][2]['machine'],183);self.assertEqual(result['checked_elf'][3]['machine'],40);self.assertEqual(before,(rc.read_bytes(),primary.read_bytes()))
 def test_missing_import(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);rc.write_text('import /system/etc/init/hw/init.zygote64.rc\n');self.assertRaisesRegex(RuntimeError,'Missing or unsafe',check_services,Path(t))
 def test_import_cycle(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);rc.write_text('import /system/etc/init/hw/init.zygote64.rc\n');rc.with_name('init.zygote64.rc').write_text('import /system/etc/init/hw/init.zygote64_32.rc\n');self.assertRaisesRegex(RuntimeError,'Cyclic',check_services,Path(t))
 def test_import_wrong_elf(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);rc.write_text('import /system/etc/init/hw/init.zygote64.rc\nservice zygote_secondary /system/bin/app_process32\n');rc.with_name('init.zygote64.rc').write_text('service zygote /system/bin/app_process32\n');self.assertRaisesRegex(RuntimeError,'Wrong Zygote architecture',check_services,Path(t))
 def test_import_duplicate_service(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);rc.write_text('import /system/etc/init/hw/init.zygote64.rc\nservice zygote /system/bin/app_process64\nservice zygote_secondary /system/bin/app_process32\n');rc.with_name('init.zygote64.rc').write_text('service zygote /system/bin/app_process64\n');self.assertRaisesRegex(RuntimeError,'duplicate Zygote',check_services,Path(t))
 def test_import_escape(self):
  with tempfile.TemporaryDirectory() as t:
   p,rc=self.fixture(t);rc.write_text('import /system/etc/init/../../bin/app_process64\n');self.assertRaisesRegex(RuntimeError,'Missing or unsafe',check_services,Path(t))
if __name__=='__main__':unittest.main()
