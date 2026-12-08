import tempfile, pathlib, hashlib
from alpha62_super import ROOT, tool, rp, require
with tempfile.TemporaryDirectory(prefix='alpha62-test-',dir=ROOT) as tmp:
    p=pathlib.Path(tmp); image=p/'test.img'; image.write_bytes(b'ABCD'*1024)
    sparse=p/'super.sparse'; raw=p/'super.raw'; dest=p/'unpack'; dest.mkdir()
    tool(['lpmake','--metadata-size','65536','--metadata-slots','2','--super-name','super','--device','super:16777216:1048576:0','--group','main:12582912','--block-size','4096','--partition','test:readonly:4096:main','--image','test='+rp(image),'--sparse','--output',rp(sparse)])
    tool(['simg2img',rp(sparse),rp(raw)])
    tool(['lpdump','--slot=0',rp(raw)]); tool(['lpdump','--slot=1',rp(raw)])
    tool(['lpunpack',rp(raw),rp(dest)])
    require((dest/'test.img').read_bytes()==image.read_bytes(),'Smoke test roundtrip failed')
print('Android LP tools roundtrip smoke test passed.',flush=True)
