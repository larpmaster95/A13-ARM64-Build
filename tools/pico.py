"""Offline accounting for the ARM Pie pico release. Never runs the installer."""
import hashlib, json, sys, tarfile, subprocess, tempfile, zipfile
from pathlib import Path
EXPECTED='d88c5709ecd7b6193f38ce3a3ae6e3bf15cf47aa89fe916a79569057dbb77343'
def measure(src):
    with src.open('rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest()!=EXPECTED:
            raise ValueError('Wrong Open GApps ARM 9.0 pico release')
    rows={}
    with zipfile.ZipFile(src) as z:
        for name in z.namelist():
            if not name.endswith(('.tar.lz','.tar.xz')):continue
            data=z.read(name)
            if name.endswith('.lz'):
                data=subprocess.run(['lzip','-dc'],input=data,capture_output=True,check=True).stdout
            import io
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                rows[name]={m.name:m.size for m in t if m.isfile() and m.name.endswith('.apk')}
    return rows

if __name__=='__main__':
    rows=measure(Path(sys.argv[1]))
    for key,values in rows.items():
        print('PICO_MODULE',key,sorted(values.values()))
    Path(sys.argv[2]).write_text(json.dumps(rows,indent=2)+'\n')
