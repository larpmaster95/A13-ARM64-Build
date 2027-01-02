"""Verify a compiled system staging tree before local packaging."""
from pathlib import Path
import sys, subprocess, re

REQUIRED={'com.android.vending','com.google.android.gms','com.google.android.gsf'}
def verify(root, aapt):
    found={}
    for name in ('app','priv-app','product/app','product/priv-app'):
        for apk in (root/name).glob('**/*.apk'):
            if apk.name.startswith('split_'):continue
            result=subprocess.run([aapt,'dump','badging',str(apk)],capture_output=True,text=True,errors='replace')
            match=re.search(r"^package: name='([^']+)'",result.stdout,re.M)
            if match and match[1] in REQUIRED:
                pkg=match[1]
                if pkg in found:raise ValueError('Duplicate '+pkg)
                found[pkg]=str(apk.relative_to(root))
    absent=REQUIRED-found.keys()
    if absent:raise ValueError('Missing Android packages: '+', '.join(sorted(absent)))
    return found

if __name__=='__main__':
    print(verify(Path(sys.argv[1]),sys.argv[2]))
