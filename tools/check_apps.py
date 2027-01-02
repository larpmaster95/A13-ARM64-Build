"""Verify a compiled system staging tree before local packaging."""
from pathlib import Path
import sys, subprocess, re

EXPECTED_SIGNER='f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83'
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

def verified_signer(apk):
    text=subprocess.check_output(['apksigner','verify','--min-sdk-version','28',
        '--max-sdk-version','28','--print-certs',apk],text=True)
    # Source-stamp certificates do not identify Android package signers.
    lines=[line.strip() for line in text.splitlines() if 'certificate SHA-256 digest:' in line]
    certs=set()
    for line in lines:
        if not re.match(r'^(?:V\d+(?:\.\d+)? )?Signer(?: |:)',line,re.I):continue
        prefix,_,digest=line.partition(' certificate SHA-256 digest: ')
        if not re.fullmatch('[0-9a-fA-F]{64}',digest):
            raise ValueError('Unrecognized signer output '+line)
        number=re.search(r'#(\d+)',prefix)
        if number and number[1]!='1':raise ValueError('Multiple signing identities')
        bounds=re.search(r'minSdkVersion=(\d+), maxSdkVersion=(\d+)',prefix)
        if bounds and not int(bounds[1])<=28<=int(bounds[2]):continue
        certs.add(digest.lower())
    if len(certs)!=1:raise ValueError('Unexpected API 28 signer records '+str(lines))
    return certs.pop()

def check_signatures(root,files):
    certs={verified_signer(root / rel) for rel in files.values()}
    if len(certs)!=1:raise ValueError('Google package signing certificates differ')
    cert=certs.pop()
    if cert!=EXPECTED_SIGNER:raise ValueError('Unexpected signer for Google applications')
    return cert

if __name__=='__main__':
    root=Path(sys.argv[1])
    found=verify(root,sys.argv[2])
    print(found,check_signatures(root,found))
