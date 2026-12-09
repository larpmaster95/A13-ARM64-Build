"""One diagnostic change only. No security/verity, vold or APEX changes."""
import argparse, hashlib, json, os, pathlib, re, subprocess, tempfile
from manifest_rebuild import stage_with_manifest, rebuild_from_manifest
P=pathlib.Path
ROOT=P(__file__).resolve().parent
REL='system/etc/init/netbpfload.rc'
DIRECTIVE=b'    reboot_on_failure reboot,bpfloader-failed'

def patch_rc(data):
    ref=(ROOT/'reference-netbpfload.rc').read_bytes()
    if data!=ref: raise ValueError('Unexpected BPF RC revision; refusing to modify the wrong AP')
    lines=data.splitlines(keepends=True)
    matches=[i for i,line in enumerate(lines) if line.rstrip(b'\r\n')==DIRECTIVE]
    if len(matches)!=1: raise ValueError('Expected exactly one active BPF reboot directive')
    i=matches[0]; lines[i]=b'    # A13 diagnostic: '+lines[i].lstrip()
    return b''.join(lines)

def main():
    a=argparse.ArgumentParser();a.add_argument('source',type=P);a.add_argument('dest',type=P);a.add_argument('report',type=P);a.add_argument('--uid',type=int,required=True);a.add_argument('--gid',type=int,required=True);a=a.parse_args()
    src=a.source.resolve();dest=a.dest.resolve();rep=a.report.resolve()
    if dest.exists() or src==dest:raise ValueError('Output exists or matches input')
    with tempfile.TemporaryDirectory(dir=dest.parent,prefix='probe-') as tmp:
        t=P(tmp);mount=t/'mount';mount.mkdir();tree=t/'tree'
        subprocess.run(['mount','-t','erofs','-o','loop,ro,nosuid,nodev,noexec',str(src),str(mount)],check=True)
        try:
            old=(mount/REL).read_bytes();new=patch_rc(old)
            # Confirm this is the supplied APEX revision, not the original donor.
            apex=mount/'system/apex/com.google.android.tethering_compressed.apex'
            if not apex.is_file():raise ValueError('Expected patched tethering APEX path missing')
            if hashlib.sha256(apex.read_bytes()).hexdigest()!=APEX_SHA:raise ValueError('Wrong tethering APEX revision')
            original=stage_with_manifest(mount,tree,t/'copy.json')
        finally:subprocess.run(['umount',str(mount)],check=True)
        p=tree/REL
        if p.is_symlink() or p.resolve()!=p.absolute() or p.stat().st_nlink!=1:raise ValueError('Unexpected RC inode')
        p.write_bytes(new)
        expected=rebuild_from_manifest(tree,original,dest,report=t/'verify.json')
        changed=[x for x in original if original[x]!=expected.get(x)]
        if changed!=[REL]:raise ValueError('More than the intended RC changed: '+str(changed[:20]))
        result={'modified_file':REL,'changed_entries':changed,'old_sha256':hashlib.sha256(old).hexdigest(),'new_sha256':hashlib.sha256(new).hexdigest(),'output_bytes':dest.stat().st_size,'apex_preserved':True,'diagnostic_only':True}
        rep.write_text(json.dumps(result,indent=2)+'\n')
        for path in (dest,rep):os.chown(path,a.uid,a.gid)
    print(json.dumps(result,indent=2),flush=True)

APEX_SHA='d725f9e1a236e62681d82edd7fbc059c41b2974fa9f0c5ec4169e3704cdb234a'
if __name__=='__main__':main()
