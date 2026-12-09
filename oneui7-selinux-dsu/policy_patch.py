"""Exact source-level compatibility edits; no allow, neverallow or enforcement edits."""
import hashlib
MAP='etc/selinux/mapping/31.0.cil'
VENDOR='etc/selinux/vendor_sepolicy.cil'
ATTRS=(b'ker_app_31_0',b'kpp_app_31_0',b'kpp_data_file_31_0',b'proc_compaction_proactiveness_31_0')
DUP=b'(genfscon proc /sys/vm/compaction_proactiveness (u object_r proc_compaction ((s0) (s0))))\n'
HASHES={MAP:('7c38d3572cb3b37fc772f37f9581b1836f5f313945c933c436649ec59ea5ee66','6940f5062b089152b8971635ac6302cc755f4f85a1ee72c5e6cd9db47fdff795'),VENDOR:('511942215420c1cb615f92406fd0a1445a2dd2e87985c99f466070de50730938','214ff3afb05c19fd5e69062f2d9c2f19cdcca34e3e044183d1302d8131105693')}
def sha(b):return hashlib.sha256(b).hexdigest()
def patch(path,data):
    before,after=HASHES[path]
    if sha(data)!=before:raise ValueError('Policy revision differs: '+path)
    if path==MAP: new=b''.join(b'(typeattribute '+x+b')\n' for x in ATTRS)+data
    else:
        if data.count(DUP)!=1:raise ValueError('Expected exact duplicate genfscon line')
        new=data.replace(DUP,b'',1)
    if sha(new)!=after:raise ValueError('Candidate checksum differs: '+path)
    return new
