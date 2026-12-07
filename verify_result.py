"""Fail closed on missing audit results; record checksums, not a flash approval."""
import hashlib, json, pathlib, sys
from input_assets import digest, require
p=pathlib.Path(sys.argv[1]); mode=sys.argv[2]
r=json.loads((p/'Alpha5-report.json').read_text())
for k in ('input_system_report_matched','stock_init_rc_matches','source_files_verified'):
    require(r.get(k) is True,'Missing verification: '+k)
require(r.get('device_changes') is False and r.get('original_images_modified') is False,'Unexpected modification flags')
require(r.get('unresolved_symbol_names')=={} and r.get('objects_scanned')==63,'Unexpected dependency audit')
if mode=='build':
    require(r.get('status')=='OFFLINE EXPERIMENTAL CANDIDATE - DO NOT FLASH','Candidate build not completed')
    require(r.get('candidate_files_verified')==29 and r.get('unchanged_tree_verified') is True and r.get('e2fsck_passed') is True,'Build checks failed')
    candidate=p/'A13-OneUI61-ARM64-Alpha5-OFFLINE-CANDIDATE.zip'
    (p/'SHA256SUMS').write_text(digest(candidate)+'  '+candidate.name+'\n')
else:
    require(r.get('status')=='STATIC AUDIT COMPLETE - NOT FLASHABLE' and r.get('unchanged_partition_hashes_verified') is True,'Audit not complete')
print('Offline validation passed. Device boot is NOT verified.')
