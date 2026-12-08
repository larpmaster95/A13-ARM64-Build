"""Strict staging copy: preserve metadata explicitly, never waive comparison."""
import json
import os
from pathlib import Path
import stat
import subprocess
from legacy_inventory import inventory

METADATA = {'mode', 'uid', 'gid', 'xattrs'}


def differences(expected, actual):
    result = []
    for rel in sorted(expected.keys() | actual.keys()):
        a, b = expected.get(rel), actual.get(rel)
        if a == b:
            continue
        fields = sorted(k for k in (a or {}).keys() | (b or {}).keys()
                        if (a or {}).get(k) != (b or {}).get(k))
        result.append({'path': rel, 'fields': fields, 'expected': a, 'actual': b})
    return result


def report_diff(expected, actual, report, phase, errors=None):
    diff = differences(expected, actual)
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps({'phase': phase, 'expected_entries': len(expected),
                                  'actual_entries': len(actual), 'difference_count': len(diff),
                                  'differences': diff, 'repair_errors': errors or []}, indent=2)+'\n')
    print(f'{phase}: {len(diff)} differing entries; report: {report}', flush=True)
    for item in diff[:15]:
        print(f"  {item['path']}: {', '.join(item['fields'])}", flush=True)
        for k in item['fields']:
            print('    '+k+': '+repr((item['expected'] or {}).get(k))+' -> '+repr((item['actual'] or {}).get(k)),flush=True)
    return diff


def restore_metadata(path, expected):
    st = path.lstat()
    # chown and chmod may clear file capabilities: restore xattrs last.
    if (st.st_uid, st.st_gid) != (expected['uid'], expected['gid']):
        os.chown(path, expected['uid'], expected['gid'], follow_symlinks=False)
    if not stat.S_ISLNK(st.st_mode) and stat.S_IMODE(path.lstat().st_mode) != stat.S_IMODE(expected['mode']):
        os.chmod(path, stat.S_IMODE(expected['mode']), follow_symlinks=False)
    wanted = expected['xattrs']
    existing = {n: os.getxattr(path, n, follow_symlinks=False).hex()
                for n in os.listxattr(path, follow_symlinks=False)}
    for n in sorted(existing.keys() - wanted.keys()):
        os.removexattr(path, n, follow_symlinks=False)
    for n, val in sorted(wanted.items()):
        if existing.get(n) != val:
            os.setxattr(path, n, bytes.fromhex(val), follow_symlinks=False)


def reconcile_metadata(root, expected, actual, report):
    diff = report_diff(expected, actual, report, 'initial-copy')
    if not diff:
        return actual
    # Only repair metadata. A changed file, inode type, or hardlink structure
    # is not a metadata-only discrepancy and must never be accepted.
    for d in diff:
        a, b = d['expected'], d['actual']
        if a is None or b is None or set(d['fields']) - METADATA or stat.S_IFMT(a['mode']) != stat.S_IFMT(b['mode']):
            raise RuntimeError(f"Staging copy content/topology mismatch: {d['path']}; see {report}")
    errors = []
    # Children first: restore restrictive directory permissions after children.
    for d in sorted(diff, key=lambda d: (d['path'] == '.', -d['path'].count('/'))):
        try:
            restore_metadata(root / d['path'], d['expected'])
        except OSError as e:
            errors.append({'path': d['path'], 'errno': e.errno, 'error': str(e)})
    after = inventory(root)
    final_report = report.with_name(report.stem + '-after-repair.json')
    remaining = report_diff(expected, after, final_report, 'after-repair', errors)
    if remaining or errors:
        raise RuntimeError(f'Staging metadata not preserved; see {final_report}')
    return after


def copy_verified(source, target, report):
    source, target, report = map(Path, (source, target, report))
    if target.exists() or target.is_symlink():
        raise RuntimeError(f'Staging target already exists: {target}')
    before = inventory(source)
    print(f'+ cp -a --preserve=all {source} {target}', flush=True)
    subprocess.run(['cp', '-a', '--preserve=all', '--', str(source), str(target)], check=True)
    after = inventory(target)
    return reconcile_metadata(target, before, after, report)


def verify_roundtrip(expected, mounted, report):
    actual = inventory(mounted)
    if report_diff(expected, actual, Path(report), 'rebuilt-roundtrip'):
        raise RuntimeError(f'Rebuilt content/metadata mismatch: {report}')
    return actual
