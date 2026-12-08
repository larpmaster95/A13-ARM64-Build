import json
import os
import tempfile
import unittest
from pathlib import Path
from legacy_inventory import inventory
from verified_copy import copy_verified, reconcile_metadata, verify_roundtrip

class VerifiedCopyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.src = self.root/'src'; self.src.mkdir()
        f = self.src/'file'; f.write_bytes(b'original'); f.chmod(0o751)
        os.setxattr(f, 'user.test', b'original xattr')
        os.link(f, self.src/'hardlink')
        (self.src/'symlink').symlink_to('file')
        self.dst = self.root/'dst'
        self.report = self.root/'reports'/'copy.json'

    def test_copy(self):
        self.assertEqual(copy_verified(self.src, self.dst, self.report), inventory(self.src))
        self.assertEqual(json.loads(self.report.read_text())['difference_count'], 0)

    def test_restore_xattr_mode_and_remove_extra(self):
        original = copy_verified(self.src, self.dst, self.report)
        (self.dst/'file').chmod(0o600)
        os.removexattr(self.dst/'file', 'user.test')
        os.setxattr(self.dst/'file', 'user.extra', b'unwanted')
        self.assertEqual(reconcile_metadata(self.dst, original, inventory(self.dst), self.report), original)
        self.assertEqual(json.loads(self.report.read_text())['difference_count'], 2)
        self.assertEqual(json.loads(self.report.with_name('copy-after-repair.json').read_text())['difference_count'], 0)

    def test_changed_data_is_rejected(self):
        original = copy_verified(self.src, self.dst, self.report)
        (self.dst/'file').write_bytes(b'changed')
        with self.assertRaisesRegex(RuntimeError, 'content/topology'):
            reconcile_metadata(self.dst, original, inventory(self.dst), self.report)

    def test_hardlink_mismatch_is_rejected(self):
        original = copy_verified(self.src, self.dst, self.report)
        (self.dst/'hardlink').unlink(); (self.dst/'hardlink').write_bytes(b'original')
        with self.assertRaisesRegex(RuntimeError, 'content/topology'):
            reconcile_metadata(self.dst, original, inventory(self.dst), self.report)

    def test_roundtrip_reports_exact_field(self):
        original = copy_verified(self.src, self.dst, self.report)
        (self.dst/'file').chmod(0o700)
        with self.assertRaisesRegex(RuntimeError, 'Rebuilt content/metadata mismatch'):
            verify_roundtrip(original, self.dst, self.report)
        self.assertEqual(json.loads(self.report.read_text())['differences'][0]['fields'], ['mode'])

if __name__ == '__main__': unittest.main()
