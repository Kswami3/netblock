"""Offline tests for the CI exporter. Never load NetBlock or execute the input files."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import export_builtin
finally:
    sys.path.pop(0)

BASE = "a" * 40
SOURCE = """
DOH_PROVIDERS = "dns.example.test".split()
SOCIAL_TRACKING = "track.example.test track.example.test".split()
PUSH_NOTIFICATIONS = "push.example.test".split()
COOKIE_CONSENT = "cookie.example.test".split()
DOH_CANARY = ["canary.example.test"]
HEALTH_NAME = "health.example.test"
BUILTIN = {
    "doh_bypass": DOH_PROVIDERS,
    "social_tracking": SOCIAL_TRACKING,
    "push_notifications": PUSH_NOTIFICATIONS,
    "cookie_consent": COOKIE_CONSENT,
}
"""


class BuiltinExportTests(unittest.TestCase):
    def test_shipped_data_is_supported(self):
        source = (ROOT / "netblock/builtin.py").read_text(encoding="utf-8")
        self.assertTrue(export_builtin.domains(source))

    def test_preserves_duplicates_and_excludes_non_list_constants(self):
        self.assertEqual(export_builtin.domains(SOURCE), [
            "dns.example.test", "track.example.test", "track.example.test", "push.example.test", "cookie.example.test",
        ])

    def test_rejects_changed_structure_or_hidden_entries(self):
        for change in (
            SOURCE + "raise RuntimeError('must not run')",
            SOURCE + "PUSH_NOTIFICATIONS = []",
            SOURCE[SOURCE.index("BUILTIN = "):] + SOURCE[:SOURCE.index("BUILTIN = ")],
            SOURCE.replace("dns.example.test", " "),
            SOURCE.replace("dns.example.test", "#hidden.example.test"),
            SOURCE.replace('"doh_bypass": DOH_PROVIDERS,', ""),
            SOURCE.replace('"doh_bypass": DOH_PROVIDERS,', '"cookie_consent": COOKIE_CONSENT,'),
            SOURCE.replace('"doh_bypass": DOH_PROVIDERS,', '"doh_bypass": SOCIAL_TRACKING,'),
            SOURCE.replace('"dns.example.test".split()', 'get_domains()'),
            SOURCE.replace(".split()", '.split("x")'),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                export_builtin.domains(change)

    def test_reads_exact_git_revisions_and_keeps_replacements_visible(self):
        updated = SOURCE.replace("push.example.test", "new.example.test")
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            subprocess, "check_output", side_effect=[SOURCE.encode(), updated.encode()]
        ) as read:
            root = Path(tmp)
            export_builtin.export(root, BASE)
            self.assertEqual(read.call_args_list, [
                call(["git", "cat-file", "blob", f"{ref}:netblock/builtin.py"], cwd=root) for ref in (BASE, "HEAD")
            ])
            for name, source in (("baseline", SOURCE), ("candidate", updated)):
                written = (root / ".builtin-check" / f"{name}.txt").read_bytes()
                self.assertEqual(written, ("\n".join(export_builtin.domains(source)) + "\n").encode())

    def test_invalid_or_missing_base_never_falls_back_to_head(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess, "check_output") as read:
            for ref in ("", "0" * 40, "HEAD", "--help", "a" * 39):
                with self.subTest(ref=ref), self.assertRaises(ValueError):
                    export_builtin.export(Path(tmp), ref)
            read.assert_not_called()
            read.side_effect = subprocess.CalledProcessError(128, ["git"])
            with self.assertRaises(subprocess.CalledProcessError):
                export_builtin.export(Path(tmp), BASE)
            self.assertEqual(read.call_count, 1)

    def test_existing_output_directory_or_symlink_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess, "check_output") as read:
            root = Path(tmp)
            target = root / ".builtin-check"
            if os.name == "posix":  # the hosted validation job runs on Ubuntu
                target.symlink_to(root, target_is_directory=True)
            else:
                target.mkdir()
            with self.assertRaises(FileExistsError):
                export_builtin.export(root, BASE)
            self.assertEqual(list(root.iterdir()), [target])
            read.assert_not_called()
