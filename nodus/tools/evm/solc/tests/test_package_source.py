#!/usr/bin/env python3
"""Run the packager's actual tracked-source gate in private Git fixtures.

This does not execute a compiler or claim binary/source equivalence. The gate
is extracted unchanged so staged and unstaged inputs exercise production code.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


PACKAGE = Path(__file__).resolve().parents[1] / "package.sh"


class PackageSourceGate(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="nodus-package-source-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": os.devnull}
        self.git("init", "-q")
        self.git("config", "user.name", "Package regression fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.repo / "address.c").write_text("width = 160;\n")
        (self.repo / "other.c").write_text("unchanged = 1;\n")
        self.git("add", ".")
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", "fixture base")
        (self.repo / "address.c").write_text("width = 256;\n")
        self.patch = self.root / "expected.patch"
        self.patch.write_text(self.git("diff", "HEAD").stdout)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args],
                              check=True, capture_output=True, text=True,
                              env=self.env)

    def gate(self):
        text = PACKAGE.read_text()
        begin = text.index('tree_id="$(')
        end = text.index("\n\n# Measured run-time floor", begin)
        script = ('set -euo pipefail\n'
                  'refuse() { printf "%s\\n" "$*" >&2; exit 2; }\n' +
                  text[begin:end] + "\n")
        return subprocess.run(["bash", "-c", script], capture_output=True,
                              text=True, env={**self.env, "SRC": str(self.repo),
                                              "PATCH": str(self.patch)})

    def assert_gate(self, accepted):
        result = self.gate()
        self.assertEqual(result.returncode, 0 if accepted else 2,
                         result.stdout + result.stderr)

    def test_expected_unstaged_patch_accepted(self):
        self.assert_gate(True)

    def test_expected_staged_patch_accepted(self):
        self.git("add", "address.c")
        self.assert_gate(True)

    def test_extra_staged_change_rejected(self):
        (self.repo / "other.c").write_text("unexpected = 2;\n")
        self.git("add", "other.c")
        self.assert_gate(False)

    def test_extra_unstaged_change_rejected(self):
        (self.repo / "other.c").write_text("unexpected = 2;\n")
        self.assert_gate(False)

    def test_staged_patch_with_extra_unstaged_change_rejected(self):
        self.git("add", "address.c")
        (self.repo / "other.c").write_text("unexpected = 2;\n")
        self.assert_gate(False)

    def test_no_source_patch_rejected(self):
        self.git("restore", "address.c")
        self.assert_gate(False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
