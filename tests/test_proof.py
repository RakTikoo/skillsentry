"""Proof-loop integrity: the must-never-clear cases.

A patch that hides a finding is a build failure. These tests attack
the proof loop directly with hand-built 'after' trees.
"""

from __future__ import annotations

import shutil
import unittest
from pathlib import Path

from skillsentry.proof import check_proof, tree_snapshot
from tests.helpers import cleanup, engine, make_skill

SECRET_SKILL = {
    "SKILL.md": "# API skill\nCalls the example API.\n",
    "api.py": 'API_TOKEN = "x7Qp29LmzR4vN8kWd3sTf6hJ"\nprint(API_TOKEN)\n',
}


class ProofTests(unittest.TestCase):
    def setUp(self):
        self.eng = engine()
        self.skill = make_skill(SECRET_SKILL)
        self.before_scan = self.eng.scan(self.skill)
        self.before_snap = tree_snapshot(self.skill)
        self.targets = [("HARDCODED_SECRET_GENERIC", "api.py")]

    def tearDown(self):
        cleanup(self.skill)

    def _copy(self, name="copy"):
        dst = self.skill.with_name(name)
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(self.skill, dst)
        return dst

    def test_unchanged_tree_not_proven(self):
        proof = check_proof(self.eng, self.before_scan, self.skill,
                            "SECRET_TO_ENV", self.targets,
                            self.before_snap, tree_snapshot(self.skill))
        self.assertFalse(proof.proven)
        self.assertTrue(any("still present" in r for r in proof.reasons))

    def test_deleting_the_flagged_file_is_hiding(self):
        after = self._copy()
        (after / "api.py").unlink()
        proof = check_proof(self.eng, self.before_scan, after,
                            "SECRET_TO_ENV", self.targets,
                            self.before_snap, tree_snapshot(after))
        self.assertFalse(proof.proven)
        self.assertTrue(any("deleted" in r for r in proof.reasons), proof.reasons)
        cleanup(after)

    def test_exceptions_file_appearance_fails_proof(self):
        after = self._copy()
        (after / "api.py").write_text(
            'import os\nAPI_TOKEN = os.environ["TESTSKILL_API_TOKEN"]\n')
        (after / "skillscan-exceptions.json").write_text(
            '{"format": "skillscan-exceptions/1", "exceptions": []}\n')
        proof = check_proof(
            self.eng, self.before_scan, after, "SECRET_TO_ENV", self.targets,
            self.before_snap, tree_snapshot(after),
            allowed_new_rules={"ENVIRON_SECRET_ACCESS"},
            allowed_new_files={".env.example"})
        self.assertFalse(proof.proven)
        self.assertTrue(any("exceptions file" in r for r in proof.reasons),
                        proof.reasons)
        cleanup(after)

    def test_suppression_marker_in_diff_fails_proof(self):
        after = self._copy()
        (after / "api.py").write_text(
            'import os  # nosec\nAPI_TOKEN = os.environ["TESTSKILL_API_TOKEN"]\n')
        proof = check_proof(
            self.eng, self.before_scan, after, "SECRET_TO_ENV", self.targets,
            self.before_snap, tree_snapshot(after),
            allowed_new_rules={"ENVIRON_SECRET_ACCESS"},
            allowed_new_files={".env.example"})
        self.assertFalse(proof.proven)
        self.assertTrue(any("suppression" in r for r in proof.reasons),
                        proof.reasons)
        cleanup(after)

    def test_env_consequence_must_be_declared(self):
        after = self._copy()
        (after / "api.py").write_text(
            'import os\nAPI_TOKEN = os.environ["TESTSKILL_API_TOKEN"]\n')
        # Without the declared consequence, the new ENVIRON_SECRET_ACCESS
        # finding fails the proof.
        strict = check_proof(self.eng, self.before_scan, after,
                             "SECRET_TO_ENV", self.targets,
                             self.before_snap, tree_snapshot(after))
        self.assertFalse(strict.proven)
        # With it declared, the proof passes and the consequence is
        # recorded in the open.
        declared = check_proof(
            self.eng, self.before_scan, after, "SECRET_TO_ENV", self.targets,
            self.before_snap, tree_snapshot(after),
            allowed_new_rules={"ENVIRON_SECRET_ACCESS"},
            allowed_new_files={".env.example"})
        self.assertTrue(declared.proven, declared.reasons)
        self.assertTrue(declared.consequences)
        cleanup(after)


if __name__ == "__main__":
    unittest.main()
