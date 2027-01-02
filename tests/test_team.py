"""Team layer: policy check / CI gate, audit log, verdict history.

The policy-matching tests need no engine. The run tests scan two
known fixtures — a benign PASS skill built inline, and the engine's
own ssh-stealer sample (verdict BLOCK) — through the unchanged
engine, exactly as the rest of the suite does.

The validation / run-failure classes are regression tests for the
2026-12-28 adversarial bug check (six bugs: run failures crashing
with exit 1, duplicate names collapsing in diff, malformed
snapshots crashing diff, silently widening policy entries,
non-string policy values, cross-policy diffs). The final class
covers the 2027-01-01 second hardening pass over that check's
sharp-edges list (empty-dir green gate, usage errors exiting 2,
BOM / invalid-UTF-8 policy and snapshot files, --ci silently
losing to --format json, duplicate and unknown policy keys).
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from skillsentry import cli
from skillsentry.team import (build_verdict_record, diff_verdicts,
                              load_policy, load_verdict_record,
                              policy_status, render_diff_html,
                              render_snapshot_html, render_team_ci,
                              run_team_check)
from tests.helpers import engine

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)

BENIGN = {
    "SKILL.md": ("---\nname: wordcount\n"
                 "description: Counts words in a text file.\n---\n"
                 "# Word count\nCounts words in a text file.\n"),
    "count.py": "import sys\nprint(len(open(sys.argv[1]).read().split()))\n",
}


def make_skills_dir(skills: dict[str, dict[str, str]]) -> Path:
    base = Path(tempfile.mkdtemp(prefix="skillsentry-team-")) / "skills"
    base.mkdir(parents=True)
    for name, files in skills.items():
        root = base / name
        root.mkdir()
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    return base


def add_stealer(skills_dir: Path) -> Path:
    src = Path(engine().src) / "samples" / "bad" / "ssh-stealer"
    dst = skills_dir / "ssh-stealer"
    shutil.copytree(src, dst)
    return dst


def write_policy(tmp: Path, doc: dict) -> Path:
    path = tmp / "policy.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return load_policy(path), path


class PolicyMatchingTests(unittest.TestCase):
    def policy(self, doc):
        tmp = Path(tempfile.mkdtemp(prefix="skillsentry-policy-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        return write_policy(tmp, doc)[0]

    def test_block_wins_over_allow(self):
        policy = self.policy({"format": "skillsentry-policy/1",
                              "allow": ["wordcount"], "block": ["wordcount"]})
        self.assertEqual(policy_status(policy, "wordcount", None), "blocked")

    def test_unlisted_only_against_nonempty_allow(self):
        policy = self.policy({"format": "skillsentry-policy/1",
                              "allow": ["other"], "block": []})
        self.assertEqual(policy_status(policy, "wordcount", None), "unlisted")
        open_policy = self.policy({"format": "skillsentry-policy/1", "block": []})
        self.assertEqual(policy_status(open_policy, "wordcount", None), "allowed")

    def test_publisher_narrows_a_match(self):
        policy = self.policy({"format": "skillsentry-policy/1",
                              "allow": [{"name": "deploy", "publisher": "acme"}],
                              "block": []})
        self.assertEqual(policy_status(policy, "deploy", "acme"), "allowed")
        self.assertEqual(policy_status(policy, "deploy", "mallory"), "unlisted")
        self.assertEqual(policy_status(policy, "deploy", None), "unlisted")

    def test_no_policy_is_allowed(self):
        self.assertEqual(policy_status(None, "anything", None), "allowed")

    def test_bad_policy_files_raise_plain_errors(self):
        tmp = Path(tempfile.mkdtemp(prefix="skillsentry-policy-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        bad = tmp / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_policy(bad)
        wrong = tmp / "wrong.json"
        wrong.write_text(json.dumps({"format": "something-else/9"}), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_policy(wrong)
        empty_entry = tmp / "empty.json"
        empty_entry.write_text(json.dumps(
            {"format": "skillsentry-policy/1", "allow": [{}]}), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_policy(empty_entry)


class TeamCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="skillsentry-team-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def policy(self, doc):
        return write_policy(self.tmp, doc)

    def test_allowed_pass_set_exits_0(self):
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        policy, path = self.policy({"format": "skillsentry-policy/1",
                                    "allow": ["wordcount"], "block": []})
        report = run_team_check(engine(), skills, policy=policy,
                                policy_path=path, now=NOW)
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["skills"][0]["policy"], "allowed")
        self.assertEqual(report["skills"][0]["verdict"], "PASS")
        self.assertEqual(report["summary"]["scanned"], 1)

    def test_blocked_skill_present_exits_2(self):
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        policy, path = self.policy({"format": "skillsentry-policy/1",
                                    "allow": [], "block": ["wordcount"]})
        report = run_team_check(engine(), skills, policy=policy,
                                policy_path=path, now=NOW)
        self.assertEqual(report["skills"][0]["policy"], "blocked")
        self.assertEqual(report["exit_code"], 2)

    def test_unlisted_skill_exits_1(self):
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        policy, path = self.policy({"format": "skillsentry-policy/1",
                                    "allow": ["someone-else"], "block": []})
        report = run_team_check(engine(), skills, policy=policy,
                                policy_path=path, now=NOW)
        self.assertEqual(report["skills"][0]["policy"], "unlisted")
        self.assertEqual(report["exit_code"], 1)

    def test_block_verdict_exits_2_even_when_policy_allows(self):
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        add_stealer(skills)
        policy, path = self.policy({"format": "skillsentry-policy/1",
                                    "allow": ["wordcount", "ssh-stealer"],
                                    "block": []})
        report = run_team_check(engine(), skills, policy=policy,
                                policy_path=path, now=NOW)
        by_name = {r["name"]: r for r in report["skills"]}
        self.assertEqual(by_name["ssh-stealer"]["verdict"], "BLOCK")
        self.assertEqual(by_name["ssh-stealer"]["policy"], "allowed")
        self.assertEqual(report["exit_code"], 2)
        ci = render_team_ci(report)
        self.assertIn("ssh-stealer: BLOCK policy=allowed", ci)
        self.assertIn("exit 2", ci.splitlines()[-1])

    def test_audit_log_appends_one_record_per_run(self):
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        policy, path = self.policy({"format": "skillsentry-policy/1",
                                    "allow": ["wordcount"], "block": []})
        audit = self.tmp / "audit.log"
        for _ in range(2):
            run_team_check(engine(), skills, policy=policy, policy_path=path,
                           audit_log=audit, now=NOW)
        lines = audit.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2, "append-only: one line per run")
        record = json.loads(lines[0])
        self.assertEqual(record["format"], "skillsentry-audit/1")
        self.assertEqual(record["command"], "check")
        self.assertEqual(record["recorded"], NOW.isoformat())
        self.assertEqual(record["skills"],
                         [{"name": "wordcount", "verdict": "PASS",
                           "policy": "allowed"}])
        self.assertEqual(record["exit_code"], 0)


class VerdictHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="skillsentry-team-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, self.skills.parent, True)

    def snapshot(self) -> dict:
        return build_verdict_record(engine(), self.skills, now=NOW)

    def test_snapshot_then_diff_unchanged_exits_0(self):
        record = self.snapshot()
        self.assertEqual(record["format"], "skillsentry-verdicts/1")
        report = diff_verdicts(engine(), self.skills, record, now=NOW)
        self.assertEqual(report["exit_code"], 0)
        self.assertEqual(report["changes"][0]["change"], "unchanged")

    def test_diff_verdict_changed_to_block_exits_2(self):
        record = self.snapshot()
        # The stealer sample's files land inside the benign skill's
        # tree (its SKILL.md included), turning the same named skill
        # from PASS into a stealer shape.
        stealer = Path(engine().src) / "samples" / "bad" / "ssh-stealer"
        for item in stealer.iterdir():
            dst = self.skills / "wordcount" / item.name
            if item.is_dir():
                shutil.copytree(item, dst)
            else:
                shutil.copy2(item, dst)
        report = diff_verdicts(engine(), self.skills, record, now=NOW)
        entry = report["changes"][0]
        self.assertEqual(entry["change"], "changed")
        self.assertEqual(entry["verdict_before"], "PASS")
        self.assertEqual(entry["verdict_after"], "BLOCK")
        self.assertEqual(report["exit_code"], 2)

    def test_diff_added_and_removed_exit_1(self):
        record = self.snapshot()
        other_files = dict(BENIGN)
        other_files["SKILL.md"] = BENIGN["SKILL.md"].replace(
            "name: wordcount", "name: other")
        extra = make_skills_dir({"other": other_files})
        self.addCleanup(shutil.rmtree, extra.parent, True)
        shutil.copytree(extra / "other", self.skills / "other")
        report = diff_verdicts(engine(), self.skills, record, now=NOW)
        by_name = {c["name"]: c["change"] for c in report["changes"]}
        self.assertEqual(by_name["other"], "added")
        self.assertEqual(report["exit_code"], 1)

        record2 = build_verdict_record(engine(), self.skills, now=NOW)
        shutil.rmtree(self.skills / "other")
        report2 = diff_verdicts(engine(), self.skills, record2, now=NOW)
        by_name2 = {c["name"]: c["change"] for c in report2["changes"]}
        self.assertEqual(by_name2["other"], "removed")
        self.assertEqual(report2["exit_code"], 1)


class PolicyValidationTests(unittest.TestCase):
    """Bugs 4 and 5: a policy entry must never silently widen
    (empty / null / misspelled publisher) or silently match
    nothing (non-string values). All are load errors."""

    def load(self, doc) -> dict:
        tmp = Path(tempfile.mkdtemp(prefix="skillsentry-policy-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / "policy.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return load_policy(path)

    def assert_policy_rejected(self, entry):
        with self.assertRaises(ValueError):
            self.load({"format": "skillsentry-policy/1",
                       "allow": [entry], "block": []})

    def test_empty_publisher_rejected(self):
        self.assert_policy_rejected({"name": "deploy", "publisher": ""})

    def test_null_publisher_rejected(self):
        self.assert_policy_rejected({"name": "deploy", "publisher": None})

    def test_misspelled_publisher_key_rejected(self):
        self.assert_policy_rejected({"name": "deploy", "Publisher": "acme"})

    def test_unknown_entry_key_rejected(self):
        self.assert_policy_rejected({"name": "deploy", "note": "x"})

    def test_nonstring_name_rejected(self):
        self.assert_policy_rejected({"name": 123})

    def test_nonstring_publisher_rejected(self):
        self.assert_policy_rejected({"publisher": 42})

    def test_boolean_name_rejected(self):
        self.assert_policy_rejected({"name": True})

    def test_empty_name_rejected(self):
        self.assert_policy_rejected({"name": ""})

    def test_policy_path_is_a_directory_is_a_plain_error(self):
        tmp = Path(tempfile.mkdtemp(prefix="skillsentry-policy-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        with self.assertRaises(ValueError):
            load_policy(tmp)


class VerdictRecordValidationTests(unittest.TestCase):
    """Bug 3: a malformed snapshot must be a plain load error —
    never a crash in diff, never a silent empty snapshot."""

    def load(self, doc) -> dict:
        tmp = Path(tempfile.mkdtemp(prefix="skillsentry-verdicts-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / "verdicts.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        return load_verdict_record(path)

    def assert_record_rejected(self, doc):
        with self.assertRaises(ValueError):
            self.load(doc)

    def base(self, skills):
        return {"format": "skillsentry-verdicts/1", "skills": skills}

    def test_missing_skills_key_rejected(self):
        self.assert_record_rejected({"format": "skillsentry-verdicts/1"})

    def test_skills_dict_rejected(self):
        self.assert_record_rejected(self.base({"wordcount": {}}))

    def test_skills_null_rejected(self):
        self.assert_record_rejected(self.base(None))

    def test_string_entry_rejected(self):
        self.assert_record_rejected(self.base(["wordcount"]))

    def test_entry_missing_verdict_rejected(self):
        self.assert_record_rejected(self.base(
            [{"name": "wordcount", "policy": "allowed"}]))

    def test_entry_missing_policy_rejected(self):
        self.assert_record_rejected(self.base(
            [{"name": "wordcount", "verdict": "PASS"}]))

    def test_entry_missing_name_rejected(self):
        self.assert_record_rejected(self.base(
            [{"verdict": "PASS", "policy": "allowed"}]))

    def test_entry_nonstring_verdict_rejected(self):
        self.assert_record_rejected(self.base(
            [{"name": "wordcount", "verdict": 0, "policy": "allowed"}]))

    def test_entry_unknown_verdict_rejected(self):
        self.assert_record_rejected(self.base(
            [{"name": "wordcount", "verdict": "PASSED", "policy": "allowed"}]))

    def test_entry_unknown_policy_status_rejected(self):
        self.assert_record_rejected(self.base(
            [{"name": "wordcount", "verdict": "PASS", "policy": "ok"}]))

    def test_verdict_path_is_a_directory_is_a_plain_error(self):
        tmp = Path(tempfile.mkdtemp(prefix="skillsentry-verdicts-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        with self.assertRaises(ValueError):
            load_verdict_record(tmp)

    def test_valid_record_round_trips(self):
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        record = build_verdict_record(engine(), skills, now=NOW)
        loaded = self.load(record)
        self.assertEqual(loaded["skills"], record["skills"])

    def test_diff_rejects_a_malformed_baseline_handed_in_directly(self):
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        with self.assertRaises(ValueError):
            diff_verdicts(engine(), skills,
                          {"format": "skillsentry-verdicts/1"}, now=NOW)
        with self.assertRaises(ValueError):
            diff_verdicts(engine(), skills,
                          {"format": "skillsentry-verdicts/1",
                           "skills": [{"name": "wordcount",
                                       "policy": "allowed"}]},
                          now=NOW)


class DuplicateNameDiffTests(unittest.TestCase):
    """Bug 2: two skills declaring the same name must not
    collapse into one diff entry — a removed duplicate, and a
    BLOCK record behind a duplicate, must stay visible."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="skillsentry-team-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_removed_duplicate_is_reported(self):
        skills = make_skills_dir({"dir-a": BENIGN, "dir-b": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        record = build_verdict_record(engine(), skills, now=NOW)
        self.assertEqual(len(record["skills"]), 2)
        shutil.rmtree(skills / "dir-b")
        report = diff_verdicts(engine(), skills, record, now=NOW)
        kinds = sorted(c["change"] for c in report["changes"])
        self.assertEqual(kinds, ["removed", "unchanged"])
        self.assertEqual(report["summary"]["compared"], 2)
        self.assertEqual(report["exit_code"], 1)

    def test_duplicate_baseline_cannot_mask_a_block(self):
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        baseline = {
            "format": "skillsentry-verdicts/1",
            "recorded": NOW.isoformat(),
            "policy": None,
            "skills": [
                {"name": "wordcount", "verdict": "BLOCK", "policy": "blocked"},
                {"name": "wordcount", "verdict": "PASS", "policy": "allowed"},
            ],
        }
        report = diff_verdicts(engine(), skills, baseline, now=NOW)
        self.assertNotEqual(report["exit_code"], 0)
        self.assertTrue(any(
            c.get("verdict_before") == "BLOCK" or c.get("verdict") == "BLOCK"
            for c in report["changes"]),
            "the baseline BLOCK record must appear in the diff")


class CrossPolicyDiffTests(unittest.TestCase):
    """Bug 6: a diff must refuse when the snapshot was recorded
    under a different policy than the diff's own."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="skillsentry-team-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, self.skills.parent, True)

    def policy(self, name: str):
        path = self.tmp / name
        path.write_text(json.dumps(
            {"format": "skillsentry-policy/1", "allow": [], "block": []}),
            encoding="utf-8")
        return load_policy(path), path

    def test_snapshot_with_policy_diff_without_refused(self):
        policy, path = self.policy("policy.json")
        record = build_verdict_record(engine(), self.skills, policy=policy,
                                      policy_path=path, now=NOW)
        with self.assertRaises(ValueError):
            diff_verdicts(engine(), self.skills, record, now=NOW)

    def test_snapshot_without_policy_diff_with_refused(self):
        record = build_verdict_record(engine(), self.skills, now=NOW)
        policy, path = self.policy("policy.json")
        with self.assertRaises(ValueError):
            diff_verdicts(engine(), self.skills, record, policy=policy,
                          policy_path=path, now=NOW)

    def test_different_policy_file_refused(self):
        policy_a, path_a = self.policy("policy-a.json")
        policy_b, path_b = self.policy("policy-b.json")
        record = build_verdict_record(engine(), self.skills, policy=policy_a,
                                      policy_path=path_a, now=NOW)
        with self.assertRaises(ValueError):
            diff_verdicts(engine(), self.skills, record, policy=policy_b,
                          policy_path=path_b, now=NOW)

    def test_same_policy_still_diffs(self):
        policy, path = self.policy("policy.json")
        record = build_verdict_record(engine(), self.skills, policy=policy,
                                      policy_path=path, now=NOW)
        report = diff_verdicts(engine(), self.skills, record, policy=policy,
                               policy_path=path, now=NOW)
        self.assertEqual(report["exit_code"], 0)


class RunFailureTests(unittest.TestCase):
    """Bug 1: run failures are a clean exit 3 through the real
    CLI — never a traceback (whose default exit 1 a CI gate would
    misread) — and a bad audit log must not swallow the report."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="skillsentry-team-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, self.skills.parent, True)
        _policy, self.policy_path = write_policy(self.tmp, {
            "format": "skillsentry-policy/1", "allow": ["wordcount"],
            "block": []})

    def run_cli(self, argv) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(argv)
        return code, out.getvalue()

    def test_policy_path_is_a_directory_exits_3(self):
        code, _ = self.run_cli(["team", "check", str(self.skills),
                                "--policy", str(self.tmp)])
        self.assertEqual(code, 3)

    def test_skills_path_is_a_file_exits_3(self):
        a_file = self.tmp / "a-file"
        a_file.write_text("not a directory", encoding="utf-8")
        code, _ = self.run_cli(["team", "check", str(a_file),
                                "--policy", str(self.policy_path)])
        self.assertEqual(code, 3)

    def test_audit_log_directory_exits_3_but_report_still_prints(self):
        code, out = self.run_cli(["team", "check", str(self.skills),
                                  "--policy", str(self.policy_path),
                                  "--ci", "--audit-log", str(self.tmp)])
        self.assertEqual(code, 3)
        self.assertIn("wordcount", out)

    def test_audit_log_under_a_file_exits_3(self):
        a_file = self.tmp / "a-file"
        a_file.write_text("x", encoding="utf-8")
        code, out = self.run_cli(
            ["team", "check", str(self.skills),
             "--policy", str(self.policy_path),
             "--audit-log", str(a_file / "sub" / "audit.log")])
        self.assertEqual(code, 3)
        self.assertIn("wordcount", out)

    def test_bad_audit_log_marks_the_report(self):
        policy = load_policy(self.policy_path)
        report = run_team_check(engine(), self.skills, policy=policy,
                                policy_path=self.policy_path,
                                audit_log=self.tmp, now=NOW)
        self.assertEqual(report["exit_code"], 3)
        self.assertIn("audit_error", report)
        self.assertEqual(report["skills"][0]["name"], "wordcount")

    def test_snapshot_out_is_a_directory_exits_3(self):
        code, _ = self.run_cli(["team", "snapshot", str(self.skills),
                                "--out", str(self.tmp)])
        self.assertEqual(code, 3)

    def test_snapshot_bad_audit_log_exits_3_but_snapshot_is_written(self):
        snap = self.tmp / "verdicts.json"
        code, _ = self.run_cli(["team", "snapshot", str(self.skills),
                                "--out", str(snap),
                                "--audit-log", str(self.tmp)])
        self.assertEqual(code, 3)
        record = load_verdict_record(snap)
        self.assertEqual(record["skills"][0]["name"], "wordcount")
        self.assertNotIn("audit_error", record)

    def test_diff_against_a_directory_exits_3(self):
        code, _ = self.run_cli(["team", "diff", str(self.skills),
                                "--against", str(self.tmp)])
        self.assertEqual(code, 3)


class TeamCliTests(unittest.TestCase):
    def test_cli_check_snapshot_diff_round_trip(self):
        tmp = Path(tempfile.mkdtemp(prefix="skillsentry-team-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, skills.parent, True)
        _policy, policy_path = write_policy(tmp, {
            "format": "skillsentry-policy/1", "allow": ["wordcount"], "block": []})
        audit = tmp / "audit.log"
        snap = tmp / "verdicts.json"

        code = cli.main(["team", "check", str(skills), "--policy", str(policy_path),
                         "--ci", "--audit-log", str(audit)])
        self.assertEqual(code, 0)
        code = cli.main(["team", "snapshot", str(skills), "--out", str(snap),
                         "--policy", str(policy_path)])
        self.assertEqual(code, 0)
        record = load_verdict_record(snap)
        self.assertEqual(record["skills"][0]["name"], "wordcount")
        code = cli.main(["team", "diff", str(skills), "--against", str(snap),
                         "--policy", str(policy_path)])
        self.assertEqual(code, 0)
        lines = audit.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1, "only the check run was given the audit log")


class HardeningPass2Tests(unittest.TestCase):
    """Second hardening pass (2027-01-01): the sharp edges left
    over from the 2026-12-28 bug check — an empty skills directory
    passing the gate green, argparse usage errors exiting 2 (the
    gate's BLOCK code), BOM-prefixed and invalid-UTF-8 policy /
    snapshot files, --format json silently overriding --ci, and
    duplicate or unknown policy keys accepted silently."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="skillsentry-team-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.skills = make_skills_dir({"wordcount": BENIGN})
        self.addCleanup(shutil.rmtree, self.skills.parent, True)
        _policy, self.policy_path = write_policy(self.tmp, {
            "format": "skillsentry-policy/1", "allow": ["wordcount"],
            "block": []})

    def run_cli(self, argv) -> int:
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            return cli.main(argv)

    # -- file decoding: BOM accepted, bad UTF-8 a plain error ----

    def test_bom_policy_loads(self):
        path = self.tmp / "bom-policy.json"
        path.write_bytes(b"\xef\xbb\xbf" + json.dumps({
            "format": "skillsentry-policy/1", "allow": ["wordcount"],
            "block": []}).encode("utf-8"))
        policy = load_policy(path)
        self.assertEqual(policy_status(policy, "wordcount", None), "allowed")

    def test_bom_snapshot_loads(self):
        record = build_verdict_record(engine(), self.skills, now=NOW)
        path = self.tmp / "bom-verdicts.json"
        path.write_bytes(b"\xef\xbb\xbf" + json.dumps(record).encode("utf-8"))
        loaded = load_verdict_record(path)
        self.assertEqual(loaded["skills"][0]["name"], "wordcount")

    def test_invalid_utf8_policy_is_a_plain_error(self):
        path = self.tmp / "bad-policy.json"
        path.write_bytes(b'{"format": "skillsentry-policy/1", '
                         b'"allow": ["\xff"], "block": []}')
        with self.assertRaises(ValueError) as ctx:
            load_policy(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))

    def test_invalid_utf8_snapshot_is_a_plain_error(self):
        path = self.tmp / "bad-verdicts.json"
        path.write_bytes(b'{"format": "skillsentry-verdicts/1", '
                         b'"skills": ["\xff"]}')
        with self.assertRaises(ValueError) as ctx:
            load_verdict_record(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))

    # -- policy document shape ------------------------------------

    def test_unknown_top_level_policy_key_rejected(self):
        path = self.tmp / "typo-policy.json"
        path.write_text(json.dumps({
            "format": "skillsentry-policy/1", "allow": ["wordcount"],
            "block": [], "coment": "a typo"}), encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            load_policy(path)
        self.assertIn("unknown field", str(ctx.exception))

    def test_duplicate_json_key_rejected(self):
        path = self.tmp / "dup-policy.json"
        path.write_text('{"format": "skillsentry-policy/1", '
                        '"allow": ["nope"], "allow": ["wordcount"], '
                        '"block": []}', encoding="utf-8")
        with self.assertRaises(ValueError) as ctx:
            load_policy(path)
        self.assertIn("duplicate key", str(ctx.exception))

    def test_duplicate_entries_collapse(self):
        path = self.tmp / "dup-entry-policy.json"
        path.write_text(json.dumps({
            "format": "skillsentry-policy/1",
            "allow": ["wordcount", "wordcount"],
            "block": [{"name": "ssh-stealer"}, {"name": "ssh-stealer"}]}),
            encoding="utf-8")
        policy = load_policy(path)
        self.assertEqual(policy["allow"], [{"name": "wordcount"}])
        self.assertEqual(policy["block"], [{"name": "ssh-stealer"}])

    # -- the gate itself ------------------------------------------

    def test_empty_skills_dir_check_is_a_failed_run(self):
        empty = make_skills_dir({})
        self.addCleanup(shutil.rmtree, empty.parent, True)
        policy = load_policy(self.policy_path)
        with self.assertRaises(ValueError) as ctx:
            run_team_check(engine(), empty, policy=policy,
                           policy_path=self.policy_path, now=NOW)
        self.assertIn("no skills found", str(ctx.exception))
        code = self.run_cli(["team", "check", str(empty),
                             "--policy", str(self.policy_path)])
        self.assertEqual(code, 3)

    def test_usage_error_exits_3_not_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["team", "check", str(self.skills)])
        self.assertEqual(ctx.exception.code, 3)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["team", "bogus"])
        self.assertEqual(ctx.exception.code, 3)

    def test_ci_and_format_json_cannot_combine(self):
        code = self.run_cli(["team", "check", str(self.skills),
                             "--policy", str(self.policy_path),
                             "--ci", "--format", "json"])
        self.assertEqual(code, 3)
        # --ci on its own still works and stays the compact form.
        code = self.run_cli(["team", "check", str(self.skills),
                             "--policy", str(self.policy_path), "--ci"])
        self.assertEqual(code, 0)


class HtmlViewTests(unittest.TestCase):
    """The shareable HTML views of a snapshot and a diff: one
    self-contained page each — skills, verdicts, policy, date and
    versions — with no full local path anywhere in the page."""

    def setUp(self):
        self.skills = make_skills_dir({"wordcount": BENIGN})
        self.record = build_verdict_record(engine(), self.skills, now=NOW)

    def test_snapshot_html(self):
        page = render_snapshot_html(self.record)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertIn("wordcount", page)
        self.assertIn("PASS", page)
        self.assertIn("2026-12-28", page)
        self.assertNotIn(str(self.skills), page)

    def test_diff_html(self):
        report = diff_verdicts(engine(), self.skills, self.record, now=NOW)
        page = render_diff_html(report)
        self.assertIn("<!DOCTYPE html>", page)
        self.assertIn("wordcount", page)
        self.assertIn("UNCHANGED", page)
        self.assertNotIn(str(self.skills), page)

    def test_snapshot_cli_html_out(self):
        out = self.skills.parent / "snap.json"
        page_path = self.skills.parent / "snap.html"
        with contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["team", "snapshot", str(self.skills),
                             "--out", str(out), "--html", str(page_path)])
        self.assertEqual(code, 0)
        self.assertIn("wordcount", page_path.read_text(encoding="utf-8"))

    def test_diff_cli_format_html(self):
        out = self.skills.parent / "snap.json"
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["team", "snapshot", str(self.skills),
                      "--out", str(out)])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(["team", "diff", str(self.skills),
                             "--against", str(out), "--format", "html"])
        self.assertEqual(code, 0)
        self.assertIn("<!DOCTYPE html>", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
