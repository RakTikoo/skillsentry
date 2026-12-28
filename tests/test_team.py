"""Team layer: policy check / CI gate, audit log, verdict history.

The policy-matching tests need no engine. The run tests scan two
known fixtures — a benign PASS skill built inline, and the engine's
own ssh-stealer sample (verdict BLOCK) — through the unchanged
engine, exactly as the rest of the suite does.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from skillsentry import cli
from skillsentry.team import (build_verdict_record, diff_verdicts,
                              load_policy, load_verdict_record,
                              policy_status, render_team_ci,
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


if __name__ == "__main__":
    unittest.main()
