"""The team layer: policy checks, a CI gate, an audit log, and
pinned verdict history over a directory of installed skills.

This is an opt-in layer on top of the existing pipeline. It never
remediates, never pins, and never edits a skill tree — it only
scans (through the unchanged engine, via `pipeline.scan_skill`)
and reports. The scanner's own behaviour is untouched: a team run
reads exactly the verdicts `skillsentry scan` would print.

Four pieces:

  1. **Org allow/block lists** — a policy file
     (`skillsentry-policy/1`, JSON) listing allowed and blocked
     skills by name, optionally narrowed by publisher:

         {
           "format": "skillsentry-policy/1",
           "allow": [{"name": "wordcount"},
                     {"name": "deploy-helper", "publisher": "acme"}],
           "block": [{"name": "ssh-stealer"}, "evil-skill"]
         }

     An entry is a name string, or an object with `name` and/or
     `publisher`; an entry matches a skill when every field it
     carries equals the skill's own declared identity. A block
     match always wins over an allow match. A skill is *unlisted*
     only when the policy has a non-empty allow list and the skill
     matches none of it; with no allow list, every non-blocked
     skill counts as allowed. (JSON rather than TOML so the file
     parses with the stdlib on every supported Python.) Entries
     are validated strictly: an unknown field, or a `name` /
     `publisher` that is present but empty or not a string, is a
     load error — a policy entry never silently widens (an empty
     or misspelled `publisher` must not turn a per-publisher rule
     into a name-wide one) and never silently matches nothing.
     The document itself is validated the same way: an unknown
     top-level field, or a key repeated within one JSON object,
     is a load error, and exact duplicate entries are collapsed.
     A UTF-8 BOM (added by some Windows editors) is accepted.

  2. **CI gate mode** — `team check --ci` prints one compact line
     per skill and one summary line, and the run's exit code is
     the gate: 2 when any skill is BLOCK or on the block list,
     1 when any skill is unlisted or CAUTION, 0 when every skill
     is listed and PASS, 3 when the run itself failed. A check
     over a directory holding no skills is a failed run (exit 3),
     never a green gate: a CI job pointed at the wrong directory
     must not pass having scanned nothing.

  3. **Audit log** — with `--audit-log FILE`, each team run
     appends one JSON line (`skillsentry-audit/1`) recording when
     the run happened, what was scanned, each skill's verdict and
     policy status, the run's result, and its exit code. The log
     is a local file only; nothing is sent anywhere.

  4. **Pinned verdict history** — `team snapshot` records a skill
     set's verdicts to a file (`skillsentry-verdicts/1`); a later
     `team diff --against FILE` re-scans and reports, per skill,
     verdict unchanged / changed (old -> new) / added / removed,
     including policy-status changes when a policy is supplied.
     Two skills may declare the same name; a diff groups each
     name's records, pairs them in sorted (verdict, policy)
     order, and reports extra occurrences as added / removed, so
     a duplicate can never hide a BLOCK or blocked record. A
     snapshot file is validated on load: a missing `skills` list
     or a malformed entry is a plain error, never a silent empty
     snapshot. And a diff refuses to run when the snapshot was
     recorded under a different policy than the diff's own —
     policy statuses computed under different policies are not
     comparable, so the run fails with a plain message (exit 3)
     instead of reporting policy-driven "changes".

A failed run — an unreadable policy or snapshot, an unwritable
snapshot or audit log, a skills path that is not a directory —
is always a clean `error: …` message and exit 3, never a
traceback. If the audit append itself fails, the run's report
is still produced (the failure is recorded in the report's
`audit_error` field) and the exit code is 3.

Exit codes mirror the house convention (0 PASS-level, 1 CAUTION-
level, 2 BLOCK-level, 3 usage / engine error):

  check:  2 = a blocked skill is present or any verdict is BLOCK
          1 = an unlisted skill is present or any verdict is CAUTION
          0 = every skill listed, every verdict PASS
  diff:   2 = a skill changed to BLOCK or became blocked
          1 = any other change (verdict, policy status, added, removed)
          0 = nothing changed
  snapshot: 0 = recorded; failures exit 3 like every other command.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .agent import inventory
from .engine import Engine
from .pipeline import scan_skill

POLICY_FORMAT = "skillsentry-policy/1"
AUDIT_FORMAT = "skillsentry-audit/1"
VERDICTS_FORMAT = "skillsentry-verdicts/1"


# ---------------------------------------------------------------- policy

def _object_without_duplicate_keys(pairs: list) -> dict:
    """object_pairs_hook for json.loads: a key repeated within
    one JSON object is an error, not a silent last-one-wins."""
    obj: dict = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r} in one JSON object")
        obj[key] = value
    return obj


def _read_json_document(path: Path, label: str):
    """Read and parse a JSON document file (a policy or a verdict
    record). A UTF-8 BOM is accepted (some Windows editors add
    one); bytes that are not valid UTF-8 are a plain error, not a
    raw codec message. Every failure is a ValueError with a plain
    message (the CLI turns that into exit 3)."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise ValueError(f"{label} {path} could not be read: {exc}") from exc
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"{label} {path} is not valid UTF-8 text: {exc}") from exc
    try:
        return json.loads(text,
                          object_pairs_hook=_object_without_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} {path} is not valid JSON: {exc}") from exc
    except ValueError as exc:
        raise ValueError(f"{label} {path} is not valid JSON: {exc}") from exc


_POLICY_FIELDS = ("format", "allow", "block")


def load_policy(path: Path) -> dict:
    """Load and validate a skillsentry-policy/1 file. Raises
    ValueError with a plain message on any problem (the CLI turns
    that into exit 3)."""
    data = _read_json_document(path, "policy file")
    if not isinstance(data, dict) or data.get("format") != POLICY_FORMAT:
        raise ValueError(
            f"policy file {path} must be a {POLICY_FORMAT} document "
            f'("format": "{POLICY_FORMAT}", "allow": [...], "block": [...])')
    unknown = sorted(set(data) - set(_POLICY_FIELDS))
    if unknown:
        raise ValueError(
            f"policy file {path} has unknown field(s) "
            f"{', '.join(unknown)} — a policy may carry only 'format', "
            "'allow' and 'block' (a misspelled field would silently "
            "change the policy)")
    policy: dict = {"format": POLICY_FORMAT, "allow": [], "block": []}
    for key in ("allow", "block"):
        entries = data.get(key, [])
        if not isinstance(entries, list):
            raise ValueError(f"policy {key!r} must be a list of entries")
        seen: set[str] = set()
        for entry in entries:
            normalised = _normalise_entry(entry, key)
            marker = json.dumps(normalised, sort_keys=True)
            if marker not in seen:
                seen.add(marker)
                policy[key].append(normalised)
    return policy


_ENTRY_FIELDS = ("name", "publisher")


def _normalise_entry(entry, key: str) -> dict:
    if isinstance(entry, str):
        return {"name": entry}
    if isinstance(entry, dict):
        unknown = sorted(set(entry) - set(_ENTRY_FIELDS))
        if unknown:
            raise ValueError(
                f"policy {key!r} entry {entry!r} has unknown field(s) "
                f"{', '.join(unknown)} — an entry may carry only "
                "'name' and 'publisher' (a misspelled field would "
                "silently widen the rule)")
        out = {}
        for field in _ENTRY_FIELDS:
            if field not in entry:
                continue
            value = entry[field]
            if not isinstance(value, str) or not value:
                raise ValueError(
                    f"policy {key!r} entry {entry!r}: {field!r} must be "
                    "a non-empty string")
            out[field] = value
        if not out:
            raise ValueError(
                f"policy {key!r} entry {entry!r} names neither a skill "
                "name nor a publisher")
        return out
    raise ValueError(f"policy {key!r} entry {entry!r} must be a name string "
                     "or an object with name and/or publisher")


def _entry_matches(entry: dict, name: str, publisher: str | None) -> bool:
    if "name" in entry and entry["name"] != name:
        return False
    if "publisher" in entry and entry["publisher"] != publisher:
        return False
    return True


def policy_status(policy: dict | None, name: str,
                  publisher: str | None) -> str:
    """blocked | unlisted | allowed. Block wins over allow; a
    skill is unlisted only against a non-empty allow list."""
    if policy is None:
        return "allowed"
    if any(_entry_matches(e, name, publisher) for e in policy["block"]):
        return "blocked"
    if policy["allow"] and not any(
            _entry_matches(e, name, publisher) for e in policy["allow"]):
        return "unlisted"
    return "allowed"


# ---------------------------------------------------------------- scanning

def scan_set(engine: Engine, skills_dir: Path) -> list[dict]:
    """Scan every installed skill in the directory (scan only —
    nothing is remediated, pinned, or edited) and return one
    record per skill, sorted by skill name for determinism."""
    records = []
    for root in inventory(Path(skills_dir)):
        report = scan_skill(engine, root)
        gate = report.get("gate") or {}
        records.append({
            "name": report["skill"],
            "path": str(root),
            "verdict": report["verdict_before"],
            "bucket": report.get("bucket", "open"),
            "publisher": gate.get("publisher"),
        })
    records.sort(key=lambda r: r["name"])
    return records


def _apply_policy(records: list[dict], policy: dict | None) -> list[dict]:
    return [{**r, "policy": policy_status(policy, r["name"], r["publisher"])}
            for r in records]


def _summary(records: list[dict]) -> dict:
    return {
        "scanned": len(records),
        "pass": sum(1 for r in records if r["verdict"] == "PASS"),
        "caution": sum(1 for r in records if r["verdict"] == "CAUTION"),
        "block": sum(1 for r in records if r["verdict"] == "BLOCK"),
        "blocked": sum(1 for r in records if r["policy"] == "blocked"),
        "unlisted": sum(1 for r in records if r["policy"] == "unlisted"),
        "allowed": sum(1 for r in records if r["policy"] == "allowed"),
    }


def check_exit_code(report: dict) -> int:
    """The CI gate: 2 = a blocked skill stands or any verdict is
    BLOCK, 1 = an unlisted skill or a CAUTION stands, 0 = clean."""
    s = report["summary"]
    if s["blocked"] or s["block"]:
        return 2
    if s["unlisted"] or s["caution"]:
        return 1
    return 0


# ---------------------------------------------------------------- runs

def run_team_check(engine: Engine, skills_dir: Path,
                   policy: dict | None = None,
                   policy_path: Path | None = None,
                   audit_log: Path | None = None,
                   now: datetime | None = None) -> dict:
    """Scan a skill set, apply the policy, optionally append the
    audit record, and return the check report dict."""
    now = now or datetime.now(timezone.utc)
    skills_dir = Path(skills_dir).resolve()
    scanned = scan_set(engine, skills_dir)
    if not scanned:
        # A gate that scanned nothing must not report green: a CI
        # job pointed at the wrong (existing, empty) directory
        # would otherwise pass without checking a single skill.
        raise ValueError(
            f"no skills found in {skills_dir} — a check that scans "
            "nothing has not run; check the directory path")
    records = _apply_policy(scanned, policy)
    report: dict = {
        "format": "skillsentry-team-check/1",
        "skills_dir": str(skills_dir),
        "engine": {"name": "SkillScan", "version": engine.version},
        "recorded": now.isoformat(),
        "policy": str(policy_path) if policy_path else None,
        "skills": records,
        "summary": _summary(records),
    }
    report["exit_code"] = check_exit_code(report)
    if audit_log is not None:
        audit_error = _try_append_audit(audit_log, {
            "format": AUDIT_FORMAT,
            "recorded": now.isoformat(),
            "command": "check",
            "skills_dir": str(skills_dir),
            "engine": report["engine"],
            "policy": report["policy"],
            "skills": [{"name": r["name"], "verdict": r["verdict"],
                        "policy": r["policy"]} for r in records],
            "summary": report["summary"],
            "exit_code": report["exit_code"],
        })
        if audit_error is not None:
            # The scan itself stands — the report is still returned
            # so the caller can print it — but the run failed, so
            # the exit code becomes 3 and the failure is recorded.
            report["audit_error"] = audit_error
            report["exit_code"] = 3
    return report


def build_verdict_record(engine: Engine, skills_dir: Path,
                         policy: dict | None = None,
                         policy_path: Path | None = None,
                         audit_log: Path | None = None,
                         now: datetime | None = None) -> dict:
    """Scan a skill set and return the skillsentry-verdicts/1
    record for it (the caller writes it to the snapshot file).
    If the audit append fails, the record still stands and the
    failure is reported under the record's `audit_error` key —
    the CLI removes that key before writing the snapshot file,
    reports the failure, and exits 3."""
    now = now or datetime.now(timezone.utc)
    skills_dir = Path(skills_dir).resolve()
    records = _apply_policy(scan_set(engine, skills_dir), policy)
    record: dict = {
        "format": VERDICTS_FORMAT,
        "recorded": now.isoformat(),
        "skills_dir": str(skills_dir),
        "engine": {"name": "SkillScan", "version": engine.version},
        "policy": str(policy_path) if policy_path else None,
        "skills": [{"name": r["name"], "verdict": r["verdict"],
                    "policy": r["policy"]} for r in records],
    }
    if audit_log is not None:
        audit_error = _try_append_audit(audit_log, {
            "format": AUDIT_FORMAT,
            "recorded": now.isoformat(),
            "command": "snapshot",
            "skills_dir": str(skills_dir),
            "engine": record["engine"],
            "policy": record["policy"],
            "skills": record["skills"],
            "summary": _summary(records),
            "exit_code": 0,
        })
        if audit_error is not None:
            record["audit_error"] = audit_error
    return record


_VERDICT_VALUES = ("PASS", "CAUTION", "BLOCK")
_POLICY_STATUS_VALUES = ("allowed", "unlisted", "blocked")


def _validate_verdict_entries(data: dict, source: str) -> None:
    """Validate the `skills` list of a verdict record: it must be
    present, a list, and every entry an object carrying string
    `name`, `verdict` and `policy` fields with known values.
    Anything else is a plain ValueError — never a crash downstream
    and never a silently empty snapshot. `source` names the
    record in messages (a file path, or "baseline")."""
    if "skills" not in data:
        raise ValueError(
            f"{source} has no 'skills' list — the record is "
            "malformed, not an empty snapshot")
    skills = data["skills"]
    if not isinstance(skills, list):
        raise ValueError(f"{source}: 'skills' must be a list of entries")
    for entry in skills:
        if not isinstance(entry, dict):
            raise ValueError(
                f"{source}: skill entry {entry!r} must be an object")
        for field in ("name", "verdict", "policy"):
            if field not in entry:
                raise ValueError(
                    f"{source}: skill entry {entry!r} is missing {field!r}")
            if not isinstance(entry[field], str):
                raise ValueError(
                    f"{source}: skill entry {entry!r}: {field!r} "
                    "must be a string")
        if entry["verdict"] not in _VERDICT_VALUES:
            raise ValueError(
                f"{source}: skill {entry['name']!r} has unknown "
                f"verdict {entry['verdict']!r}")
        if entry["policy"] not in _POLICY_STATUS_VALUES:
            raise ValueError(
                f"{source}: skill {entry['name']!r} has unknown "
                f"policy status {entry['policy']!r}")


def load_verdict_record(path: Path) -> dict:
    """Load and validate a skillsentry-verdicts/1 snapshot (see
    `_validate_verdict_entries`). Raises ValueError with a plain
    message on any problem (the CLI turns that into exit 3)."""
    data = _read_json_document(path, "verdict record")
    if not isinstance(data, dict) or data.get("format") != VERDICTS_FORMAT:
        raise ValueError(f"verdict record {path} must be a {VERDICTS_FORMAT} document")
    _validate_verdict_entries(data, f"verdict record {path}")
    return data


def _policy_ref(policy) -> str | None:
    """A comparable reference for a policy path (or None): the
    resolved absolute path, so the same file reached by different
    spellings still counts as the same policy."""
    if policy is None:
        return None
    return str(Path(policy).resolve())


def _group_by_name(entries: list[dict]) -> dict[str, list[dict]]:
    """Group verdict entries by declared skill name. Two installed
    skills may declare the same name; each name's records are kept
    as a list, sorted by (verdict, policy) so pairing a baseline
    group against a current group is deterministic."""
    groups: dict[str, list[dict]] = {}
    for entry in entries:
        groups.setdefault(entry["name"], []).append(entry)
    for group in groups.values():
        group.sort(key=lambda s: (s["verdict"], s["policy"]))
    return groups


def diff_verdicts(engine: Engine, skills_dir: Path, baseline: dict,
                  policy: dict | None = None,
                  policy_path: Path | None = None,
                  audit_log: Path | None = None,
                  now: datetime | None = None) -> dict:
    """Re-scan the skill set and diff the fresh verdicts against a
    recorded snapshot, per skill: unchanged / changed / added /
    removed. A verdict change and a policy-status change are both
    reported; the exit code follows `diff_exit_code`.

    Duplicate declared names are compared occurrence by
    occurrence (see `_group_by_name`): extra occurrences on either
    side are reported as added / removed, never collapsed away.

    The diff refuses (ValueError) when the snapshot was recorded
    under a different policy than this run's: policy statuses are
    only meaningful under the policy that produced them, and a
    cross-policy diff would report policy-driven "changes" for
    skills whose verdicts never moved. The baseline's entries are
    validated with the same rules as `load_verdict_record`, so a
    malformed baseline handed in directly is a plain ValueError
    too, not a crash."""
    if not isinstance(baseline, dict):
        raise ValueError("baseline verdict record must be an object")
    _validate_verdict_entries(baseline, "baseline verdict record")
    baseline_policy = baseline.get("policy")
    if _policy_ref(baseline_policy) != _policy_ref(policy_path):
        raise ValueError(
            f"snapshot was recorded under policy {baseline_policy or 'none'}, "
            f"but this diff runs under policy "
            f"{str(policy_path) if policy_path else 'none'} — policy "
            "statuses are not comparable across policies; re-run the "
            "diff with the snapshot's policy, or take a fresh snapshot")
    now = now or datetime.now(timezone.utc)
    skills_dir = Path(skills_dir).resolve()
    current = build_verdict_record(engine, skills_dir, policy=policy,
                                   policy_path=policy_path, now=now)
    before = _group_by_name(baseline["skills"])
    after = _group_by_name(current["skills"])
    changes = []
    for name in sorted(set(before) | set(after)):
        b_group = before.get(name, [])
        a_group = after.get(name, [])
        for i in range(max(len(b_group), len(a_group))):
            if i >= len(b_group):
                a = a_group[i]
                changes.append({"name": name, "change": "added",
                                "verdict": a["verdict"],
                                "policy": a["policy"]})
            elif i >= len(a_group):
                b = b_group[i]
                changes.append({"name": name, "change": "removed",
                                "verdict": b["verdict"],
                                "policy": b["policy"]})
            else:
                b, a = b_group[i], a_group[i]
                if b["verdict"] == a["verdict"] and b["policy"] == a["policy"]:
                    changes.append({"name": name, "change": "unchanged",
                                    "verdict": a["verdict"],
                                    "policy": a["policy"]})
                else:
                    changes.append({"name": name, "change": "changed",
                                    "verdict_before": b["verdict"],
                                    "verdict_after": a["verdict"],
                                    "policy_before": b["policy"],
                                    "policy_after": a["policy"]})
    report: dict = {
        "format": "skillsentry-team-diff/1",
        "skills_dir": str(skills_dir),
        "engine": current["engine"],
        "recorded": now.isoformat(),
        "baseline_recorded": baseline.get("recorded"),
        "baseline_policy": baseline_policy,
        "policy": current["policy"],
        "changes": changes,
        "summary": {
            "compared": len(changes),
            "unchanged": sum(1 for c in changes if c["change"] == "unchanged"),
            "changed": sum(1 for c in changes if c["change"] == "changed"),
            "added": sum(1 for c in changes if c["change"] == "added"),
            "removed": sum(1 for c in changes if c["change"] == "removed"),
        },
    }
    report["exit_code"] = diff_exit_code(report)
    if audit_log is not None:
        audit_error = _try_append_audit(audit_log, {
            "format": AUDIT_FORMAT,
            "recorded": now.isoformat(),
            "command": "diff",
            "skills_dir": str(skills_dir),
            "engine": report["engine"],
            "policy": report["policy"],
            "changes": changes,
            "summary": report["summary"],
            "exit_code": report["exit_code"],
        })
        if audit_error is not None:
            report["audit_error"] = audit_error
            report["exit_code"] = 3
    return report


def diff_exit_code(report: dict) -> int:
    """2 = a skill changed to BLOCK or became blocked, 1 = any
    other change, 0 = nothing changed."""
    code = 0
    for c in report["changes"]:
        if c["change"] == "unchanged":
            continue
        code = max(code, 1)
        if c.get("verdict_after") == "BLOCK" or c.get("policy_after") == "blocked":
            return 2
        if c["change"] == "added" and (c.get("verdict") == "BLOCK"
                                       or c.get("policy") == "blocked"):
            return 2
    return code


# ---------------------------------------------------------------- audit log

def append_audit(path: Path, record: dict) -> None:
    """Append one skillsentry-audit/1 record as a single JSON line.
    The log is append-only from this layer: records are never
    rewritten or removed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def _try_append_audit(path: Path, record: dict) -> str | None:
    """Append an audit record, returning None on success or a
    plain failure message on OSError. The run's own report must
    survive a bad audit log (a directory in the way, an unwritable
    path); the caller records the failure in its report and the
    run exits 3."""
    try:
        append_audit(path, record)
    except OSError as exc:
        return f"audit log {path} could not be appended: {exc}"
    return None


# ---------------------------------------------------------------- rendering

def render_team_text(report: dict) -> str:
    lines: list[str] = []
    lines.append(f"SkillSentry team check — {report['skills_dir']}")
    lines.append(f"Engine: {report['engine']['name']} {report['engine']['version']} (unchanged)")
    lines.append(f"Policy: {report['policy'] or 'none'}")
    for r in report["skills"]:
        lines.append(f"  {r['name']}: verdict {r['verdict']} "
                     f"(bucket {r['bucket']}), policy {r['policy']}")
    s = report["summary"]
    lines.append(f"Summary: {s['scanned']} scanned — {s['pass']} PASS, "
                 f"{s['caution']} CAUTION, {s['block']} BLOCK; "
                 f"{s['allowed']} allowed, {s['unlisted']} unlisted, "
                 f"{s['blocked']} blocked")
    lines.append("A PASS means no known-bad patterns were found in what was "
                 "scanned — not that a skill is safe.")
    return "\n".join(lines)


def render_team_ci(report: dict) -> str:
    """Compact CI form: one line per skill, one summary line."""
    lines = [f"{r['name']}: {r['verdict']} policy={r['policy']}"
             for r in report["skills"]]
    s = report["summary"]
    lines.append(f"team-check: {s['scanned']} scanned, {s['block']} BLOCK, "
                 f"{s['blocked']} blocked, {s['unlisted']} unlisted, "
                 f"{s['caution']} CAUTION, {s['pass']} PASS — "
                 f"exit {report['exit_code']}")
    return "\n".join(lines)


# ------------------------------------------------------- HTML rendering
#
# Shareable, self-contained HTML views of a snapshot and of a diff
# (the blueprintcheck pattern): one file a team lead can hand to
# someone — these skills, these verdicts, this policy — with the
# date and the tool/engine versions that produced it. Only names
# are shown for the skills directory and the policy file (their
# final path component), never a full local path.

import html as _html


def _esc(text) -> str:
    return _html.escape(str(text), quote=True)


def _base(path) -> str:
    return Path(str(path)).name if path else "none"


_HTML_STYLE = (
    "<style>body{font:15px/1.55 -apple-system,'Segoe UI',Roboto,"
    "Helvetica,Arial,sans-serif;max-width:820px;margin:24px auto;"
    "padding:0 16px;color:#1c2733}"
    "table{border-collapse:collapse;width:100%}"
    "td,th{border:1px solid #d4dde4;padding:6px 8px;text-align:left;"
    "vertical-align:top}"
    ".PASS{color:#1d7a3a}.CAUTION{color:#9a6a00}.BLOCK{color:#b3261e}"
    "</style>")


def _html_head(title: str) -> list[str]:
    return ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
            f"<title>{_esc(title)}</title>", _HTML_STYLE, "</head><body>"]


def render_snapshot_html(record: dict) -> str:
    """HTML view of a skillsentry-verdicts/1 snapshot record (the
    dict `build_verdict_record` returns / `team snapshot` writes)."""
    from . import __version__ as _sentry_version
    skills = record["skills"]
    counts = {v: sum(1 for s in skills if s["verdict"] == v)
              for v in _VERDICT_VALUES}
    out = _html_head("SkillSentry team snapshot")
    out.append("<h1>SkillSentry team snapshot</h1>")
    out.append(
        f"<p>Recorded { _esc(record['recorded'])} by SkillSentry "
        f"{_sentry_version} (scan engine: {_esc(record['engine']['name'])} "
        f"{_esc(record['engine']['version'])}, unchanged). This file is "
        "self-contained: the skill set, its verdicts, and the policy "
        "they were judged under.</p>")
    out.append(f"<p>Skills directory: <code>"
               f"{_esc(_base(record['skills_dir']))}</code> — "
               f"{len(skills)} skill(s). Policy: <code>"
               f"{_esc(_base(record.get('policy')))}</code></p>")
    out.append("<table><tr><th>Skill</th><th>Verdict</th>"
               "<th>Policy status</th></tr>")
    for s in skills:
        out.append(f"<tr><td>{_esc(s['name'])}</td>"
                   f"<td class=\"{s['verdict']}\">{s['verdict']}</td>"
                   f"<td>{_esc(s['policy'])}</td></tr>")
    out.append("</table>")
    out.append(f"<p>Summary: {counts['PASS']} PASS, {counts['CAUTION']} "
               f"CAUTION, {counts['BLOCK']} BLOCK.</p>")
    out.append("<p>A PASS means no known-bad patterns were found in "
               "what was scanned — not that a skill is safe.</p>")
    out.append("<p>SkillSentry is free and open source (MIT): "
               "https://github.com/RakTikoo/skillsentry</p>")
    out.append("<p><small>Checked by <a href=\"https://raktikoo.github.io/"
               "tools/skillsentry/\">SkillSentry</a></small></p>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


def render_diff_html(report: dict) -> str:
    """HTML view of a team diff report (the dict `diff_verdicts`
    returns)."""
    from . import __version__ as _sentry_version
    out = _html_head("SkillSentry team diff")
    out.append("<h1>SkillSentry team diff</h1>")
    out.append(
        f"<p>Recorded {_esc(report['recorded'])} by SkillSentry "
        f"{_sentry_version} (scan engine: {_esc(report['engine']['name'])} "
        f"{_esc(report['engine']['version'])}, unchanged), against a "
        f"snapshot recorded {_esc(report['baseline_recorded'])}. This "
        "file is self-contained: what changed, per skill, and the "
        "policy both sides were judged under.</p>")
    out.append(f"<p>Skills directory: <code>"
               f"{_esc(_base(report['skills_dir']))}</code>. Policy: "
               f"<code>{_esc(_base(report.get('policy')))}</code></p>")
    out.append("<table><tr><th>Skill</th><th>Change</th><th>Verdict</th>"
               "<th>Policy status</th></tr>")
    for c in report["changes"]:
        if c["change"] == "changed":
            verdict = f"{c['verdict_before']} -&gt; {c['verdict_after']}"
            policy = f"{c['policy_before']} -&gt; {c['policy_after']}"
            cls = c["verdict_after"]
        else:
            verdict = _esc(c["verdict"])
            policy = _esc(c["policy"])
            cls = c["verdict"]
        out.append(f"<tr><td>{_esc(c['name'])}</td>"
                   f"<td>{c['change'].upper()}</td>"
                   f"<td class=\"{cls}\">{verdict}</td>"
                   f"<td>{policy}</td></tr>")
    out.append("</table>")
    s = report["summary"]
    out.append(f"<p>Summary: {s['compared']} compared — "
               f"{s['unchanged']} unchanged, {s['changed']} changed, "
               f"{s['added']} added, {s['removed']} removed.</p>")
    out.append("<p>SkillSentry is free and open source (MIT): "
               "https://github.com/RakTikoo/skillsentry</p>")
    out.append("<p><small>Checked by <a href=\"https://raktikoo.github.io/"
               "tools/skillsentry/\">SkillSentry</a></small></p>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


def render_diff_text(report: dict) -> str:
    lines: list[str] = []
    lines.append(f"SkillSentry team diff — {report['skills_dir']}")
    lines.append(f"Engine: {report['engine']['name']} {report['engine']['version']} (unchanged)")
    lines.append(f"Baseline recorded: {report['baseline_recorded']}")
    for c in report["changes"]:
        if c["change"] == "unchanged":
            lines.append(f"  {c['name']}: unchanged ({c['verdict']}, policy {c['policy']})")
        elif c["change"] == "added":
            lines.append(f"  {c['name']}: ADDED ({c['verdict']}, policy {c['policy']})")
        elif c["change"] == "removed":
            lines.append(f"  {c['name']}: REMOVED (was {c['verdict']}, policy {c['policy']})")
        else:
            lines.append(f"  {c['name']}: CHANGED verdict {c['verdict_before']} -> "
                         f"{c['verdict_after']}, policy {c['policy_before']} -> "
                         f"{c['policy_after']}")
    s = report["summary"]
    lines.append(f"Summary: {s['compared']} compared — {s['unchanged']} unchanged, "
                 f"{s['changed']} changed, {s['added']} added, {s['removed']} removed")
    return "\n".join(lines)
