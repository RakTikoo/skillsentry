"""The guard agent: inventory → scan → remediate (proven only) →
pin → report, over every skill installed in a directory, plus the
watch loop that re-runs a cycle when content changes.

This is the agentic layer over the phase-1 pipeline. One guard
cycle, per skill:

  1. **Inventory** the immediate subdirectories of the skills dir.
  2. **Skip** a skill whose content hash matches the guard state and
     whose pin (if any) is not past its re-verify-by date — an
     unchanged skill is not re-scanned. Two cheap *local* checks run
     every cycle regardless (no engine): an exceptions file in the
     tree (voids pin/badge, red-team A7) and pin expiry.
  3. **Process** new / changed / overdue skills through the existing
     pipeline: scan with the unchanged engine, classify, and — only
     for the *open* bucket — remediate on a staged copy. The
     pipeline's per-class proof loop is the only path by which a
     patch is applied: a class whose proof fails is reverted inside
     the copy by the pipeline itself and never reaches the tree.
  4. **Promote** the staged copy into the installed tree only when
     at least one class was proven. Quarantined, injection-blocked,
     provenance-blocked, and unremediable-BLOCK skills are never
     touched — they are listed, with reasons, for a human.
  5. **Pin** the resulting tree via `build_lock` (the engine's
     pinwatch, wrapped by skill.lock) and record the outcome.
  6. **Report** JSON + text: new / changed / clean / unchanged /
     removed skills, remediations with before → after verdicts,
     quarantines, re-verifications (due/overdue), and everything
     that needs a human.

The state hash below is a *change-detection* fingerprint for the
agent's own bookkeeping. It is NOT a pin: pins remain the engine's
pinwatch, consumed by skill.lock exactly as before. The agent
contains no scanner and no remediation logic of its own — it
orchestrates the existing pipeline, lockfile, and classifier, and
inherits every hard rule: a deterministic BLOCK is never cleared or
softened, malicious skills are quarantined never cleaned, an
exceptions file voids the pin.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
from datetime import date, datetime, timezone
from pathlib import Path

from .claims import claim_scope, claim_scope_text
from .classify import find_exceptions_files
from .engine import Engine, EngineError
from .lockfile import build_lock, load_lock
from .pipeline import remediate_skill
from .provenance import skill_identity
from .remediate import Evidence

STATE_FORMAT = "skillsentry-guard-state/1"
REPORT_FORMAT = "skillsentry-guard-report/1"


# ---------------------------------------------------------------- inventory

def tree_content_hash(root: Path) -> str:
    """Deterministic fingerprint of a skill tree for change
    detection (paths, permission bits, file bytes, symlink targets).
    Bookkeeping only — the security pin is pinwatch's, in the lock."""
    h = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=str):
        rel = str(path.relative_to(root))
        if path.is_symlink():
            h.update(f"L {rel} -> {os.readlink(path)}\n".encode())
        elif path.is_dir():
            h.update(f"D {rel}\n".encode())
        elif path.is_file():
            h.update(f"F {rel} {oct(path.stat().st_mode & 0o7777)} ".encode())
            h.update(hashlib.sha256(path.read_bytes()).digest())
            h.update(b"\n")
    return h.hexdigest()


def inventory(skills_dir: Path, skip: set[Path] | None = None) -> list[Path]:
    """Every immediate subdirectory of the skills dir is an installed
    skill. Hidden dirs and the guard's own scratch/store dirs (when
    they live inside the skills dir) are skipped."""
    skip = {p.resolve() for p in (skip or set())}
    found = []
    for child in sorted(skills_dir.iterdir(), key=lambda p: p.name):
        if not child.is_dir() or child.name.startswith("."):
            continue
        if child.resolve() in skip:
            continue
        found.append(child)
    return found


# ---------------------------------------------------------------- state

def default_state_path(store: Path) -> Path:
    return store / "guard-state.json"


def load_state(state_path: Path) -> dict:
    if state_path.is_file():
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            if data.get("format") == STATE_FORMAT:
                return data
        except (json.JSONDecodeError, OSError):
            pass
    return {"format": STATE_FORMAT, "skills": {}}


def save_state(state_path: Path, state: dict) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    tmp.replace(state_path)


def find_lock(store: Path, root: Path) -> tuple[Path, dict] | tuple[None, None]:
    """The lock in the store that belongs to this skill tree, if any
    (matched on the identity the tree declares, or its dir name)."""
    identity = skill_identity(root)
    for lock_path in sorted(store.glob("*.lock.json")):
        try:
            lock = load_lock(lock_path)
        except (ValueError, json.JSONDecodeError, OSError):
            continue
        skill = lock.get("skill", {})
        if skill.get("name") == identity["name"] or skill.get("dir") == root.name:
            return lock_path, lock
    return None, None


# ---------------------------------------------------------------- promotion

def _promote(staging: Path, target: Path, scratch: Path) -> None:
    """Swap the proven staged copy into the installed tree. The
    original is moved aside first and restored if the swap fails;
    it is deleted only once the staged copy is fully in place."""
    backup = scratch / (target.name + ".guard-backup")
    if backup.exists():
        shutil.rmtree(backup)
    shutil.move(str(target), str(backup))
    try:
        shutil.move(str(staging), str(target))
    except Exception:
        shutil.move(str(backup), str(target))
        raise
    shutil.rmtree(backup)


# ---------------------------------------------------------------- the cycle

def run_guard_cycle(engine: Engine, skills_dir: Path, store: Path,
                    evidence: Evidence | None = None,
                    state_path: Path | None = None,
                    out_dir: Path | None = None,
                    today: date | None = None,
                    now: datetime | None = None,
                    report_only: bool = False) -> dict:
    """Run one guard cycle over every skill in `skills_dir`.

    Writes the JSON + text report into `out_dir` (default
    `<store>/guard-reports/`) and returns the report dict.
    `report_only=True` scans and reports what the agent *would* do
    but promotes nothing and writes no pins.
    """
    today = today or date.today()
    now = now or datetime.now(timezone.utc)
    evidence = evidence if evidence is not None else Evidence()
    skills_dir = skills_dir.resolve()
    store = store.resolve()
    state_path = state_path or default_state_path(store)
    out_dir = out_dir or (store / "guard-reports")
    scratch = store / "guard-staging"
    state = load_state(state_path)
    old_entries: dict = state.get("skills", {})

    report: dict = {
        "format": REPORT_FORMAT,
        "agent": "guard",
        "mode": "report-only" if report_only else "apply",
        "skills_dir": str(skills_dir),
        "engine": {"name": "SkillScan", "version": engine.version},
        "started": now.isoformat(),
        "claim_scope": claim_scope(today.isoformat()),
        "new": [], "changed": [], "unchanged": [], "removed": [],
        "clean": [], "remediated": [], "quarantined": [],
        "reverified": [], "needs_human": [], "errors": [],
    }

    def needs_human(skill: str, kind: str, detail: str) -> None:
        report["needs_human"].append({"skill": skill, "kind": kind, "detail": detail})

    skills = inventory(skills_dir, skip={store, scratch, state_path.parent})
    seen: set[str] = set()
    new_entries: dict = {}
    scanned_count = 0

    for root in skills:
        key = str(root)
        seen.add(key)
        name = skill_identity(root)["name"]
        prev = old_entries.get(key)
        try:
            content_hash = tree_content_hash(root)
        except OSError as exc:
            report["errors"].append({"skill": name, "detail": f"cannot fingerprint tree: {exc}"})
            continue

        lock_path, lock = find_lock(store, root)
        overdue = bool(lock) and today.isoformat() > lock["re_verify_by"]
        changed = prev is None or prev.get("content_hash") != content_hash
        if prev is None:
            report["new"].append(name)
        elif changed:
            report["changed"].append(name)

        # Cheap local check, every cycle (no engine): an exceptions
        # file voids the pin and means scan results may be suppressed,
        # so the agent neither remediates nor pins such a tree — a
        # human decides. The skill is re-reported every cycle while
        # the file is present; it is never silently dropped.
        exceptions = find_exceptions_files(root)
        if exceptions:
            needs_human(name, "exceptions-file",
                        f"exceptions file present ({', '.join(exceptions)}): the pin and any "
                        "badge are VOID (red-team A7) and scan results may be suppressed; "
                        "the agent did not remediate or pin this tree")
            new_entries[key] = _state_entry(name, content_hash, prev, lock_path, lock, now)
            continue

        if not changed and not overdue:
            report["unchanged"].append(name)
            new_entries[key] = _state_entry(name, content_hash, prev, lock_path, lock, now)
            continue

        # ---- process: new / changed / overdue ----------------------
        entry: dict = {"skill": name, "path": str(root),
                       "verdict_before": None, "verdict_after": None}
        staging = scratch / root.name
        scanned_count += 1
        try:
            rem = remediate_skill(engine, root, staging, evidence,
                                  store=store, pin=False)
        except EngineError as exc:
            report["errors"].append({"skill": name, "detail": str(exc)})
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
            continue
        entry["verdict_before"] = rem["verdict_before"]
        entry["verdict_after"] = rem["verdict_after"]
        bucket = rem.get("bucket", "open")
        was_reverified = lock is not None
        proven: list[dict] = []
        if bucket == "quarantine":
            findings = rem.get("quarantine_findings", [])
            report["quarantined"].append({
                "skill": name, "verdict": rem["verdict_before"],
                "combination_quarantine": rem.get("combination_quarantine", []),
                "findings": findings})
            needs_human(name, "quarantine",
                        "quarantined by the classifier ("
                        + ", ".join(sorted({f["rule"] for f in findings}))
                        + "); left completely untouched — a human decides its fate")
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
        elif bucket != "open":
            detail = rem.get("note", f"bucket: {bucket}")
            needs_human(name, bucket, detail)
            for f in rem.get("injection_findings", []):
                needs_human(name, "injection-finding",
                            f"{f['rule']} — {f['file']}:{f['line']}: {f['evidence'][:200]}")
            for f in rem.get("unremediable_blocks", []):
                needs_human(name, "unremediable-block",
                            f"{f['rule']} — {f['file']}:{f['line']}: {f['reason']}")
            if staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
        else:
            for class_entry in rem.get("classes", []):
                for outcome in class_entry.get("outcomes", []):
                    record = {"class": class_entry["class"], **outcome,
                              "proof": class_entry.get("proof")}
                    if outcome["status"] == "patched":
                        proven.append(record)
                    elif outcome["status"] == "failed-proof":
                        needs_human(name, "proof-failed",
                                    f"{class_entry['class']} {outcome['rule']} — "
                                    f"{outcome['file']}:{outcome['line']}: {outcome['detail']}")
                    elif outcome["status"] == "abstained":
                        needs_human(name, "abstained",
                                    f"{class_entry['class']} {outcome['rule']} — "
                                    f"{outcome['file']}:{outcome['line']}: {outcome['detail']}")
            for flag in rem.get("flags", []):
                needs_human(name, "flag-only",
                            f"{flag['rule']} — {flag['file']}:{flag['line']}: "
                            f"{flag['suggestion']}")
            promoted = False
            if proven and not report_only:
                _promote(staging, root, scratch)
                promoted = True
                content_hash = tree_content_hash(root)
            elif staging.exists():
                shutil.rmtree(staging, ignore_errors=True)
            if proven:
                report["remediated"].append({
                    "skill": name,
                    "verdict_before": rem["verdict_before"],
                    "verdict_after": rem["verdict_after"],
                    "applied": proven,
                    "promoted": promoted,
                    "note": "pattern removed — behaviour UNVERIFIED"
                            + ("" if promoted else " (report-only: staged copy discarded, "
                                                    "tree left as found)")})
            elif (rem["verdict_after"] == "PASS" and not rem.get("flags")
                    and not rem.get("classes")):
                report["clean"].append({"skill": name, "verdict": rem["verdict_after"]})

            # ---- pin the resulting tree ----------------------------
            if not report_only:
                outcome = build_lock(engine, root, store, today=today)
                if outcome.ok:
                    lock_path, lock = outcome.lock_path, outcome.lock
                    entry["pin"] = {"lock": str(lock_path),
                                    "tree_hash": lock["tree_hash"],
                                    "re_verify_by": lock["re_verify_by"]}
                else:
                    entry["pin"] = {"refusals": outcome.refusals}
                    for refusal in outcome.refusals:
                        needs_human(name, "pin-refused", refusal)
        if was_reverified:
            report["reverified"].append({
                "skill": name,
                "was_overdue": overdue,
                "previous_re_verify_by": old_entries.get(key, {}).get("re_verify_by"),
                "re_verify_by": lock["re_verify_by"] if lock else None,
                "verdict": entry["verdict_after"]})
        if "pin" in entry:
            report.setdefault("pins", []).append({"skill": name, **entry["pin"]})
        new_entries[key] = _state_entry(
            name, content_hash, prev, lock_path, lock, now,
            verdict=entry["verdict_after"], bucket=bucket)

    for key, prev in old_entries.items():
        if key not in seen:
            report["removed"].append(prev.get("name", key))

    report["summary"] = {
        "inventoried": len(skills),
        "scanned": scanned_count,
        "unchanged": len(report["unchanged"]),
        "new": len(report["new"]),
        "changed": len(report["changed"]),
        "removed": len(report["removed"]),
        "clean": len(report["clean"]),
        "remediated": len(report["remediated"]),
        "quarantined": len(report["quarantined"]),
        "reverified": len(report["reverified"]),
        "needs_human": len(report["needs_human"]),
        "errors": len(report["errors"]),
    }
    report["finished"] = datetime.now(timezone.utc).isoformat()

    state["skills"] = new_entries
    state["last_cycle"] = report["finished"]
    if not report_only:
        save_state(state_path, state)

    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = now.strftime("%Y%m%dT%H%M%S.%fZ")
    report["report_files"] = {"json": str(out_dir / f"guard-{stamp}.json"),
                              "text": str(out_dir / f"guard-{stamp}.txt")}
    (out_dir / f"guard-{stamp}.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / f"guard-{stamp}.txt").write_text(
        render_guard_text(report) + "\n", encoding="utf-8")
    return report


def _state_entry(name: str, content_hash: str, prev: dict | None,
                 lock_path: Path | None, lock: dict | None, now: datetime,
                 verdict: str | None = None, bucket: str | None = None) -> dict:
    entry = dict(prev or {})
    entry.update({
        "name": name,
        "content_hash": content_hash,
        "lock": str(lock_path) if lock_path else entry.get("lock"),
        "re_verify_by": lock["re_verify_by"] if lock else entry.get("re_verify_by"),
        "last_cycle": now.isoformat(),
    })
    if verdict is not None:
        entry["verdict"] = verdict
    if bucket is not None:
        entry["bucket"] = bucket
    return entry


# ---------------------------------------------------------------- watch loop

def cycle_needed(skills_dir: Path, store: Path,
                 state_path: Path | None = None,
                 today: date | None = None) -> bool:
    """Cheap local trigger check (no engine): True when any skill was
    added / removed / changed, or any recorded pin is past its
    re-verify-by date."""
    today = today or date.today()
    skills_dir = Path(skills_dir).resolve()
    store = Path(store).resolve()
    state_path = state_path or default_state_path(store)
    state = load_state(state_path)
    entries: dict = state.get("skills", {})
    scratch = store / "guard-staging"
    skills = inventory(skills_dir, skip={store, scratch, state_path.parent})
    if {str(s) for s in skills} != set(entries):
        return True
    for root in skills:
        entry = entries.get(str(root), {})
        if entry.get("content_hash") != tree_content_hash(root):
            return True
        re_verify_by = entry.get("re_verify_by")
        if re_verify_by and today.isoformat() > re_verify_by:
            return True
    return False


def watch_loop(engine: Engine, skills_dir: Path, store: Path,
               interval: float = 30.0,
               evidence: Evidence | None = None,
               state_path: Path | None = None,
               out_dir: Path | None = None,
               max_polls: int | None = None,
               sleep=time.sleep,
               on_cycle=None) -> int:
    """Run a guard cycle now, then poll: a new cycle runs only when
    `cycle_needed` says something changed or a pin came due.
    Returns the number of cycles run. Ctrl-C propagates as
    KeyboardInterrupt for the caller to end cleanly."""
    cycles = 0

    def _cycle() -> None:
        nonlocal cycles
        report = run_guard_cycle(engine, skills_dir, store, evidence=evidence,
                                 state_path=state_path, out_dir=out_dir)
        cycles += 1
        if on_cycle is not None:
            on_cycle(report)

    _cycle()
    polls = 0
    while max_polls is None or polls < max_polls:
        sleep(interval)
        polls += 1
        if cycle_needed(skills_dir, store, state_path=state_path):
            _cycle()
    return cycles


# ---------------------------------------------------------------- rendering

def render_guard_text(report: dict) -> str:
    lines: list[str] = []
    lines.append(f"SkillSentry guard report — {report['skills_dir']}")
    lines.append(f"Engine: {report['engine']['name']} {report['engine']['version']} (unchanged)")
    lines.append(f"Mode: {report['mode']}   Started: {report['started']}")
    s = report["summary"]
    lines.append(f"Inventoried {s['inventoried']} skill(s): {s['scanned']} scanned, "
                 f"{s['unchanged']} unchanged (not re-scanned), {s['new']} new, "
                 f"{s['changed']} changed, {s['removed']} removed")
    lines.append(f"Outcome: {s['clean']} clean, {s['remediated']} remediated, "
                 f"{s['quarantined']} quarantined, {s['reverified']} re-verified, "
                 f"{s['needs_human']} item(s) need a human, {s['errors']} error(s)")

    if report["clean"]:
        lines.append("")
        lines.append("Clean (scanned, nothing to fix, pin updated):")
        for item in report["clean"]:
            lines.append(f"  {item['skill']} — verdict {item['verdict']}")
    if report["remediated"]:
        lines.append("")
        lines.append("Remediated (proven by re-scan, then applied):")
        for item in report["remediated"]:
            lines.append(f"  {item['skill']}: {item['verdict_before']} -> {item['verdict_after']}"
                         f"  [{item['note']}]")
            for applied in item["applied"]:
                lines.append(f"    [{applied['class']}] {applied['rule']} — "
                             f"{applied['file']}:{applied['line']}")
    if report["quarantined"]:
        lines.append("")
        lines.append("QUARANTINED — left completely untouched (never cleaned):")
        for item in report["quarantined"]:
            rules = ", ".join(sorted({f["rule"] for f in item["findings"]}))
            lines.append(f"  {item['skill']} — verdict {item['verdict']} ({rules})")
            for reason in item["combination_quarantine"]:
                lines.append(f"    combination: {reason}")
    if report["reverified"]:
        lines.append("")
        lines.append("Re-verified against existing pins:")
        for item in report["reverified"]:
            due = "OVERDUE" if item["was_overdue"] else "due (content changed)"
            lines.append(f"  {item['skill']} — {due}; re-verify-by now "
                         f"{item['re_verify_by']}; verdict {item['verdict']}")
    if report["needs_human"]:
        lines.append("")
        lines.append("Needs a human:")
        for item in report["needs_human"]:
            lines.append(f"  [{item['kind']}] {item['skill']}: {item['detail']}")
    if report["errors"]:
        lines.append("")
        lines.append("Errors:")
        for item in report["errors"]:
            lines.append(f"  {item['skill']}: {item['detail']}")
    if report["removed"]:
        lines.append("")
        lines.append(f"Removed since last cycle: {', '.join(report['removed'])}")
    lines.append("")
    lines.append(claim_scope_text(report["claim_scope"]))
    lines.append("A PASS means no known-bad patterns were found in what was scanned — "
                 "not that a skill is safe.")
    return "\n".join(lines)


def guard_exit_code(report: dict) -> int:
    """Mirror the engine's exit semantics at the fleet level:
    2 = a quarantine or BLOCK outcome stands, 1 = a human is needed
    or a CAUTION stands, 3 = the cycle itself errored, 0 = clean."""
    if report["quarantined"]:
        return 2
    for item in report["remediated"]:
        if item["verdict_after"] == "BLOCK":
            return 2
    if report["needs_human"]:
        return 1
    if report["errors"]:
        return 3
    return 0
