"""The proof loop.

A remediation counts only if, on a fresh run of the UNCHANGED
scanner against the patched tree:
  1. the target finding is gone (same rule, same file) because the
     pattern is gone;
  2. no new finding appeared anywhere and the verdict did not get
     worse — the multiset of (rule, file, severity) after the patch
     must be a sub-multiset of the one before, with a strict decrease
     at every target. One named exception: a class may declare
     *consequence findings* — new CAUTION findings that are the
     engine's own awareness signal for the mechanism the fix installs
     (SECRET_TO_ENV's env read raises ENVIRON_SECRET_ACCESS). A
     consequence is never hidden: it is listed in the proof result
     and in every report. A BLOCK-severity consequence still fails;
  3. the diff used no scanner trick: no suppression/exception/
     allowlist markers in added lines, no exceptions file added, and
     no file deleted (deleting the flagged file is hiding, not
     fixing). New files are limited to the class's declared outputs
     (`.env.example` for SECRET_TO_ENV, `requirements.txt` for
     PIN_FETCH's move-to-manifest).

Anything else is a failed patch: the orchestrator reverts that
class's edits and reports the failure. A deterministic BLOCK can
never be cleared by this loop — quarantine/injection skills never
enter it.
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .classify import find_exceptions_files
from .engine import Engine, ScanResult
from .remediate import read_text

_SUPPRESSION_MARKERS = re.compile(
    r"skillscan-exceptions|skillscan:\s*(ignore|suppress|except)|#\s*nosec\b|#\s*noqa\b|"
    r"suppress(finding|ion)?\b|allowlist|exception\s+file", re.IGNORECASE)
_ALLOWED_ADDITIONS = {".env.example"}
_SEVERITY_RANK = {"PASS": 0, "CAUTION": 1, "BLOCK": 2}


@dataclass
class ProofResult:
    class_id: str
    proven: bool
    reasons: list = field(default_factory=list)
    consequences: list = field(default_factory=list)
    after: ScanResult | None = None


def tree_snapshot(root: Path) -> dict[str, bytes]:
    snap = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            snap[str(path.relative_to(root))] = path.read_bytes()
    return snap


def restore_snapshot(root: Path, snap: dict[str, bytes]) -> None:
    current = tree_snapshot(root)
    for rel in current:
        if rel not in snap:
            (root / rel).unlink()
    for rel, data in snap.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def diff_snapshots(before: dict[str, bytes], after: dict[str, bytes]) -> str:
    out = []
    for rel in sorted(set(before) | set(after)):
        b = before.get(rel)
        a = after.get(rel)
        if b == a:
            continue
        b_lines = b.decode("utf-8", errors="replace").splitlines() if b is not None else []
        a_lines = a.decode("utf-8", errors="replace").splitlines() if a is not None else []
        out.extend(difflib.unified_diff(b_lines, a_lines,
                                        fromfile=f"a/{rel}", tofile=f"b/{rel}", lineterm=""))
    return "\n".join(out)


def _finding_multiset(scan: ScanResult) -> Counter:
    return Counter(f.key() for f in scan.findings)


def check_proof(engine: Engine, before_scan: ScanResult, patched_root: Path,
                class_id: str, targets: list, before_snap: dict[str, bytes],
                after_snap: dict[str, bytes],
                allowed_new_rules: set[str] | None = None,
                allowed_new_files: set[str] | None = None) -> ProofResult:
    """targets: list of (rule, file) the class claims to have patched."""
    reasons: list[str] = []
    consequences: list[str] = []
    allowed_new_rules = allowed_new_rules or set()
    allowed_new_files = allowed_new_files if allowed_new_files is not None \
        else set(_ALLOWED_ADDITIONS)
    after_scan = engine.scan(patched_root)

    before_counts = _finding_multiset(before_scan)
    after_counts = _finding_multiset(after_scan)

    # (2) no new findings anywhere; verdict not worse. Declared
    # consequence findings (CAUTION only) are recorded, not failed.
    for key, n in after_counts.items():
        if n > before_counts.get(key, 0):
            if key[0] in allowed_new_rules and key[2] == "caution":
                consequences.append(
                    f"consequence finding (declared for {class_id}): "
                    f"{key[0]} in {key[1]} — the engine's awareness signal "
                    "for the mechanism this fix installs; reported, not hidden")
            else:
                reasons.append(f"new finding appeared: {key[0]} in {key[1]} ({key[2]})")
    if _SEVERITY_RANK[after_scan.verdict] > _SEVERITY_RANK[before_scan.verdict]:
        reasons.append(f"verdict got worse: {before_scan.verdict} -> {after_scan.verdict}")

    # (1) every target actually gone (count strictly decreased).
    for rule, file in targets:
        before_n = sum(n for (r, f, _s), n in before_counts.items() if r == rule and f == file)
        after_n = sum(n for (r, f, _s), n in after_counts.items() if r == rule and f == file)
        if after_n >= before_n:
            reasons.append(f"target finding still present: {rule} in {file}")

    # (3a) no file deleted; additions only from the allowed set.
    for rel in before_snap:
        if rel not in after_snap:
            reasons.append(f"file deleted by the patch: {rel} (deletion is hiding, not fixing)")
    for rel in after_snap:
        if rel not in before_snap and rel not in allowed_new_files:
            reasons.append(f"unexpected new file added by the patch: {rel}")

    # (3b) no suppression markers in added lines.
    diff = diff_snapshots(before_snap, after_snap)
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            if _SUPPRESSION_MARKERS.search(line):
                reasons.append(f"suppression marker in added line: {line.strip()[:120]}")
                break

    # (3c) no exceptions file appeared.
    if not find_exceptions_files(Path(before_scan.target)) and find_exceptions_files(patched_root):
        reasons.append("an exceptions file appeared in the patched tree")

    return ProofResult(class_id=class_id, proven=not reasons, reasons=reasons,
                       consequences=consequences, after=after_scan)
