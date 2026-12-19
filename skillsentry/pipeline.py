"""The pipeline: scan → gate → classify → patch (on a copy) →
re-prove per class → report → optionally pin.

The original tree is never edited. Each class runs against the
working copy, is proved by a fresh run of the unchanged scanner, and
is reverted alone if its proof fails.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from .claims import claim_scope
from .classify import Classification, FLAG_ONLY_SUGGESTIONS
from .engine import Engine
from .lockfile import build_lock
from .proof import check_proof, diff_snapshots, restore_snapshot, tree_snapshot
from .provenance import evaluate_gate
from .remediate import Evidence, get_remediators
from datetime import date

CLASS_ORDER = ["PIN_FETCH", "SECRET_TO_ENV", "SCOPE_MCP", "NARROW_PATHS", "DECONCEAL", "PIN_DEPS"]
BEHAVIOUR_LABEL = "pattern removed — behaviour UNVERIFIED"

# Per-class proof allowances (see proof.py). Consequence findings are
# declared, reported, never hidden; new files are the class's named
# outputs only.
CLASS_PROOF_TERMS = {
    "SECRET_TO_ENV": {"allowed_new_rules": {"ENVIRON_SECRET_ACCESS"},
                      "allowed_new_files": {".env.example"}},
    "PIN_FETCH": {"allowed_new_files": {"requirements.txt"}},
}


def _finding_dict(f) -> dict:
    return {"rule": f.rule, "severity": f.severity, "file": f.file, "line": f.line,
            "reason": f.reason, "evidence": f.evidence}


def base_report(engine: Engine, root: Path) -> tuple[dict, object, Classification, dict]:
    scan = engine.scan(root)
    classification = Classification(scan)
    gate = evaluate_gate(root, engine)
    report = {
        "skill": gate["name"],
        "path": str(root),
        "engine": {"name": "SkillScan", "version": engine.version},
        "verdict_before": scan.verdict,
        "gate": gate,
        "claim_scope": claim_scope(date.today().isoformat()),
    }
    # Unremediable-BLOCK guard: SkillSentry patches a skill only when
    # every BLOCK it carries is one a remediation class answers.
    # Patching the toppings on a skill whose BLOCK stands is how a
    # bad skill gets laundered into a "partially fixed" one.
    unremediable_blocks = [f for f in classification.flag_only
                           if f.severity == "block"]
    if classification.quarantined:
        report["bucket"] = "quarantine"
    elif classification.injection_blocked:
        report["bucket"] = "injection-block"
    elif gate["block"]:
        report["bucket"] = "provenance-block"
    elif unremediable_blocks:
        report["bucket"] = "blocked"
        report["unremediable_blocks"] = [_finding_dict(f)
                                         for f in unremediable_blocks]
    else:
        report["bucket"] = "open"
    report["combination_quarantine"] = classification.combination_reasons
    report["quarantine_findings"] = [_finding_dict(f) for f in classification.quarantine_findings]
    report["injection_findings"] = [_finding_dict(f) for f in classification.injection_findings]
    report["flags"] = [
        {"rule": f.rule, "severity": f.severity, "file": f.file, "line": f.line,
         "suggestion": FLAG_ONLY_SUGGESTIONS.get(
             f.rule, "No mechanical fix is offered for this finding in v0.1; a human should review it.")}
        for f in classification.flag_only]
    return report, scan, classification, gate


def scan_skill(engine: Engine, root: Path) -> dict:
    report, _scan, _cls, _gate = base_report(engine, root)
    report["verdict_after"] = report["verdict_before"]
    return report


def remediate_skill(engine: Engine, root: Path, out_root: Path,
                    evidence: Evidence, store: Path | None = None,
                    pin: bool = False) -> dict:
    root = root.resolve()
    report, scan, classification, gate = base_report(engine, root)
    report["classes"] = []
    if report["bucket"] != "open":
        report["verdict_after"] = report["verdict_before"]
        report["note"] = {
            "quarantine": "Quarantined: nothing was patched, and nothing will be. "
                          "A stealer with its send deleted is a stealer that re-scans clean.",
            "injection-block": "Visible-prose injection routes to BLOCK with the offending "
                               "text shown (see injection_findings). Never auto-fixed.",
            "provenance-block": f"Provenance gate BLOCK: {gate['block']}",
            "blocked": "This skill carries a BLOCK finding no remediation class "
                       "answers (see unremediable_blocks). SkillSentry does not "
                       "patch the rest of a skill whose BLOCK stands — a human "
                       "reviews the whole skill.",
        }[report["bucket"]]
        return report

    if out_root.exists():
        shutil.rmtree(out_root)
    shutil.copytree(root, out_root, symlinks=True)
    report["patched_copy"] = str(out_root)

    remediators = get_remediators()
    if "DECONCEAL" in remediators:
        remediators["DECONCEAL"].engine = engine

    current_scan = engine.scan(out_root)
    for class_id in CLASS_ORDER:
        cls = Classification(current_scan)
        findings = cls.by_class.get(class_id, [])
        if not findings:
            continue
        remediator = remediators[class_id]
        before_snap = tree_snapshot(out_root)
        result = remediator.run(out_root, findings, evidence, scan=current_scan)
        entry = {"class": class_id,
                 "outcomes": [{"rule": o.rule, "file": o.file, "line": o.line,
                               "status": o.status, "detail": o.detail}
                              for o in result.outcomes],
                 "notes": result.notes}
        patched_targets = [(o.rule, o.file) for o in result.patched]
        if patched_targets:
            after_snap = tree_snapshot(out_root)
            entry["diff"] = diff_snapshots(before_snap, after_snap)
            proof = check_proof(engine, current_scan, out_root, class_id,
                                patched_targets, before_snap, after_snap,
                                **CLASS_PROOF_TERMS.get(class_id, {}))
            entry["proof"] = {"proven": proof.proven, "reasons": proof.reasons,
                              "consequences": proof.consequences}
            if proof.proven:
                current_scan = proof.after
                for outcome in entry["outcomes"]:
                    if outcome["status"] == "patched":
                        outcome["detail"] += f" [{BEHAVIOUR_LABEL}]"
            else:
                restore_snapshot(out_root, before_snap)
                for outcome in entry["outcomes"]:
                    if outcome["status"] == "patched":
                        outcome["status"] = "failed-proof"
                        outcome["detail"] += (" — PROOF FAILED and the patch was reverted: "
                                               + "; ".join(proof.reasons))
        report["classes"].append(entry)

    final_scan = engine.scan(out_root)
    report["verdict_after"] = final_scan.verdict
    if pin:
        outcome = build_lock(engine, out_root, store)
        if outcome.ok:
            report["pin"] = {"lock": str(outcome.lock_path),
                             "tree_hash": outcome.lock["tree_hash"],
                             "claim": outcome.lock["claim_scope"]["asserts"]}
        else:
            report["pin"] = {"refusals": outcome.refusals}
    return report
