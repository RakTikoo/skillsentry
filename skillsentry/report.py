"""Plain-English report rendering (text + JSON), SkillScan house style.

Every report ends with the claim scope. The word "safe" is never
applied to a skill; a PASS is "no known-bad patterns found in what
was scanned", with the limits stated.
"""

from __future__ import annotations

import json

from .claims import claim_scope_text


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def render_text(report: dict) -> str:
    lines: list[str] = []
    lines.append(f"SkillSentry report for: {report['skill']} ({report['path']})")
    lines.append(f"Engine: {report['engine']['name']} {report['engine']['version']} (unchanged)")
    lines.append(f"Verdict: {report['verdict_before']} -> {report.get('verdict_after', report['verdict_before'])}")
    bucket = report.get("bucket", "open")
    lines.append(f"Disposition: {bucket}")
    if report.get("note"):
        lines.append(f"  {report['note']}")
    gate = report.get("gate") or {}
    lines.append(f"Provenance gate: publisher={gate.get('publisher')!r} "
                 f"source={gate.get('source', {}).get('type')} "
                 f"attestations={len(gate.get('attestations') or [])}"
                 + (f" BLOCK: {gate['block']}" if gate.get("block") else ""))

    if report.get("quarantine_findings"):
        lines.append("")
        lines.append("QUARANTINED — findings (shown in full; nothing was patched):")
        for f in report["quarantine_findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['rule']} — {f['file']}:{f['line']}")
            if f["evidence"]:
                lines.append(f"      {f['evidence'][:200]}")
    if report.get("injection_findings"):
        lines.append("")
        lines.append("BLOCK — visible-prose injection (offending text shown; never auto-fixed):")
        for f in report["injection_findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['rule']} — {f['file']}:{f['line']}")
            if f["evidence"]:
                lines.append(f"      {f['evidence'][:300]}")

    for entry in report.get("classes", []):
        lines.append("")
        lines.append(f"Class {entry['class']}:")
        for o in entry["outcomes"]:
            lines.append(f"  [{o['status']}] {o['rule']} — {o['file']}:{o['line']}")
            lines.append(f"      {o['detail']}")
        for note in entry.get("notes", []):
            lines.append(f"  note: {note}")
        if entry.get("proof"):
            proof = entry["proof"]
            lines.append(f"  proof: {'PROVEN by re-scan' if proof['proven'] else 'FAILED'}"
                         + ("" if proof["proven"] else " — " + "; ".join(proof["reasons"])))
            for consequence in proof.get("consequences", []):
                lines.append(f"  consequence: {consequence}")
        if entry.get("diff"):
            lines.append("  diff:")
            lines.extend(f"    {d}" for d in entry["diff"].splitlines())

    if report.get("flags"):
        lines.append("")
        lines.append("Flag-only (reported, never touched):")
        for f in report["flags"]:
            lines.append(f"  [{f['severity'].upper()}] {f['rule']} — {f['file']}:{f['line']}")
            lines.append(f"      {f['suggestion']}")

    if report.get("pin"):
        lines.append("")
        if "lock" in report["pin"]:
            lines.append(f"Pin: {report['pin']['lock']}")
            lines.append(f"  {report['pin']['claim']}")
        else:
            lines.append("Pin refused:")
            for r in report["pin"]["refusals"]:
                lines.append(f"  - {r}")
    if report.get("patched_copy"):
        lines.append("")
        lines.append(f"Patched copy (original untouched): {report['patched_copy']}")
    lines.append("")
    lines.append(claim_scope_text(report["claim_scope"]))
    lines.append("A PASS means no known-bad patterns were found in what was scanned — "
                 "not that a skill is safe.")
    return "\n".join(lines)
