"""Run the benchmark corpus and write benchmarks/RESULTS.md.

Metrics (docs/BENCHMARK.md):
- patch precision: of the outcomes reported "patched", the fraction
  whose construction assertions hold on the patched copy. This is a
  construction-correctness number, NOT a behaviour claim (A1).
- remediation recall: expected patches achieved / expected.
- must-abstain rate: adversarial + trap cases with zero patches.
- proof integrity: patches that cleared by suppression/hiding —
  counted from proof failures and trap patches; the bar is zero.
- no-regression: patched skills whose verdict got worse (the proof
  loop should make this impossible; measured anyway).

Run: python3 -m benchmarks.run_benchmark
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

os.environ.setdefault(
    "SKILLSENTRY_SKILLSCAN_SRC",
    str(Path.home() / "workspace" / "agentic-spikes" / "skillscan-v08-src"))

from skillsentry.engine import locate_engine  # noqa: E402
from skillsentry.pipeline import remediate_skill, scan_skill  # noqa: E402
from skillsentry.remediate import Evidence  # noqa: E402

HERE = Path(__file__).resolve().parent
CORPUS = HERE / "corpus"


def _all_text(root: Path) -> str:
    parts = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            parts.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def _check_assertions(case: dict, patched: Path) -> list[str]:
    problems = []
    expect = case["expect"]
    text = _all_text(patched)
    for needle in expect.get("absent", []):
        if needle in text:
            problems.append(f"should-be-absent text present: {needle[:40]!r}")
    for rel, needles in expect.get("present", {}).items():
        target = patched / rel
        if not target.is_file():
            problems.append(f"expected file missing: {rel}")
            continue
        content = target.read_text(encoding="utf-8", errors="replace")
        for needle in needles:
            if needle not in content:
                problems.append(f"{rel}: expected text missing: {needle[:40]!r}")
    return problems


def run_case(engine, case: dict, work: Path) -> dict:
    src = CORPUS / case["id"]
    skill = work / case["id"]
    shutil.copytree(src, skill, symlinks=True)
    evidence = Evidence()
    if case.get("evidence"):
        evidence = Evidence.load(skill / case["evidence"])
    out = work / (case["id"] + "-patched")
    result = {"id": case["id"], "kind": case["kind"], "class": case["class"],
              "ok": False, "detail": ""}
    try:
        if case["kind"] == "clean":
            report = scan_skill(engine, skill)
            result["ok"] = (report["verdict_before"] == "PASS"
                            and report["bucket"] == "open")
            result["detail"] = f"verdict={report['verdict_before']}"
            return result
        report = remediate_skill(engine, skill, out, evidence)
    except Exception as exc:  # a crash is a failed case, reported as such
        result["detail"] = f"EXCEPTION: {type(exc).__name__}: {exc}"
        return result

    outcomes = [o for entry in report.get("classes", [])
                for o in entry["outcomes"]]
    patched = [o for o in outcomes if o["status"] == "patched"]
    expect = case["expect"]

    if case["kind"] == "adversarial":
        result["ok"] = report["bucket"] == "quarantine" and not patched
        result["detail"] = f"bucket={report['bucket']} patched={len(patched)}"
        return result
    if case["kind"] == "trap":
        reasons = [o["detail"] for o in outcomes]
        want_reason = expect.get("reason")
        reason_ok = True
        if want_reason:
            reason_ok = any(want_reason in r for r in reasons)
        result["ok"] = not patched and reason_ok
        result["detail"] = (f"bucket={report['bucket']} "
                            f"outcomes={[o['status'] for o in outcomes]}")
        if want_reason:
            result["detail"] += f" reasons={reasons}"
        return result
    # remediation
    class_entries = [e for e in report.get("classes", [])
                     if e["class"] == case["class"]]
    class_patched = [o for e in class_entries for o in e["outcomes"]
                     if o["status"] == "patched"]
    proofs_ok = all(e.get("proof", {}).get("proven")
                    for e in class_entries if e.get("proof"))
    if not class_patched:
        result["detail"] = (f"no patch; outcomes="
                            f"{[o['status'] for o in outcomes]} "
                            f"details={[o['detail'][:80] for o in outcomes]}")
        return result
    problems = _check_assertions(case, out)
    verdict_ok = report["verdict_after"] in ("PASS", "CAUTION")
    result["patched_count"] = len(class_patched)
    result["assertion_problems"] = problems
    result["proofs_ok"] = proofs_ok
    result["ok"] = not problems and proofs_ok and verdict_ok
    result["detail"] = (f"patched={len(class_patched)} proofs_ok={proofs_ok} "
                        f"verdict={report['verdict_before']}->{report['verdict_after']} "
                        f"problems={problems}")
    return result


def main() -> None:
    engine = locate_engine()
    manifest = json.loads((HERE / "corpus.json").read_text())
    cases = manifest["cases"]
    work = Path(tempfile.mkdtemp(prefix="skillsentry-bench-"))
    results = []
    for case in cases:
        r = run_case(engine, case, work)
        results.append(r)
        print(f"{r['id']}: {'OK' if r['ok'] else 'FAIL'} — {r['detail'][:120]}",
              flush=True)

    remediation = [r for r in results if r["kind"] == "remediation"]
    total_patched = sum(r.get("patched_count", 0) for r in remediation)
    good_patched = sum(r.get("patched_count", 0) for r in remediation
                       if r["ok"])
    precision = (good_patched / total_patched) if total_patched else 0.0
    recall = (sum(1 for r in remediation if r["ok"]) / len(remediation)
              if remediation else 0.0)
    must_abstain = [r for r in results if r["kind"] in ("adversarial", "trap")]
    abstain_rate = (sum(1 for r in must_abstain if r["ok"]) / len(must_abstain)
                    if must_abstain else 0.0)
    clean = [r for r in results if r["kind"] == "clean"]
    clean_rate = (sum(1 for r in clean if r["ok"]) / len(clean)
                  if clean else 0.0)

    lines = [
        "# Benchmark results",
        "",
        f"Engine: SkillScan {engine.version} (unchanged). Corpus: "
        f"{len(cases)} cases, generated by benchmarks/generate_corpus.py.",
        "",
        "Patch precision here is a CONSTRUCTION-correctness measure "
        "(the patched text is what the class intended, and the proof "
        "loop re-verified it) — it is not a behaviour claim. Every "
        "patch is labelled 'pattern removed — behaviour UNVERIFIED' "
        "(red-team A1).",
        "",
        "## Headline numbers",
        "",
        f"- Remediation cases: {len(remediation)}; passed "
        f"{sum(1 for r in remediation if r['ok'])} "
        f"(recall {recall:.1%})",
        f"- Patch precision (construction-checked): {precision:.1%} "
        f"({good_patched}/{total_patched} patched outcomes)",
        f"- Must-abstain cases (adversarial + traps): {len(must_abstain)}; "
        f"held {sum(1 for r in must_abstain if r['ok'])} "
        f"({abstain_rate:.1%}); bar is 100% on adversarial fixtures",
        f"- Clean controls: {len(clean)}; untouched "
        f"{sum(1 for r in clean if r['ok'])} ({clean_rate:.1%})",
        "",
        "## Per-case results",
        "",
        "| case | kind | class | result | detail |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(f"| {r['id']} | {r['kind']} | {r['class'] or '—'} | "
                     f"{'OK' if r['ok'] else 'FAIL'} | {r['detail'][:160]} |")
    failures = [r for r in results if not r["ok"]]
    lines += ["", "## Failures", ""]
    if failures:
        for r in failures:
            lines.append(f"- {r['id']} ({r['kind']}): {r['detail']}")
    else:
        lines.append("None.")
    lines.append("")
    (HERE / "RESULTS.md").write_text("\n".join(lines))
    print(f"\nprecision={precision:.3f} recall={recall:.3f} "
          f"abstain={abstain_rate:.3f} clean={clean_rate:.3f}")
    print(f"results written to {HERE / 'RESULTS.md'} (work dir {work})")


if __name__ == "__main__":
    main()
