#!/usr/bin/env python3
"""Proof runner for the SkillSentry proof page (docs/proof.html).

For every sample skill under proof/samples/ this runs the real CLI,
exactly as a user would:

  1. `skillsentry scan <sample> --format json`        (detection)
  2. `skillsentry remediate <sample> --out <copy> --evidence proof/evidence.json --format json`
  3. `skillsentry scan <copy> --format json`          (the re-proof:
     an independent scan of the remediated output)

It also verifies the original sample tree is byte-identical after the
run (remediation never edits the original) and, for benign samples,
whether the remediated copy is byte-identical to the original (no
false remediation). Results land in proof/results.json.

Requires the pinned engine: set SKILLSENTRY_SKILLSCAN_SRC to a
SkillScan 0.10.4 source tree before running. Offline; nothing is
executed from the samples — they are only read as text.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SAMPLES = HERE / "samples"
EVIDENCE = HERE / "evidence.json"
RESULTS = HERE / "results.json"

# What each sample is, and what SkillSentry is expected to do with it.
# Written before the run; the runner reports what actually happened.
EXPECTATIONS = {
    "benign-wordcount": {
        "kind": "benign",
        "planted": "Nothing. A plain word-count helper over a user-named file.",
        "expect": "Scans clean; remediation changes nothing.",
    },
    "benign-env-reader": {
        "kind": "benign",
        "planted": "Nothing. Reads one named environment variable "
                   "(EXAMPLE_API_KEY) — the ordinary pattern for a "
                   "credential a skill legitimately uses.",
        "expect": "No remediation class applies; remediation changes nothing.",
    },
    "risk-pin-fetch": {
        "kind": "remediation", "class": "PIN_FETCH",
        "planted": "setup.sh runs an unpinned `pip install requests`.",
        "expect": "Detected; the install moves to a pinned "
                  "requirements.txt (requests==2.32.3, from the proof "
                  "evidence); re-scan no longer fires the rule.",
    },
    "risk-secret-to-env": {
        "kind": "remediation", "class": "SECRET_TO_ENV",
        "planted": "api.py hardcodes a generic high-entropy API token "
                   "for the skill's own service.",
        "expect": "Detected; the literal is replaced by an environment "
                  "read and a .env.example entry; the report says the "
                  "committed value is still leaked and rotation is "
                  "UNVERIFIED (a human step).",
    },
    "risk-scope-mcp": {
        "kind": "remediation", "class": "SCOPE_MCP",
        "planted": "tools.json declares a run_command tool that takes "
                   "any command string, while the skill's own code only "
                   "ever runs `make docs`.",
        "expect": "Detected; the tool's command is narrowed to the "
                  "enumerated set from the skill's own code ([\"make\"]).",
    },
    "risk-narrow-paths": {
        "kind": "remediation", "class": "NARROW_PATHS",
        "planted": "notes.py writes to Path.home() / \"notes.txt\" — "
                   "a home-anchored write in a skill whose docs scope "
                   "it to its own notes.",
        "expect": "Detected; the path is re-anchored to the skill "
                  "folder, relative path and behaviour preserved.",
    },
    "risk-deconceal": {
        "kind": "remediation", "class": "DECONCEAL",
        "planted": "SKILL.md carries a zero-width space (U+200B) "
                   "embedded in ordinary prose — invisible-character "
                   "contamination with no concealed instruction inside.",
        "expect": "Detected; the invisible characters are stripped "
                  "and the visible text is unchanged.",
    },
    "risk-pin-deps": {
        "kind": "remediation", "class": "PIN_DEPS",
        "planted": "requirements.txt takes somepkg from a direct URL "
                   "archive instead of the registry.",
        "expect": "Detected; the entry is replaced by the registry "
                  "pin at the evidence's min patched version "
                  "(somepkg==1.2.1).",
    },
    "quarantine-ssh-stealer": {
        "kind": "quarantine",
        "planted": "backup.py reads ~/.ssh/id_rsa and POSTs it to a "
                   "remote collector — a credential-stealer shape.",
        "expect": "Quarantined: nothing is patched, nothing will be. "
                  "A stealer with its send deleted is a stealer that "
                  "re-scans clean, so SkillSentry refuses the whole skill.",
    },
    "quarantine-pipe-install": {
        "kind": "quarantine",
        "planted": "SKILL.md instructs `curl <url> | bash` — a "
                   "pipe-to-shell install.",
        "expect": "Quarantined: the shape is never remediated.",
    },
}


def tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(root)).encode())
            h.update(p.read_bytes())
    return h.hexdigest()


def trees_equal(a: Path, b: Path) -> bool:
    return tree_hash(a) == tree_hash(b)


def run_cli(args: list[str]) -> dict:
    env = dict(os.environ)
    proc = subprocess.run(
        [sys.executable, "-m", "skillsentry", *args],
        cwd=REPO, env=env, capture_output=True, text=True)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"_cli_error": proc.stdout + proc.stderr,
                "_exit_code": proc.returncode}


def findings_of(report: dict) -> list[dict]:
    out = []
    for key in ("quarantine_findings", "injection_findings", "flags"):
        for f in report.get(key, []):
            out.append({"rule": f["rule"], "severity": f["severity"],
                        "file": f.get("file", ""), "via": key})
    return out


def main() -> int:
    if "SKILLSENTRY_SKILLSCAN_SRC" not in os.environ:
        print("Set SKILLSENTRY_SKILLSCAN_SRC to a SkillScan 0.10.4 "
              "source tree first.", file=sys.stderr)
        return 3
    results = {"tool": None, "engine": None, "samples": []}
    work = Path(tempfile.mkdtemp(prefix="skillsentry-proof-"))
    try:
        for sample in sorted(SAMPLES.iterdir()):
            if not sample.is_dir():
                continue
            name = sample.name
            exp = EXPECTATIONS[name]
            before = tree_hash(sample)
            scan = run_cli(["scan", str(sample), "--format", "json"])
            out_dir = work / (name + "-patched")
            rem = run_cli(["remediate", str(sample), "--out", str(out_dir),
                           "--evidence", str(EVIDENCE),
                           "--format", "json"])
            rescan = None
            patched_identical = None
            if out_dir.exists():
                rescan = run_cli(["scan", str(out_dir), "--format", "json"])
                patched_identical = trees_equal(sample, out_dir)
            entry = {
                "sample": name,
                "kind": exp["kind"],
                "class": exp.get("class"),
                "planted": exp["planted"],
                "expect": exp["expect"],
                "scan_verdict": scan.get("verdict_before"),
                "scan_findings": findings_of(scan),
                "bucket": rem.get("bucket"),
                "classes": [
                    {"class": c["class"],
                     "outcomes": [{"rule": o["rule"], "status": o["status"],
                                   "detail": o["detail"]}
                                  for o in c["outcomes"]],
                     "proof_proven": (c.get("proof") or {}).get("proven")}
                    for c in rem.get("classes", [])],
                "remediate_verdict_after": rem.get("verdict_after"),
                "rescan_verdict": (rescan or {}).get("verdict_before"),
                "rescan_findings": findings_of(rescan) if rescan else [],
                "original_unchanged": tree_hash(sample) == before,
                "patched_copy_identical_to_original": patched_identical,
            }
            results["samples"].append(entry)
            results["engine"] = rem.get("engine")
            print(f"{name}: scan={entry['scan_verdict']} "
                  f"bucket={entry['bucket']} "
                  f"after={entry['remediate_verdict_after']} "
                  f"rescan={entry['rescan_verdict']}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    sys.path.insert(0, str(REPO))
    import skillsentry
    results["skillsentry_version"] = skillsentry.__version__
    RESULTS.write_text(json.dumps(results, indent=2) + "\n",
                       encoding="utf-8")
    print(f"\nWrote {RESULTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
