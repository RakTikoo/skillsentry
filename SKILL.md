---
name: skillsentry
description: Fix the small mechanical security problems a scanner finds in an AI-agent skill — an unpinned fetch, a secret committed by mistake, an MCP tool declared broader than the code needs — on a copy, then re-run the unchanged SkillScan to prove each fix, and pin the vetted version so later changes raise an alert. Use when a skill scan came back CAUTION and you want the provable problems fixed and re-proven, when you want a team policy gate over a folder of skills in CI, or when you want installed skills pinned and watched for silent changes. Not for scanning alone (use skillscan), not for fixing malicious skills (those are quarantined, never cleaned), and not for general code repair.
license: MIT
compatibility: Requires Python 3.10+ and pip. Requires the SkillScan engine at exactly version 0.10.8 (installed as a package, on PATH, or via SKILLSENTRY_SKILLSCAN_SRC) — no other engine version is accepted and there is no fallback scanner. Fully offline by default; Python standard library only.
---

# SkillSentry

**Measured results, method, and limits:** https://raktikoo.github.io/skillsentry/proof.html

## What this tool does

SkillScan *checks* a skill and gives a verdict. SkillSentry does the
next job: it patches only the small set of mechanical, provable
problems — on a copy, never the original — then re-runs the unchanged
SkillScan on the patched copy. A fix counts only if the problem is
actually gone, nothing new appeared, and no scanner trick was used to
hide it; otherwise the patch is reverted and reported as failed. The
vetted content is then pinned (`skill.lock`), and any later change to
files, endpoints, permissions, binaries, or descriptions is an alert,
never an auto-accept.

Malicious shapes (credential stealers and the like) are quarantined,
never cleaned. Every patch is labelled "pattern removed — behaviour
UNVERIFIED": SkillSentry proves the pattern is gone, not that the
skill behaves the same. A deterministic BLOCK is never cleared or
softened — not by a patch, not by an LLM, not by an exception list.

## Install

```bash
pip install skillsentry-agent
```

This provides the `skillsentry` command. The SkillScan 0.10.8 engine
must also be available (package, PATH, or `SKILLSENTRY_SKILLSCAN_SRC`);
if it cannot be found, SkillSentry stops and says so rather than
substituting another scanner.

## Run

```bash
skillsentry scan <skill>                      # classify + gate, no edits
skillsentry remediate <skill> [--out DIR] [--evidence FILE] [--pin]
skillsentry pin <skill> [--store DIR]         # write skill.lock
skillsentry guard <skills-dir> [--evidence FILE] [--report-only]
skillsentry watch <skills-dir> [--interval N] # poll; re-run guard on change
skillsentry watch <skill> --lock FILE         # diff vs the lock
skillsentry mcp                               # MCP server on stdio
```

`guard` runs one cycle over a directory of installed skills (scan new
or changed skills, remediate the provable classes on staged copies,
update pins, write a report). `watch` polls and re-runs the cycle
when content changes or a pin comes due. As an MCP server
(`skillsentry mcp`), the same pipeline is exposed to MCP clients as
`scan_path`, `remediate`, `pin_status`, and `guard_status`.

## Team layer (policy gate for CI)

```bash
skillsentry team check <skills-dir> --policy POLICY.json [--ci] [--audit-log FILE]
skillsentry team snapshot <skills-dir> --policy POLICY.json --out VERDICTS.json
skillsentry team diff --against VERDICTS.json <skills-dir> [--policy POLICY.json]
```

- `team check` evaluates a folder of skills against a policy file
  (format `skillsentry-policy/1`, JSON: allow/block by skill name and
  publisher; block beats allow). Exit codes: `2` = a blocked skill or
  a BLOCK verdict, `1` = an unlisted skill or a CAUTION verdict,
  `0` = clean, `3` = the run itself failed. `--ci` gives compact
  output for CI logs.
- `team snapshot` records current verdicts to a file (format
  `skillsentry-verdicts/1`) as a baseline.
- `team diff` compares the current folder against a snapshot —
  changed / added / removed per skill — and exits `2` if a skill
  changed to BLOCK or became blocked. It refuses to compare across
  different policies.
- `--audit-log` appends one JSON line per run (format
  `skillsentry-audit/1`) to an append-only audit file.

## Reading the results

Exit codes mirror SkillScan's: `0` PASS/clean, `1` CAUTION or
unlisted, `2` BLOCK or blocked, `3` usage/IO/run failure — distinct
from BLOCK, meaning no verdict was produced. Remediation reports list
what was proven fixed, what was abstained on and why, and what was
quarantined. Facts that cannot be known offline (a publisher's hash,
the current patched version of a package) come from an
operator-supplied evidence file; no evidence, no patch — the class
abstains and says what it needs.

## Limits

- Only the documented mechanical classes are patched; everything else
  is flagged for a human, not fixed.
- A re-proven PASS means "no known-bad patterns found in what was
  scanned" — SkillScan's meaning, with its limits, not a guarantee
  the skill is safe or behaves as before.
- The engine is pinned: SkillScan 0.10.8 exactly (81 rules). Newer
  engine versions are not accepted until the pin is deliberately
  moved.
- The MCP front door is stdio transport and local paths only; there
  is no hosted watch/badge layer (designed only, stays off).
- Benchmarks so far are the author's own corpora (152 generated cases;
  a 10-sample hand-authored proof run) — see the proof page for
  method, numbers, and caveats.
