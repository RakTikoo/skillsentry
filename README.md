# SkillSentry

**Status: phase 1 built and benchmarked locally (2026-12-19).
Local repo only; not published, no push, no launch (H-1B gate).**

SkillSentry is the agentic evolution of SkillScan: SkillScan *checks*,
SkillSentry *fixes, re-proves, pins, and watches*.

[SkillScan](https://github.com/RakTikoo/skillscan) — the existing free
MIT tool — scans an AI-agent skill or MCP server before you install it
and gives one deterministic verdict (BLOCK / CAUTION / PASS). Scanning
alone is not a product: free scanners already exist. SkillSentry is
the layer on top that does the next job:

1. Run SkillScan — pinned at **0.10.4 (78 rules)**, unchanged — on the
   skills you have or are about to install.
2. Patch only the small set of mechanical, provable problems (an
   unpinned fetch, a secret committed by mistake, an MCP tool declared
   far broader than the skill's code actually is) — on a copy, with a
   readable diff. The original tree is never edited.
3. Re-run the unchanged SkillScan on the patched copy. The fix counts
   only if the problem is actually gone, nothing new appeared, and no
   scanner trick was used to hide it. Otherwise that class's patch is
   reverted and reported as failed.
4. Pin the exact vetted content (`skill.lock`, wrapping the engine's
   own pinwatch pin), and watch it: any later change to files,
   endpoints, permissions, binaries, descriptions, or provenance is
   an alert, never an auto-accept.

Every patch is labelled **"pattern removed — behaviour UNVERIFIED"**:
SkillSentry proves the pattern is gone, not that the skill behaves
the same. Every report, lock, and badge carries its claim scope —
what was checked, by which scanner version, and what was NOT covered.

## Measured results (our own numbers, nothing else)

- Test suite: **39 tests, all passing** — per-class fix + abstain
  cases, proof-loop must-never-clear traps, pipeline routing,
  lock/watch/badge.
- Benchmark (152 generated cases; `benchmarks/RESULTS.md`):
  BENCHMARK_NUMBERS
- The engine is never modified, never vendored, and there is no
  fallback scanner: if SkillScan 0.10.4 cannot be found, SkillSentry
  stops and says so.

## Commands

```
skillsentry scan <skill>                      # classify + gate, no edits
skillsentry remediate <skill> [--out DIR] [--evidence FILE] [--pin]
skillsentry pin <skill> [--store DIR]         # write skill.lock
skillsentry watch <skill> --lock FILE         # diff vs the lock
skillsentry badge --lock FILE                 # local prototype only
skillsentry revoke --id ID --by NAME --reason TEXT
skillsentry verify-badge FILE [--skill DIR]
```

Exit codes mirror SkillScan's (0/1/2/3). Offline by default, stdlib
only, no network calls in the core path. Facts SkillSentry cannot
know offline (a publisher's hash, the current patched version of a
package) come from an operator-supplied evidence file; no evidence,
no patch — the class abstains and says what it needs.

## Hard rules

- **A deterministic BLOCK is never cleared or softened** — not by a
  patch, not by an LLM, not by an exception list. SkillScan's
  demarcation is inherited whole: offline deterministic core unchanged
  and default; no LLM anywhere in v0.1's core path; no paid API keys.
- **Malicious shapes are quarantined, never cleaned.** A skill built
  to steal credentials or send them out does not get "fixed" into
  something installable. See `SPEC.md` §3 and
  `docs/REMEDIATION_CLASSES.md`.
- **An exceptions file voids the pin.** If a SkillScan exceptions
  file appears in a skill tree, its lock and badge are void (the
  pin's claim no longer holds).
- **Abstain beats guess.** When a fix cannot be verified, SkillSentry
  says so and leaves the skill untouched.
- **No guarantee is claimed.** A re-proven PASS means "no known-bad
  patterns found in what was scanned" — exactly what SkillScan's PASS
  means, with its limits stated, not softened.

## Docs

- `SPEC.md` — product spec, workflow, safety boundary, demarcation;
  §7 records the phase-1 amendments (red-team A1–A8 + engine-probing
  corrections)
- `docs/REMEDIATION_CLASSES.md` — the six remediation classes,
  preconditions, verification, abstains, plus the as-built amendments
- `docs/ARCHITECTURE.md` — how SkillSentry layers on the unchanged
  SkillScan engine; the pinwatch reuse decision; layout as built
- `docs/BENCHMARK.md` — benchmark plan (SkillScan standard):
  remediation precision, a must-abstain adversarial corpus, proof
  integrity at zero tolerance
- `docs/RED_TEAM.md` — the hostile design review of spec v0.1
  (9 Critical / 23 Major / 7 Minor) and its §6 amendments
- `benchmarks/RESULTS.md` — the measured benchmark run
- `docs/PROVE_OR_KILL.md` — the 12–15 user test, kill/prove criteria
  (including an instant-kill clause for ever clearing a quarantine)
- `docs/MONETIZATION.md` — the paid-later plan (designed now, off
  until after the India move), including the A8 switch-on
  preconditions

## Next milestone (prove-or-kill, not a launch)

The CLI run by 12–15 real skill users/authors on skills they actually
use: scan, patch the provable classes on a copy with a readable diff,
re-prove each patch with the unchanged scanner, pin the result.
Criteria in `docs/PROVE_OR_KILL.md`. Recruitment is a public step and
waits for Rakshit's go-ahead.
