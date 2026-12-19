# SkillSentry

**Status: spec phase — nothing built, not published.**
**Spec v0.1 written 2026-12-19. Local repo only; no push, no launch,
no advertising (H-1B gate).**

SkillSentry is the planned agentic evolution of SkillScan: SkillScan
*checks*, SkillSentry will *fix, re-prove, pin, and watch*.

[SkillScan](https://github.com/RakTikoo/skillscan) — the existing free
MIT tool — scans an AI-agent skill or MCP server before you install it
and gives one deterministic verdict (BLOCK / CAUTION / PASS) from 59
rules, with no LLM deciding anything. Scanning alone is not a product:
free scanners already exist. SkillSentry is the layer on top that does
the next job:

1. Run SkillScan, unchanged, on the skills you have or are about to
   install.
2. Patch only the small set of mechanical, provable problems (an
   unpinned download, a secret committed by mistake, an MCP tool
   declared far broader than the skill actually is) — in a branch,
   with a readable diff, one commit per fix.
3. Re-run the unchanged SkillScan on the patched skill. The fix counts
   only if the problem is actually gone, nothing new appeared, and no
   scanner trick was used to hide it. Otherwise the patch is reverted.
4. Pin the exact vetted content by hash, and (later phase) re-verify
   on every upstream update, quarantining regressions instead of
   silently accepting them.

## Hard rules

- **A deterministic BLOCK is never cleared or softened** — not by a
  patch, not by an LLM, not by an exception list. SkillScan's
  demarcation is inherited whole: offline deterministic core unchanged
  and default; LLM mode is a separate explicit opt-in that may add or
  raise a finding, never remove one; no paid API keys.
- **Malicious shapes are quarantined, never cleaned.** A skill built
  to steal credentials or send them out does not get "fixed" into
  something installable. See `SPEC.md` §3 and
  `docs/REMEDIATION_CLASSES.md`.
- **Never silent edits.** Every patch is a diff a human can read in
  under a minute, and a human approves every install and merge.
- **Abstain beats guess.** When a fix cannot be verified, SkillSentry
  says so and leaves the skill untouched.
- **No guarantee is claimed.** A re-proven PASS means "no known-bad
  patterns found in what was scanned" — exactly what SkillScan's PASS
  means, with its limits stated, not softened.

## Docs

- `SPEC.md` — product spec, workflow, safety boundary, demarcation
- `docs/REMEDIATION_CLASSES.md` — the six remediation classes,
  preconditions, verification, abstains; plus the quarantine-only and
  flag-only lists
- `docs/ARCHITECTURE.md` — how SkillSentry layers on the unchanged
  SkillScan engine; CLI → Action → hosted watch build order
- `docs/BENCHMARK.md` — public benchmark plan (SkillScan standard):
  remediation precision, a must-abstain adversarial corpus, proof
  integrity at zero tolerance
- `docs/PROVE_OR_KILL.md` — the 12–15 user test, kill/prove criteria
  (including an instant-kill clause for ever clearing a quarantine)
- `docs/MONETIZATION.md` — the paid-later plan (designed now, off
  until after the India move)

## First milestone (prove-or-kill, not a launch)

A CLI that scans a real installed skill set, patches the provable
classes in a branch with a readable diff, re-proves each patch with
the unchanged scanner, and pins the result — run by 12–15 real skill
users/authors on skills they actually use. Criteria in
`docs/PROVE_OR_KILL.md`.
