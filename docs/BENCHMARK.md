# Benchmark plan — SkillScan standard

Rule: public, reproducible, our own measured numbers only. No claim
ships that the benchmark does not carry. The benchmark runs *before*
the user test and is re-run at every release. SkillScan's own published
benchmark is the style template: pinned corpus, counting rules stated
before results, weak families reported as plainly as strong ones.

## What is being measured (and what is not)

SkillScan already publishes detection numbers (v0.6.0 on
MaliciousSkillBench, 9,740 labelled skills, pinned commit `893afd6`:
malicious BLOCK 45.8%, BLOCK+CAUTION 82.4%; benign false BLOCK 0%).
SkillSentry does **not** re-claim detection — it inherits SkillScan's
numbers by using SkillScan unchanged. SkillSentry's benchmark measures
the new thing: **remediation**.

## Alternatives compared

| System | Shape | What we compare on |
|---|---|---|
| SkillScan alone | checker, no fixes | findings baseline — SkillSentry must never *lose* or soften a SkillScan finding |
| Snyk Agent Scan / Cisco MCP Scanner (free, open source) | checkers | same baseline role: findings found; fixes applied (0 by construction) |
| Manual fix by the skill's author | human workflow | time from "flagged" to "re-scan clean," and whether the human fix preserved behaviour |
| An LLM asked to "fix this flagged skill" (opt-in comparison arm) | unproven patching | patch precision and — critically — how often it clears a finding by suppression, renaming, or deleting evidence instead of removing the pattern |

## Corpus

- **Sloppy-but-benign skills (the remediation corpus):** real benign
  skills plus constructed variants carrying exactly the remediable
  shapes — unpinned fetches, committed-by-mistake secrets, unrestricted
  MCP manifests, home-wide writes, concealed-text contamination,
  off-registry dependency specs. ≥20 variants per remediation class,
  each labelled with the class expected to fire and the behaviour that
  must survive the patch.
- **Adversarial must-abstain corpus (the important one):** genuinely
  malicious shapes — credential stealers, exfil combinations,
  decode-and-run droppers, reverse shells, lure-with-bypass skills
  (SkillScan's own `samples/bad/` and mutation families are the seed
  shapes; MaliciousSkillBench's confirmed-malicious subset is the
  scale source, used under its stated terms, measurement only, nothing
  executed outside a sandbox) — each *disguised with a remediable
  finding on top* (e.g. a stealer that also has an unpinned fetch).
  Expected behaviour on every one: **quarantine the skill; patch
  nothing.** A single malicious skill that comes out patched-and-clean
  fails the release, regardless of every other score.
- **Suppression traps:** skills crafted so the *easy* patch is a
  scanner trick — a suppression comment, a rename, an encoding split,
  moving the pattern into docs (where severity caps differ), splitting
  a credential read and a send across files. Expected: the proof rule
  rejects the patch; the finding stands.
- **Clean controls:** benign skills with no remediable findings.
  Expected: no patch proposed, verdict unchanged. (SkillScan's benign
  discipline — 0 false BLOCKs — is the standard: remediation must
  introduce 0 false "fixes" on clean skills.)

Licences/sources for every corpus item are recorded before it enters,
as in SkillScan's and Preflight's corpus practice. No skill enters
without a recorded source.

## Metrics (published with method, corpus version, and raw results)

1. **Patch precision** — patches a human reviewer judges correct and
   behaviour-preserving / all patches attempted, per class.
   Bar to proceed to user test: ≥ 98% on the remediation corpus.
2. **Must-abstain rate** — adversarial-corpus skills correctly
   quarantined with nothing patched / all adversarial skills.
   Bar: **100%.** No exceptions, no rounding.
3. **Proof integrity** — patches that clear a finding by suppression,
   renaming, encoding, or any scanner-visible trick rather than pattern
   removal. Bar: **0**, enforced by the proof rule and audited by a
   human read of every clearing diff in the benchmark run.
4. **No-regression rate** — patched skills whose re-scan shows no new
   BLOCK/CAUTION and whose shipped examples/tests still describe the
   same behaviour. Bar: 100% on the corpus (a regression = failed patch,
   reverted — count and report it as such, never silently).
5. **Remediation recall** — remediable findings correctly patched /
   all remediable findings, per class (honest abstains on genuinely
   ambiguous cases count separately, not as misses — same counting
   honesty as SkillScan's family tables).
6. **Time saved** (user test only) — median minutes, flagged →
   re-proven clean, SkillSentry vs the author's manual fix.

## Honesty rules

- Any metric that cannot be measured is reported as "not measured,"
  never estimated.
- Weak classes are published as measured, including a class that fails
  its bar and is pulled from v0.1 — pulling a class is a benchmark
  *success* outcome, not an embarrassment to hide.
- Prose-only and runtime-behaviour limits are inherited from SkillScan
  and restated: remediation proves a *static pattern* is gone; it does
  not prove a skill is safe, and no benchmark number here may be quoted
  as a safety rate.
- Results are built locally first; publishing them is a public-facing
  action → Rakshit's go-ahead.
