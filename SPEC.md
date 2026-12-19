# SkillSentry — Spec v0.1 (2026-12-19)

## 1. What it is

SkillSentry is the agentic evolution of SkillScan: SkillScan *checks*,
SkillSentry *fixes, re-proves, pins, and watches*.

SkillScan today (grounded in its local source, `skillscan-src` README /
docs, v0.6.0 line): a free, MIT, pure-Python-stdlib deterministic scanner
for AI-agent skills and MCP servers. 59 deterministic rules, one plain
verdict — **BLOCK**, **CAUTION**, or **PASS** — every finding pointing at
the exact rule, file, and line. No LLM decides the verdict; the same
folder always gets the same answer. Scanned code is never executed.
Exit codes 0/1/2/3 make it usable as a CI / install-time gate, with
text, Markdown, JSON, and SARIF output, a GitHub Action, and a
pre-install hook.

SkillSentry takes a SkillScan report and does the next job, end to end:

1. **Inventory** every skill / MCP server in a machine, repo, or folder
   set the user points at (Claude Code / Codex / OpenClaw-style skills
   and MCP manifests — the surfaces SkillScan already scans).
2. **Scan** with SkillScan, unchanged, via its JSON/SARIF output.
3. **Classify** each finding into exactly one of three buckets:
   - *Remediable* — one of the mechanical classes in
     `docs/REMEDIATION_CLASSES.md`, all preconditions met;
   - *Quarantine* — the malicious-intent shapes (see §3): never patched,
     never "cleaned up" into something installable; the skill is isolated
     and reported;
   - *Flag-only* — everything else: reported with a suggested human
     action, left untouched.
4. **Patch** remediable findings only, in a git branch or a copy — never
   in place, never silently — one commit per remediation class, each
   with a human-readable diff and the SkillScan finding it answers.
5. **Re-prove:** re-run the *unchanged* SkillScan on the patched tree.
   A remediation counts only if (a) its target finding is gone because
   the pattern itself is gone, (b) the overall verdict did not get
   *manufactured* — no new BLOCK or CAUTION appeared anywhere, and
   (c) no suppression, exception, allowlist entry, or scanner edit was
   used to make the finding disappear. Any patch that fails re-proof
   is reverted automatically and reported as failed.
6. **Pin** the patched (or clean) skill: record a content hash of the
   exact vetted tree, so a later silent change is detectable.
7. **Watch (later phase):** re-scan and re-verify on every upstream
   update; a regression or a hash mismatch quarantines the new version
   and reports it — it is never auto-accepted.
8. **Present** an approve-to-install / approve-to-merge summary: what
   was patched, what was only flagged, what was quarantined, and the
   SkillScan verdict before → after, with the diff. A human approves
   every install and every merge.

Later phase (not v0.1, spec'd in ARCHITECTURE.md): sandboxed behavioural
observation — detonating a skill in an isolated sandbox and watching
network / file / credential touches. That is evidence *added to* the
static picture; it never replaces the deterministic scan, and untrusted
skills are never executed on the user's real machine or with real
credentials.

## 2. What it is not

- Not another scanner. Scanning alone is worth $0 — free scanners
  already exist (Snyk Agent Scan, Cisco MCP Scanner, both open source;
  OpenAI owns Promptfoo). SkillSentry's value is verified remediation
  and continuous re-verification, per the 2026-12-18 research report
  (`~/workspace/research_notes/agentic-solution-defensible-niches-20261218-2001/report.md`,
  Candidate B).
- Not a fork or a modification of SkillScan. SkillScan stays MIT, free,
  and unchanged as the engine underneath (see ARCHITECTURE.md).
  SkillSentry is a new repo and a new layer that consumes SkillScan's
  findings.
- Not a malware "cleaner." A skill whose shape is credential theft,
  exfiltration, a reverse shell, or a decode-and-run dropper is not a
  sloppy skill with a bug — it is quarantined, not remediated (§3).
- Not an auto-installer. It prepares a patched, re-proven, pinned
  package; the human installs.
- Not a guarantee of safety. A PASS after remediation means exactly
  what a SkillScan PASS means: no known-bad patterns were found in what
  was scanned. SkillScan's own stated limits carry over unchanged —
  runtime behaviour is invisible to static analysis, prose-only
  instruction attacks are its weakest area (pure instruction-manipulation
  BLOCK rate 8.8% in its published benchmark), and SkillSentry must
  repeat those limits wherever it reports a result, not soften them.

## 3. Safety boundary (the product's core claim)

SkillSentry may only change things whose correctness is *mechanically
verifiable after the change*, by re-running the unchanged scanner (and,
where the skill ships its own tests, those tests).

| Allowed (remediate, then re-prove) | Never auto-fixed |
|---|---|
| Pin an unpinned remote fetch to an exact version/commit + hash check; remove pipe-to-shell install steps in favour of download-verify-run | Any finding whose shape is malicious intent: `EXFIL_COMBINATION`, `TAINTED_SEND`, credential-read rules (`SSH_` / `CLOUD_` / `AGENT_CREDENTIAL_READ`, `ENV_FILE_READ`), `REVERSE_SHELL`, `DECODE_AND_RUN`, `CURL_PIPE_BASH` as a payload, `LURE_WITH_BYPASS` — quarantine only |
| Replace a hardcoded secret literal with an environment-variable reference (+ placeholder example file) | "Fixing" a secret by encoding, splitting, or moving it — that is evasion, not remediation; a leaked live secret is *removed and flagged for rotation*, never relocated |
| Narrow an unrestricted MCP tool (arbitrary exec / arbitrary file read) to the skill's declared commands and folders | Widening, renaming, or re-describing a tool so the manifest *looks* constrained while behaviour is unchanged |
| Narrow home/system-wide file access to the skill's own folder or its declared data directory | Deleting a credential read, a send, or a persistence hook so a malicious skill re-scans clean — laundering a BLOCK is the one failure this product must never have |
| Remove concealed instruction text (hidden / zero-width / concealed-Markdown payloads) from instruction files, showing exactly what was removed | Rewriting a skill's stated purpose, instructions, or behaviour to make prose findings "go away" |
| Pin dependencies to the official registry at exact versions | Guessing a "correct" package for a typosquat suspect — flag with the close-match evidence; a human (ideally the author) confirms |

**The demarcation rules (inherited from SkillScan, non-negotiable):**

1. SkillScan's offline deterministic core stays unchanged and is the
   default. Zero-dependency, deterministic, nothing leaves the machine.
2. LLM mode, where SkillSentry uses one at all, is a separate, explicit
   opt-in. The LLM may *propose* a patch in an ambiguous case, draft the
   explanation of a finding, or summarise a diff. It may never decide a
   verdict, and it may **add or raise a finding but never clear or
   soften a deterministic BLOCK**.
3. No remediation may use a SkillScan exception, suppression comment,
   allowlist, or rule edit to clear a finding. If the pattern is still
   there, the finding is still there — the patch failed.
4. No paid API keys. Free tiers or local models only, and a run with no
   model configured must produce identical remediations for every
   deterministic class.

Every remediation class carries preconditions, a transformation, a
verification step, and explicit abstain conditions. No class ships
without adversarial tests proving the abstains fire (see BENCHMARK.md).

## 4. Users and pricing (designed now, switched on after India move)

- Who: (a) skill *authors* and marketplaces who want their skills to
  pass review and stay passing — the "vetted" wedge; (b) teams
  standardising on Claude Code / Codex / OpenClaw internally who need
  every installed skill patched, pinned, and re-verified on update;
  (c) individual users with a folder of third-party skills, served by
  the free core.
- Designed pricing (NOT active): see `docs/MONETIZATION.md`. Anchor from
  the 2026-12-18 research: dev-tool security agents at CodeRabbit-like
  $24–48/dev/mo for teams; the OSS/indie tier is free as distribution.
- Until the move: free, adoption only, H-1B gate applies — no
  advertising, launch posts, paid listings, or money enquiries answered
  (surface them to Rakshit unanswered).

## 5. Moat (what compounds)

A labelled corpus of real skill → finding → patch → re-proven-clean (or
correctly abstained / quarantined) outcomes — workflow-generated data,
and the scarcest dataset in this niche is exactly labelled skill
*behaviour*; the author/badge network (a "vetted by SkillSentry, hash
pinned, re-verified on update" mark authors display); and per-team
policy/allowlist history. Cross-ecosystem neutrality is structural:
platforms vet their own directories at submission; a neutral third
party covering ClawHub + skills.sh + GitHub + MCP on the user's own
machine is the credible position. The window is time-boxed — the
research flags ~12 months before incumbent "skill support" lands — so
speed and the remediation corpus matter more than breadth.

## 6. Quality bar

SkillScan standard, per Rakshit's 2026-12-18 direction: public benchmark
against the best existing alternatives, adversarial corpora (including
a must-abstain corpus of malicious skills that must *never* come out
patched-and-clean), correctness before features, our own measured
numbers only, nothing false claimed, nothing false blocked.
