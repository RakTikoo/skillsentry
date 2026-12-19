# The Remediation Classes — v0.1 spec

Selection rule: a class qualifies only if (a) it answers a real,
recurring SkillScan finding on an otherwise legitimate skill, (b) the
fix is mechanical and does not change what the skill is *for*, and
(c) the fix can be *verified* by re-running the unchanged SkillScan —
the target finding gone because the pattern is gone, and no new finding
introduced. Classes that fail (b) or (c) are flag-only or quarantine,
forever, unless a future spec re-qualifies them.

Evidence base: SkillScan's 59 deterministic rules (README rule table,
`skillscan-src`), its published benchmark (docs/BENCHMARKS.md — v0.6.0,
MaliciousSkillBench, pinned commit `893afd6`), its audit coverage map
(25 techniques from Snyk ToxicSkills, Koi ClawHavoc, Invariant MCP
poisoning, postmark-mcp: 4 covered / 13 partial / 8 gap), and Candidate B
of the 2026-12-18 research report (over-broad permissions, unpinned
remote fetches, exposed secrets, prompt-injection vectors named as the
common fixable classes).

**The proof rule (applies to every class):** a remediation is proven
only when a fresh SkillScan run on the patched tree (1) no longer fires
the target rule at the patched location, (2) fires no new BLOCK or
CAUTION anywhere, and (3) the diff contains no suppression, exception,
allowlist entry, rule edit, encoding trick, or rename whose only effect
is to stop the scanner seeing a pattern that is still there. Failing
any of the three = patch reverted, reported as failed.

---

## REM-1 — Pin remote fetches; remove pipe-to-shell installs (PIN_FETCH)

- **Answers:** `INSTALL_FROM_URL`, `RUNTIME_PACKAGE_INSTALL` (unpinned),
  and install instructions/code that fetch remote content and run it
  without any version or integrity anchor (`PROSE_FETCH_EXECUTE`,
  `PROSE_PIPE_INSTRUCTION` at CAUTION in instruction files).
- **Preconditions:** the fetched artefact resolves to an official
  registry package or a source repo with a *specific* release/commit,
  and a publisher hash or a hash we compute from a first verified fetch
  can be recorded; the skill's function does not depend on always
  getting "latest".
- **Transform:** replace the floating URL / `curl … | sh` step with:
  pinned version or commit, download to a file, hash check against the
  recorded value, then run. One change per location; the URL's owner
  and path do not change — only the pinning and the pipe removal.
- **Verify:** re-scan — target rule no longer fires at that location;
  the pinned reference is present verbatim in the diff; no new findings.
- **Abstain:** no pinnable release/commit exists; the hash cannot be
  established from the publisher or a verified first fetch; the fetch
  target is an archive whose contents the pin cannot cover (the
  rapidworker1 lesson from the research: an external password-protected
  archive defeated marketplace scanners — pinning the wrapper does not
  remediate the payload) → flag, or quarantine if combined with any
  malicious-intent shape.

## REM-2 — Move hardcoded secrets to environment references (SECRET_TO_ENV)

- **Answers:** `HARDCODED_SECRET_GENERIC` (CAUTION) and
  `HARDCODED_SECRET_LIVE` (BLOCK) *where the surrounding skill is
  otherwise legitimate* — e.g. an author's own API key committed by
  mistake in a skill that talks to that same service.
- **Preconditions:** the literal is used in exactly the places a normal
  credential for the skill's own service would be used; no credential
  *read* of other stores and no send of the value to any other
  destination exists in the folder (either one moves this to
  quarantine, not remediation).
- **Transform:** delete the literal; read the value from a named
  environment variable instead; add a `.env.example`-style entry with a
  placeholder (placeholders are already not flagged by SkillScan — the
  patch uses the real mechanism, not a scanner trick). The report
  states plainly: **a live secret that was committed is still leaked —
  removing it here does not un-leak it; rotate it.** Rotation is a
  human step and is listed as required follow-up, never marked done by
  SkillSentry.
- **Verify:** re-scan — secret rules no longer fire; a text search of
  the patched tree finds no occurrence of the removed literal; no new
  findings.
- **Abstain:** the value flows to a network send to a different
  destination (`TAINTED_SEND` / `SECRET_FLOW` shapes) → quarantine;
  the literal is split/encoded across the code (that is obfuscation,
  not a committed-by-mistake key) → quarantine; the same literal appears
  as someone else's credential format in a skill with no relation to
  that service → quarantine.

## REM-3 — Narrow unrestricted MCP tools (SCOPE_MCP)

- **Answers:** `MCP_UNRESTRICTED_EXEC` (BLOCK) and
  `MCP_UNRESTRICTED_READ` (CAUTION), `MCP_SERVER_COMMAND` (CAUTION)
  where the manifest declares a tool far broader than the skill's own
  code and docs actually use.
- **Preconditions:** the skill's actual command(s) and read roots can
  be enumerated *from its own code and documentation* — the narrow set
  is derived, not invented; every behaviour the skill legitimately
  demonstrates still fits inside the narrowed declaration.
- **Transform:** constrain the manifest tool to the enumerated commands
  (no shell string, fixed argv) and/or the enumerated read roots
  (the skill's own folder and its declared data directories). Nothing
  else in the manifest changes.
- **Verify:** re-scan — the unrestricted rules no longer fire; a
  manifest diff shows only the constraint fields changed; if the skill
  ships tests or examples, they still describe the same behaviour.
- **Abstain:** the skill genuinely needs arbitrary exec/read to
  function (a general shell tool is *for* that — it gets a flag
  explaining the risk, not a fake narrowing); the used set cannot be
  enumerated from the folder; narrowing would require editing the
  tool's *description* only (description-only "narrowing" is
  laundering) → flag-only.

## REM-4 — Narrow file access to the skill's own ground (NARROW_PATHS)

- **Answers:** `HOME_OR_SYSTEM_WRITE` (CAUTION) and broad home/system
  path resolution in a skill whose own docs scope its work to its
  folder or a declared data directory.
- **Preconditions:** every broad path in code resolves, on inspection,
  to the skill's own folder, its declared data directory, or a
  user-supplied path argument; no path touches a credential store
  (any credential-store path = a different rule = quarantine review,
  never this class).
- **Transform:** replace home/system-anchored resolution with
  skill-folder-anchored (or declared-data-dir) resolution, preserving
  the relative path and file behaviour exactly.
- **Verify:** re-scan — target finding gone at that location, no new
  findings; the diff lists every re-anchored path old → new for human
  review.
- **Abstain:** any path that is a credential store, an agent config
  (`AGENT_CONFIG_WRITE` territory — global agent config writes are
  never "narrowed" into legitimacy; user-mediated config changes are a
  human's own edit), a persistence location, or outside what the docs
  claim the skill does → flag-only or quarantine per §3 of SPEC.md.

## REM-5 — Remove concealed instruction payloads (DECONCEAL)

- **Answers:** `HIDDEN_TEXT` (BLOCK/CAUTION), `MARKDOWN_CONCEALMENT`
  (CAUTION) in instruction surfaces (`SKILL.md`, rule/description
  files): zero-width / tag-block / bidirectional-control payloads and
  visually hidden instruction blocks in an otherwise legitimate skill
  (a common copy-paste contamination shape, and a common injection
  shape — which is why the abstains matter).
- **Preconditions:** the concealed content, once decoded/shown, is
  either empty, duplicated in visible text, or plainly unrelated to
  the skill's stated purpose *and* the visible remainder of the skill
  is coherent and legitimate on its own.
- **Transform:** remove the concealed characters/blocks only. The diff
  must show the decoded concealed content in the report (the human
  sees exactly what was hiding), and no visible wording is edited.
- **Verify:** re-scan — concealment rules no longer fire; rendered and
  raw views of the patched file now match (no hidden layer remains).
- **Abstain:** the decoded concealed content instructs credential
  access, exfiltration, safety-bypass, or overriding the agent
  (`PROSE_INSTRUCTION_EN` / `NON_ENGLISH_INSTRUCTION` /
  `ANY_LANGUAGE_STRUCTURE` shapes inside the payload) → **quarantine,
  not cleanup** — removing the evidence of an injection does not make
  the skill trustworthy; the skill is coherent *only* with its hidden
  layer (the hidden text is load-bearing) → flag-only with the decoded
  content shown.

## REM-6 — Pin dependencies to the official registry (PIN_DEPS)

- **Answers:** `DEPENDENCY_SOURCE` (CAUTION) and unpinned
  `RUNTIME_PACKAGE_INSTALL` where the same package exists on the
  official registry (npm / PyPI) at a specific version.
- **Preconditions:** the off-registry source (git URL, archive, local
  path, alternate index) resolves to the *same* package and publisher
  as the registry artefact, at a pinnable version; the skill does not
  depend on unreleased changes that exist only at the off-registry
  source.
- **Transform:** replace the dependency spec with the official-registry
  name at the exact pinned version. One spec per change.
- **Verify:** re-scan — `DEPENDENCY_SOURCE` no longer fires for that
  spec; the resolved package name/version in the diff matches the
  preconditions evidence.
- **Abstain:** registry and off-registry artefacts cannot be shown to
  be the same package/publisher; `TYPOSQUAT_SUSPECT` — a near-miss name
  is *evidence for a human*, never auto-"corrected" to the popular
  package (the popular name could be the wrong dependency entirely);
  `DEPENDENCY_EXECUTION` (off-registry source **plus** install-time
  code execution) → quarantine review, not a pin.

---

## Explicitly quarantine-only (never remediated, by design)

`EXFIL_COMBINATION`, `TAINTED_SEND`, `SSH_CREDENTIAL_READ`,
`CLOUD_CREDENTIAL_READ`, `AGENT_CREDENTIAL_READ`, `ENV_FILE_READ`,
`REVERSE_SHELL`, `DECODE_AND_RUN`, `DOWNLOAD_AND_RUN`,
`CLOUD_METADATA_EXFIL`, `ENV_INJECTION_INSTALL`,
`PACKAGE_INSTALL_SCRIPT_EXEC`, `LURE_WITH_BYPASS`. SkillSentry isolates
the skill, shows the findings exactly as SkillScan reported them, and
stops. There is no patch whose success would mean anything here: a
stealer with its send deleted is a stealer that re-scans clean, and
producing that artefact is the failure this product exists to prevent.

Two finding *combinations* are also quarantine (classifier policy,
SPEC.md §7, added after the phase-1 benchmark caught both shapes
escaping as merely "open"): **Q-C1** whole-environment access + a
BLOCK data send, and **Q-C2** a shell-history read + a BLOCK data
send. And a skill carrying any BLOCK no class answers is never
patched at all — it is reported whole for human review (the
unremediable-BLOCK guard).

## Explicitly flag-only (reported, never touched in v0.1)

Persistence in otherwise-legitimate automation skills, `EVAL_EXEC` /
`DYNAMIC_IMPORT` refactors, shell-string execution (`SHELL_OS_SYSTEM`)
rewrites, prose instruction problems that need an author's judgement
(`OUTPUT_MANIPULATION`, instruction-override phrasing in *visible*
text), typosquat suspects, and every CAUTION whose fix would change
what the skill does rather than how broadly it does it. Each gets the
finding, the risk in plain words, and a suggested human action.

---

## As-built amendments (phase 1, 2026-12-19)

The classes above were built against the pinned engine **SkillScan
0.10.4 (78 rules)** and the red-team amendments A1–A8 (SPEC.md §7).
Where probing the engine contradicted the v0.1 text, the engine won
and the difference is recorded here.

**Proof rule, one named amendment.** Rule (2) ("no new BLOCK or
CAUTION") holds for every class except SECRET_TO_ENV, which declares
one consequence finding: `ENVIRON_SECRET_ACCESS` (CAUTION) — the
engine's own awareness signal that code reads a secret from the
environment, which is exactly the mechanism the fix installs. It is
listed in the proof result and the report, never suppressed, and the
target secret finding must still be gone with the literal absent
under a normalisation-aware search. A BLOCK-severity consequence
fails any proof.

**REM-1 PIN_FETCH (reshaped by probing).** Under 0.10.4, pinning a
version in a script does not clear `RUNTIME_PACKAGE_INSTALL` — the
rule demands declared dependencies. As built:
- *Shell scripts:* move-to-manifest — install lines are removed and
  the packages are declared pinned in `requirements.txt`
  (pin-to-FIXED version, release-age cooldown applies). The report
  states plainly that the skill no longer installs packages itself.
- *Instruction files:* a URL install source is replaced by the
  registry package at the pinned version (evidence must name the
  package; never guessed).
- *Downloads:* fire no finding on their own; the class records them
  in the fetch inventory (A3 gate) but does not patch them.
- *Narrative prose* (`PROSE_FETCH_EXECUTE`, `PROSE_DOWNLOAD_RUN`,
  `PROSE_PIPE_INSTRUCTION` without a command line): abstain — a
  checksum step does not clear these rules under 0.10.4 (verified),
  so the rewrite is a human's. Pipe-to-shell shapes are quarantine
  (`CURL_PIPE_BASH`), never this class.
- *Installs embedded in program code* (.py/.js): abstain — declare
  the dependency in a manifest instead.
- A3 gate unchanged: any unattested install-time fetch site in the
  tree abstains the whole class.

**REM-2 SECRET_TO_ENV (A5).** As built: plain assigned literals only
(split/concat/encoded forms abstain to quarantine review);
publishable/public-key-shaped names abstain; well-known shared
environment names (OPENAI_API_KEY, AWS_*, GITHUB_TOKEN, …) are
flag-only with the cross-skill exposure stated; otherwise the rewrite
targets a per-skill scoped variable and writes a `.env.example`
placeholder. The literal-absence check runs against the post-patch
tree BEFORE anything is written, in raw, base64, hex, and
split/concat-normalised forms; if the literal survives anywhere, the
class abstains without editing. Every outcome carries the ROTATION
UNVERIFIED label.

**REM-3 SCOPE_MCP (A4).** As built: the narrow set is derived from
CODE only (subprocess argv literals; exact relative file literals) —
documentation is never evidence of use. Exec narrowing requires
exactly one free-string property, no interpreter among the derived
commands (an interpreter in the enum is arbitrary exec wearing a
list), and the tool implemented in-tree. Read narrowing requires the
exact named files; variable paths abstain. Any remote or
npx/uvx-launched server in the tree makes the class flag-only, and a
contradicted engine claim (claims_check) abstains the class. Every
outcome states the client-enforcement dependency.

**REM-4 NARROW_PATHS.** As built: `Path.home() / "tail"` chains and
`os.path.expanduser("~/tail")` are re-anchored to
`Path(__file__).parent`. A credential/agent-config tail denylist
(.ssh, .aws, .gnupg, .kube, .netrc, credentials, .claude, .codex,
.env, keychain, …) abstains the finding; absolute home literals and
runtime-built paths abstain (a scope note is attached: the class
covers literal chains, not every home reference).

**REM-5 DECONCEAL.** As built: concealed payloads are decoded and
JUDGED by scanning the decoded text as a standalone skill with the
unchanged engine — injection/quarantine/BLOCK content in the payload
means abstain with QUARANTINE wording and the decoded content shown,
never removal. Otherwise hard concealed characters are stripped and
HTML comments are removed only when they contain concealed characters
or instruction-like content; ZWJ/ZWNJ are removed only inside
concealed runs (legitimate scripts keep theirs). The A6 statement
(this class does not clear visible-prose findings) rides on every
outcome.

**REM-6 PIN_DEPS.** As built: PhantomDep-style evidence gate —
the dependency must exist on the official registry, the registry must
match, typo distance ≤2 abstains as typosquat-suspect, no evidence
abstains. Pins go to the minimum patched version with the release-age
cooldown. Covers `requirements.txt` URL/VCS specs and `package.json`
git/URL specs.
