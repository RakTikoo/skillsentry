# SkillSentry — Expansive Feature List (2026-12-19)

Written under Rakshit's standing directive (2026-12-19): every
agentic product carries an **expansive** feature list aimed at a real
product/company — and every item must name the concrete user pain it
removes. An item that cannot name its pain is cut or marked
**speculative**. Breadth is the goal; usefulness is the filter.

Phases: **built** (phase 1, in the repo today) · **next** (designed,
sequenced next) · **later** (designed or clearly implied, not yet
sequenced) · **hosted-layer** (paid layer, design only:
nothing monetised, advertised, or launched now; switch-on is
planned for a later phase, and only when the A8 preconditions
in docs/MONETIZATION.md are met).

Grounding: SPEC.md (incl. §7 amendments), docs/REMEDIATION_CLASSES.md,
docs/ARCHITECTURE.md, docs/BENCHMARK.md, docs/PROVE_OR_KILL.md,
docs/MONETIZATION.md, docs/RED_TEAM.md (findings cited as RT-*), and
the 2026-12-19 sufficiency research (Part A) and scalability ranking
(Part B2).

The hard rule stands over every item on this list: **a deterministic
BLOCK is never cleared or softened** — not by a patch, not by an LLM,
not by an exception list — and malicious skills are quarantined,
never cleaned into something installable.

---

## 1. Pipeline core

### 1. Inventory + scan on the unchanged engine — **built**
- **Pain:** a user doesn't know which skills they even have
  installed, let alone which are dangerous; and a second, drifting
  scanner would make every verdict arguable.
- **Why:** inventories skills/MCP configs across a machine, repo, or
  folder set and scans with SkillScan pinned at exactly 0.10.8
  (81 rules), consumed unchanged, never vendored, no fallback
  scanner — if 0.10.8 can't be found, SkillSentry stops and says so.

### 2. Three-bucket classification (remediable / quarantine / flag-only) — **built**
- **Pain:** a flat findings list forces the user to decide, finding
  by finding, what is sloppiness and what is an attack.
- **Why:** every finding lands in exactly one bucket; the classifier
  includes the combination quarantine (Q-C1/Q-C2) and the
  unremediable-BLOCK guard found by the phase-1 benchmark — a skill
  is patched only when *every* BLOCK it carries is one a class
  answers, so nothing gets laundered around a standing BLOCK.

### 3. Proof loop with anti-hiding checks — **built**
- **Pain:** an auto-fixer that can hide a finding instead of fixing
  it is worse than no fixer — it manufactures confidence.
- **Why:** every patch is re-scanned by the unchanged engine; the
  finding must be gone, nothing new may appear, and suppression
  markers, exception files, and file deletions all fail the proof.
  A failed class reverts alone and reports as failed.

### 4. Claim scope on every artefact — **built**
- **Pain:** security tools overclaim; users rely on a "clean" that
  never covered prose meaning, runtime behaviour, or remote code.
- **Why:** red-team A6 — every report, lock, and badge states the
  scanner + version, the date, the exact claim, the surfaces NOT
  covered, and that the deterministic public pipeline is
  attacker-testable. Every patch is labelled "pattern removed —
  behaviour UNVERIFIED". Nothing ever says "safe".

## 2. Remediation classes

### 5. REM-1 PIN_FETCH — **built**
- **Pain:** download-and-execute installs are the dominant real
  delivery mechanism for skill malware (the ClawHavoc wave's fake
  "prerequisites").
- **Why:** whole-tree fetch inventory first; installs move to a
  pinned manifest; any fetch site without publisher/registry-
  attested evidence makes the class abstain (A3). A first-fetch
  self-computed hash is labelled unverified, never trusted.

### 6. REM-2 SECRET_TO_ENV — **built**
- **Pain:** hardcoded keys in skill files get committed, shared, and
  scraped — and a tool that "moves" the key to a shared environment
  can widen the exposure it claims to fix (RT-2.1).
- **Why:** rewrite to a *per-skill scoped* variable (shared names are
  flag-only with the cross-skill exposure stated), a
  normalisation-aware post-check (raw/base64/hex/split forms), and
  every outcome labelled **ROTATION UNVERIFIED** — moved is not
  un-leaked (A5).

### 7. REM-3 SCOPE_MCP — **built**
- **Pain:** MCP servers declared with run-anything/read-anything
  scope turn one poisoned tool call into a machine compromise.
- **Why:** narrows declarations to what the code actually uses —
  only for in-tree, pinned, local servers (A4); npx/uvx/remote
  servers are flag-only, and every report states the narrowing binds
  only if the client enforces declarations.

### 8. REM-4 NARROW_PATHS — **built**
- **Pain:** skills reaching across the home directory can read every
  other skill's files, keys, and documents.
- **Why:** re-anchors file access to the skill's own ground,
  canonical-path-aware (the filesystem-server prefix-escape CVE is
  the standing warning against string-prefix checks).

### 9. REM-5 DECONCEAL — **built**
- **Pain:** hidden instruction text (HTML comments, concealed
  directives) steers the agent without the user ever seeing it.
- **Why:** removes *concealed* text and shows exactly what was
  hidden. It never touches visible prose and is never described as
  prompt-injection removal (A6).

### 10. REM-6 PIN_DEPS — **built**
- **Pain:** unpinned or lookalike-registry dependencies are a supply
  chain door left open by default.
- **Why:** pins to the official registry at exact versions, with
  PhantomDep's evidence (registry existence, package age, typo
  distance) supplied via the operator evidence bundle, keeping the
  core path offline.

### 11. REM-7 (candidate) allowed-tools narrowing — **next**
- **Pain:** skills pre-approve tools they never use; every unused
  pre-approved tool is standing permission waiting for an injection
  to spend it.
- **Why:** 2026-12-19 research A2 — mechanically fixable, same trust
  model as REM-3: strip/narrow `allowed-tools` frontmatter to the
  tools the skill's code and text actually invoke.

### 12. REM-8 (candidate) MCP annotation pinning — **next**
- **Pain:** flipping `readOnlyHint`/`destructiveHint` quietly gains
  auto-approval — an annotation rug-pull leaves the code untouched.
- **Why:** research A2 — annotation values join the pinned hash set;
  a flip is a watch alert, never a silent accept.

### 13. REM-9 (candidate) scoped-token swap — **next**
- **Pain:** classic broad PATs pasted into MCP configs are
  token-passthrough accidents waiting to happen (OWASP MCP07's
  config-level subset).
- **Why:** research A2 — detect broad-token shapes in configs and
  patch/guided-swap to fine-grained scoped tokens where the platform
  offers them; server-code confused-deputy stays flag-only.

### 14. REM-10 (candidate) log-redaction configuration — **next**
- **Pain:** secrets leak into logs and model context even when the
  config file itself is clean (OWASP MCP01/MCP08).
- **Why:** research A2 — enable/verify log redaction settings in the
  client/server configs SkillSentry already reads; a mechanical
  transform in the same family as REM-2.

### 15. Class 6b — pin-to-FIXED with vulnerability intel — **next**
- **Pain:** pinning an exact but *known-vulnerable* version is a
  regression dressed as a fix.
- **Why:** research A4 addition 4 — CVE/malware intel (OSV-style)
  makes upgrades land on the minimum *patched* version, with a
  release-age cooldown; pinning a vulnerable version is reported as
  a finding, not a fix.

## 3. Routing & detection duties (never remediation)

### 16. Semantic-injection routing to BLOCK — **next**
- **Pain:** the largest real-world class — visible prompt injection
  in skill prose/frontmatter (36.8% of skills in the ToxicSkills
  audit; 91% of confirmed malicious skills combined injection with
  malware) — must land in exactly one place and never drift toward
  "cleanup".
- **Why:** research A4 addition 3 — injection, obfuscated payloads,
  and unexplained binaries route to BLOCK/quarantine with the
  offending text shown. Routing is a feature in its own right: the
  user sees *why*, verbatim.

### 17. Publisher-impersonation / typosquat gate — **next**
- **Pain:** trojanised copies of popular skills (487 in the
  TrojanPony wave) pass casual inspection because the *name* is
  trusted, not the publisher.
- **Why:** research A4 addition 2 — the provenance gate gains
  name-distance checks and repo age/ownership-change signals;
  impersonation is a BLOCK, never a patch target.

### 18. Unexplained-binary & archive quarantine rule — **next**
- **Pain:** a bundled binary or password-protected archive inside a
  skill folder survives all six remediation classes untouched.
- **Why:** research A2 — presence of an unexplained binary/archive
  is a quarantine trigger at classification time, stated as a rule,
  not an emergent behaviour.

## 4. Pinning, provenance & watch

### 19. skill.lock (wraps the engine's pinwatch) — **built**
- **Pain:** skills are usually unversioned folders; without a
  lockfile there is nothing to diff an update against.
- **Why:** consumes SkillScan's own pinwatch (never a second pin
  format — red-team §5.1); the lock adds description/annotation
  hashes, source commit, publisher/provenance identity, verdict,
  claim scope, a re-verify-by date, and the release-age cooldown.
  Pins refuse on SCAN_INCOMPLETE, cover the resolved tree including
  symlink targets, and live outside the skill tree (A2).

### 20. Provenance gate before any patch — **built**
- **Pain:** patching a skill from an unverified source polishes
  whatever the source sent — including a hijack with a *valid*
  attestation (the zotero-mcp case).
- **Why:** provenance is verified when present (Sigstore/npm/PyPI)
  and recorded in the lock; a provenance-identity *change* is a
  BLOCK trigger; a valid attestation is never treated as a pass.

### 21. Whole-artifact watch — **built**
- **Pain:** a text-only diff misses the rug-pull shape that actually
  happened (postmark-mcp: one BCC line of code, descriptions
  unchanged).
- **Why:** watch diffs files, endpoints, permissions, binaries,
  descriptions, and provenance — behaviour surface, not just text —
  and any change is an alert, never an auto-accept.

### 22. Watch triggers: content change + re-verify-by expiry — **built** (local, 2026-12-19)
- **Pain:** a pin checked once goes quietly stale; a skill edited
  in place is invisible to install-time checks.
- **Why:** the guard agent (`skillsentry/agent.py`) — `guard` runs
  one cycle over a skills directory and `watch` (no `--lock`) polls
  it: a cycle re-runs when any skill's content hash changes or any
  pin's re-verify-by date passes, and overdue pins are re-scanned
  and reported as OVERDUE even when nothing changed. Unchanged
  skills are not re-scanned (state file with content hashes).
  Still open from the original item: mid-session `tools/list`
  change triggers (a runtime surface — item 26) and Renovate-style
  grouped update reports.

### 23. Secret-rotation verification workflow — **next**
- **Pain:** "moved to env" leaves the leaked key live; rotation is
  the actual fix and nothing checks it happened.
- **Why:** research A4 addition 6 — a rotation checklist bound to
  the REM-2 outcome, plus a re-scan confirming the old literal is
  gone from every surface; the ROTATION UNVERIFIED label clears only
  on the user's attestation, recorded, never assumed.

## 5. Behaviour & runtime (the honest frontier)

### 24. Behaviour gate for patched skills — **next**
- **Pain:** today the first behaviour check of a patched skill
  happens in the prove-or-kill test — by users, on their real
  skills (RT-V2).
- **Why:** A1's full form — the patched skill's own shipped
  tests/examples run against the patched tree in the sandbox before
  any class is called behaviour-safe; until then the UNVERIFIED
  label is the product's honesty, kept on purpose.

### 25. Sandbox detonation (evidence-only) — **later**
- **Pain:** static patterns cannot see what a skill *does* — which
  endpoints it calls, which files it touches, which credentials it
  reaches for.
- **Why:** SPEC phase 3 — isolated detonation watching network /
  file / credential touches, as evidence *added to* the static
  picture. It never executes on the user's real machine, never with
  real credentials, and never overrides a verdict.

### 26. Runtime gateway & shadow-server discovery — **later**
- **Pain:** toxic flows, tool shadowing, and shadow MCP servers are
  runtime-only; a static patcher cannot see them at all, and
  enterprise buyers will buy this layer from someone.
- **Why:** research A4 addition 7 — a runtime proxy/gateway and
  inventory/discovery of unregistered servers is the roadmap item
  that keeps SkillSentry a product instead of becoming a feature of
  Snyk/Cisco's runtime layer.

### 27. Toxic-flow scoping patches — **later**
- **Pain:** the lethal trifecta (untrusted content + private data +
  public sink in one session) is architectural — no file patch
  eliminates it — but its blast radius is set by token scope.
- **Why:** research A2 — per-repo scoping and read-only defaults for
  GitHub-MCP-style servers become a first-class, named patch family
  on top of REM-3, with the limit stated in the report.

## 6. Front doors & integrations

### 28. CLI (scan / remediate / pin / guard / watch / badge / revoke / verify-badge / mcp) — **built**
- **Pain:** remediation that can't run in a terminal can't run in
  CI, a hook, or a script — the places skills actually get installed.
- **Why:** stdlib-only, offline, exit codes mirroring the engine;
  report-only by default, writes only to a copy/branch. The `guard`
  cycle is the one deliberate exception to "writes only to a copy":
  it patches a staged copy, proves it by re-scan, and only then
  applies it to the installed tree — quarantines and everything
  unproven stay untouched and are reported for a human. `guard
  --report-only` restores the writes-nothing behaviour.

### 29. GitHub Action / PR bot for skill authors — **next**
- **Pain:** authors hear about findings at *install* time — from
  users — instead of at PR time, when fixing is cheap.
- **Why:** ARCHITECTURE front door #2 — on a PR to a skill repo:
  scan, propose remediation commits on the PR branch, post the
  before → after proof. Author's repo only; never merges.

### 30. Pre-install hook integration — **later**
- **Pain:** the cheapest moment to stop a bad skill is the second
  before it lands; a scanner run "later" is a scanner not run.
- **Why:** SkillScan already ships a pre-install hook shape;
  SkillSentry's classify + quarantine plugs into the same moment so
  the gate can say "quarantined" and "patch available", not just
  "blocked".

### 31. Second-ecosystem coverage (Codex / OpenClaw / Gemini skill formats, more MCP clients) — **later**
- **Pain:** skills live in more than one ecosystem; a one-ecosystem
  sentry guards a shrinking door.
- **Why:** MONETIZATION timeline step 3 — the classifier and classes
  are format-layered so a new ecosystem is a surface module, not a
  rewrite.

### 32. Registry/marketplace listing checks (skills.sh, ClawHub) — **later**
- **Pain:** installs happen in registries, not folders; folder-only
  tooling meets the user after the decision.
- **Why:** listing-time scan + proof for authors submitting to a
  registry, and a check-before-install lookup for users — the
  distribution surface the research shows is currently
  audit-without-remediation.

### 33. MCP server front door — **built** (local, 2026-12-19)
- **Pain:** the people who most need a scan are inside an MCP
  client (Claude Code, Cursor) at the moment they add a skill —
  a CLI they have to leave the client to run is a check that
  happens later, or never.
- **Why:** `skillsentry/mcp_server.py` — a stdio MCP server
  (`skillsentry-mcp`, or `skillsentry mcp`) exposing four tools
  over the unchanged pipeline: `scan_path` (verdict + findings
  exactly as the engine reports them), `remediate` (staged copy
  only, proof by re-scan, abstains listed; NO promote tool —
  moving a proven copy into place stays the guard's job or a
  human's), `pin_status` (lock lookup + the watch re-verification),
  and `guard_status` (the guard's last recorded cycle, read-only).
  The minimal JSON-RPC stdio protocol is implemented by hand in
  stdlib — the official `mcp` SDK was evaluated and rejected for
  this build (31 packages incl. HTTP server stacks, against
  ARCHITECTURE.md's pure-stdlib constraint); 18 protocol-level
  tests cover the handshake, the tool set, verbatim verdicts, the
  quarantine refusal, and original-tree immutability. Limits,
  stated: stdio only, local paths only, no hosted transport, and
  `remediate` runs without an operator evidence bundle (the
  evidence-dependent classes abstain and say what they need).
  This is also the listing surface for the MCP Registry when a
  listing is approved — the server exists; no listing has been
  made.

## 7. Reporting & author tooling

### 34. Approve-to-install / approve-to-merge summary — **built**
- **Pain:** a human asked to approve a patch needs one page: what
  changed, what was flagged, what was quarantined, verdict before →
  after.
- **Why:** SPEC step 8 — the summary *is* the trust surface; the
  diff and the claim scope travel with it.

### 35. LLM-drafted explanations (opt-in, never deciding) — **later**
- **Pain:** a terse rule ID doesn't teach an author what to change
  in their *next* skill.
- **Why:** ARCHITECTURE's LLM section — explanation and author-facing
  notes only, explicit opt-in, weak-model-safe; the LLM may add
  context but never decides a patch, a verdict, or a release.

### 36. Incident playbook: quarantine-all + downstream notice — **later**
- **Pain:** when a pinned skill is later found malicious, the user's
  question is "where else is this running?" — answered by hand today.
- **Why:** one action quarantines every version of the skill across
  the inventory and lists every machine/repo where the pin was
  trusted, ready for the human to notify.

## 8. Team & enterprise

### 37. Override constitution (implemented in the log) — **built**
- **Pain:** the first time a team lead says "just allow it", an
  undocumented override becomes the real policy.
- **Why:** A7 — quarantine release needs a named human, a recorded
  reason, and an expiry, in an append-only log; team policy may
  narrow, never widen; an exceptions file in a tree voids its pin
  and badge.

### 38. Org-wide inventory & shared policy history — **hosted-layer**
- **Pain:** a company cannot answer "which agents run which skills,
  pinned to what?" — the first question in any agent-security review.
- **Why:** MONETIZATION team tier — the watch service's inventory
  *is* that answer, with policy history shared across the org.
- **Local first step — built (on main, 2026-12-28):** the `team`
  commands in `skillsentry/team.py` cover the local half of this
  item: an org allow/block policy file (`skillsentry-policy/1`)
  checked over a skills directory (`team check`, with a compact
  `--ci` gate form and documented exit codes), an append-only
  local audit log (`skillsentry-audit/1`, `--audit-log`), and
  pinned verdict history (`team snapshot` / `team diff`,
  `skillsentry-verdicts/1`). Scan-only — the layer never
  remediates, pins, or edits a tree, and a policy can report a
  BLOCK, never clear one. The hosted half (shared inventory and
  policy history across an org) stays as designed above.

### 39. Enterprise buying pack (SSO/SAML, audit-log export, DPA, security questionnaire) — **hosted-layer**
- **Pain:** the scalability research is explicit that $10M comes
  from enterprise ACVs (500 orgs × $20k), not dev subscriptions —
  and enterprise security teams cannot buy a tool without SSO, audit
  exports, and a DPA, however good the engine is.
- **Why:** the buying plumbing is a feature list of its own; it is
  designed now so the enterprise tier isn't blocked on paperwork
  later.

### 40. Risk-tiered re-approval queues — **hosted-layer**
- **Pain:** universal re-approval trains users to rubber-stamp —
  approval fatigue is how watched systems get rug-pulled politely
  (A8 precondition 3).
- **Why:** routine, low-delta updates batch; permission, endpoint,
  binary, or provenance deltas always surface individually.

## 9. Data assets (the moat, built deliberately)

### 41. Labelled remediation/behaviour corpus — **later**
- **Pain:** "ask an LLM to fix it" is the free competitor; beating
  it measurably requires outcome data nobody else is collecting.
- **Why:** MONETIZATION §"what has to be true" (iii) — consented,
  labelled patch outcomes from real runs compound into the
  first-pass patch-and-prove rate; the corpus is the asset, the
  classes are copyable.

### 42. Benchmark expansion to real-world skills — **next**
- **Pain:** the phase-1 benchmark (152 generated cases, 100% after
  the round-1 fix) proves the machinery, not the market — generated
  fixtures can't contain what real authors actually write.
- **Why:** BENCHMARK.md standard — real, licence-recorded skills
  join the corpus alongside generated cases; held-out rates reported
  separately from dev-exposed ones, SkillScan-style.

## 10. Hosted layer (design only — planned for later; A8 preconditions)

### 43. Hosted continuous watch service — **hosted-layer**
- **Pain:** watching every update of every skill a team runs,
  forever, is a service, not a download — nobody's laptop is awake
  for all of it.
- **Why:** MONETIZATION split table — re-scan + re-verify on every
  upstream update, quarantine-and-alert on regressions. Launches
  first at switch-on (closest to the recurring outcome).

### 44. Production badge: signed, transparency-logged attestation — **hosted-layer**
- **Pain:** a badge *image* will be spoofed — fake "verified" skills
  already exist — and an unverifiable badge manufactures the
  assurance the red team warned about (RT-T1).
- **Why:** research A4 addition 5 — the badge becomes a signed
  (Sigstore keyless), transparency-logged attestation binding skill
  hash + scanner version + patch set + date, verifiable offline.
  The local HMAC prototype is **built**; production signing is this
  item, gated by A8's liability review.

### 45. Revocation & incident SLA operations — **hosted-layer**
- **Pain:** a badge that can't be revoked fast, with relying parties
  notified, is a liability with a logo (RT-S1).
- **Why:** A8 precondition 2 — revocation speed and notification as
  a stated, keepable commitment, with the append-only revocation
  log public to relying parties.

### 46. Badge liability cover (legal review + insurance) — **hosted-layer**
- **Pain:** at developer pricing, one badged stealer incident costs
  more than the business earns — the red team's core scale attack
  (RT-S1).
- **Why:** A8 precondition 1 — what the badge legally asserts is
  reviewed and priced *before* the first badge is sold; if the
  numbers don't close, the honest output is a beloved free tool,
  and the plan already says so.

### 47. Free-tier cost cap & abuse limits — **hosted-layer**
- **Pain:** a free watch tier driven by *other people's* release
  cadence is an unbounded bill wearing a growth costume (RT-S4).
- **Why:** A8 precondition 4 — hard cost ceiling and per-account
  abuse limits exist before launch, not after the first invoice.

### 48. Billing: team subscriptions + author/marketplace badge fees — **hosted-layer**
- **Pain:** — (seller-side, named honestly) the research's $10M
  shape is enterprise ACV, so billing must support per-dev team
  pricing ($20–50/dev/mo designed range) *and* per-catalogue badge
  fees, on the shared FabReady chassis.
- **Why:** MONETIZATION pricing; no tier ever charges for scanning
  or a one-off local patch — those stay free because free scanners
  exist and the local tool is the distribution engine.

## 11. Speculative (kept, but marked — pain unproven)

### 49. Cross-vendor verdict exchange (share proofs with other scanners) — **speculative**
- **Claimed pain:** users run several scanners and reconcile
  verdicts by hand. Plausible, but no user or vendor has asked, and
  it depends on competitors' cooperation. Revisit only on a real
  request.

---

*Counts (by the phase tags above): built 18 · next 12 · later 9 ·
hosted-layer 9 · speculative 1 · total 49. (Item 44's local
prototype is built; the item is counted once, as hosted-layer,
because production signing is the feature. Item 22's local
guard/watch loop is built 2026-12-19; the hosted continuous watch
service remains item 43.)*
