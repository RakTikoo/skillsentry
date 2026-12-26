# Architecture — SkillSentry v0.1

## One engine underneath, unchanged

```
skill / MCP folder ──► SkillScan (unchanged, MIT, subprocess)
                            │  JSON / SARIF findings + verdict
                            ▼
   SkillSentry:  classify ──► patch (branch/copy, one commit per class)
                            ──► re-scan with the same SkillScan
                            ──► proof check (finding gone, nothing new,
                                no suppression used)
                            ──► pin (content hash) ──► report + diff
                            ──► (later) watch: re-scan on upstream change
```

SkillScan stays the free MIT engine in its own repo
(github.com/RakTikoo/skillscan). SkillSentry **depends on it, never
forks or patches it**: findings come in through SkillScan's documented
machine output (`--format json` / `--format sarif`), patches go out as
ordinary file edits to the *skill under remediation*, and proof is a
fresh SkillScan run. If a SkillScan rule is wrong, the fix belongs in
SkillScan, through its own process — SkillSentry never works around a
rule locally, and never carries a private rule delta. (Same shape as
FabReady over KiCad Preflight.)

## Pipeline stages

### 1. Inventory
Walk the locations the user names (skill folders, MCP config manifests,
a repo, a machine's known skill directories) and list what is installed,
where it came from if known, and its current content hash. Read-only.
Nothing is executed — SkillScan's own discipline (files read as text,
symlinks not followed, archives never extracted, scan budgets reported
as `SCAN_INCOMPLETE` rather than a silent PASS) is inherited by
consuming SkillScan rather than re-implementing scanning.

### 2. Scan
Run SkillScan per skill; keep the full finding set (rule, severity,
file, line, OWASP mapping) as the run's ground truth. Exit-code
semantics carry over: a scanner error (exit 3) is a failed run, never a
verdict.

### 3. Classify
Deterministic classifier implementing SPEC.md §3 and
REMEDIATION_CLASSES.md: each finding → remediable (named class, all
preconditions mechanically checked) / quarantine (any quarantine-only
rule present anywhere in the skill — quarantine is per-*skill*, not
per-finding, so a stealer cannot be partially patched around its one
bad rule) / flag-only. The classifier is plain code over the finding
set; no model decides classification.

### 4. Patch
Work in a git branch (if the skill is in a repo) or a copy. One commit
per remediation class, commit message naming the class and the finding
(rule + file + line) it answers. Original tree is never edited in
place. If the user asked for report-only mode (the default for a first
run on a new skill set), patches are produced as diffs and nothing is
written.

### 5. Re-prove
Re-run SkillScan on the patched tree and apply the proof rule from
REMEDIATION_CLASSES.md (target gone, nothing new, no suppression).
Also run the skill's own shipped tests/examples if it has any that can
run without executing untrusted install steps — in v0.1, "has tests" is
reported, not run; running a skill's code is the sandbox phase's job.
Failed proof → that class's commit is reverted, the skill keeps its
original verdict, and the failure is reported with the reason.

### 6. Pin
Record a content hash over the exact vetted tree (same file set
SkillScan scanned) plus the SkillScan version and verdict at pin time.
The pin is the unit the watch phase compares against; a pin is a
statement about *this exact content*, never about a skill in general.

### 7. Report
One report per run: per skill — verdict before → after, patches applied
(class, diff summary), patches abstained (class + abstain reason),
flags (finding + suggested human action), quarantines (findings shown
in full), pins recorded. Plus SkillScan's own honesty limits, restated:
a PASS is "no known-bad patterns found in what was scanned," not "safe."

### 8. Watch (phase 2)
On an upstream update or a schedule: fetch the new version into a
scratch location, scan, compare against the pin. Changed-and-still-clean
→ present for human approval as a new pin candidate. Any new BLOCK, any
quarantine rule, or a hash change with no corresponding upstream
release → quarantine the new version and report. The watch never
auto-accepts, auto-patches a *changed* skill without a fresh human
approval, or auto-installs.

### 9. Sandbox observation (phase 3, spec'd, not in v0.1)
Run a skill in an isolated sandbox (no real credentials, fake home,
network observed and default-denied) and record behaviour: files
touched, network destinations, credential-store touches. Behaviour
evidence is *added* as findings for a human (and, in the hosted phase,
for the badge decision). It never overrides a deterministic verdict:
observed-clean does not clear a BLOCK, and the LLM-mode demarcation
applies to any model summarising the trace.

## Where an LLM may appear (opt-in only)

Per the demarcation in SPEC.md §3: offline deterministic mode is the
default and must be complete without any model. With explicit opt-in, a
model (free tier or local only; no paid API keys) may: explain a finding
in plainer words, draft the human summary of a diff, and *propose* a
patch for a flag-only finding for a human to review as a suggestion —
clearly labelled as unproven until a human applies it and the re-scan
proves it. A model never classifies, never decides a verdict, and can
add or raise a finding but never clear or soften a deterministic BLOCK.

## Repo layout (planned, nothing built yet)

```
skillsentry/
  classify/          deterministic finding → class/quarantine/flag mapping
  remediate/         one module per class: pin_fetch, secret_to_env,
                     scope_mcp, narrow_paths, deconceal, pin_deps
  proof/             re-scan runner + proof-rule checker + hash pinning
  report/            run report (text / Markdown / JSON)
  watch/             phase 2: upstream change detection vs pins
benchmarks/          public benchmark harness + corpus notes
tests/               unit + adversarial suites (see BENCHMARK.md)
```

## As built (phase 1, 2026-12-19)

**Engine pin.** SkillScan **0.10.8 (81 rules)** is the one named
engine (red-team RT-V6). `skillsentry/engine.py` locates it via
`SKILLSENTRY_SKILLSCAN_SRC`, an installed package, or a PATH
executable — in that order — and refuses any other version. There is
no vendored copy and no fallback scanner: if the engine cannot be
found, SkillSentry stops and says so.

**Pin decision: pinwatch is CONSUMED, not re-implemented.** The red
team found that SkillScan itself ships a pinwatch (`--pin` /
`--check-pin`, format `skillscan-pin/1`) in the 0.10.4 main line: it
fingerprints every tree entry (regular files of all types, symlink
target text AND resolved content, permission bits, special files by
kind) and classifies drift as unchanged / files-changed /
scan-changed, with rule-set version changes noted separately. That is
exactly the Pin stage, built and tested by the engine's own project —
a second SkillSentry pin format would have split the ecosystem's
pins for no gain. So `skill.lock` (format `skillsentry-lock/1`)
*wraps* the pinwatch pin file and adds what pinwatch does not carry:
description/annotation hashes, source commit, publisher + provenance
identity, verdict and findings summary, the A6 claim scope, a
re-verify-by date, the cooldown, and revocation state. The pin store
lives outside the skill tree (default `~/.skillsentry/store`).
Reuse, also per the red team: the Handoff Reconciler's
freeze/reconcile model shapes the local pin store (its pattern, not
its git dependency), and PhantomDep PR Gate is PIN_DEPS' evidence
engine (registry existence, age, typo distance, publisher) via the
operator-supplied evidence bundle — the core path stays offline.

**Layout as built** (flat package, stdlib only):

```
skillsentry/
  engine.py       engine location, version gate, scan/pin/check-pin
  classify.py     buckets: quarantine / injection / per-class / flag-only
  provenance.py   publisher/provenance gate (runs before any patch)
  claims.py       A6 claim scope attached to every artefact
  remediate/      one module per class + the evidence bundle
  proof.py        re-scan proof loop, snapshot/diff, consequence rules
  pipeline.py     scan / remediate orchestration (patch on a copy,
                  per-class proof, per-class revert)
  lockfile.py     skill.lock over the engine pinwatch pin
  surface.py      behaviour surface (endpoints/permissions/binaries)
  watch.py        whole-artifact + behaviour diff vs the lock
  badge.py        signed attestation prototype (local HMAC key +
                  hash-chained ledger; labelled prototype)
  report.py       text + JSON reports in SkillScan's house style
  cli.py          scan / remediate / pin / watch / badge / revoke /
                  verify-badge; exit codes mirror the engine
tests/            39 tests (per-class fix+abstain, proof traps,
                  pipeline routing, lock/watch/badge)
benchmarks/       generated corpus (153 cases) + runner + RESULTS.md
```

**Watch as built** goes beyond the phase-2 sketch above in one
respect the research demanded: the diff is whole-artifact +
behaviour (files via pinwatch, endpoints, permissions, binaries,
description/annotation hashes, archive member hashes, provenance
identity) — a description-only diff would have missed the
postmark-mcp shape, where only code changed. Watch never
auto-accepts; a missing pin file is a loud error, an exceptions
file voids the lock, a stale lock says so.

**Badge as built** is a local prototype only: an HMAC-signed
attestation whose claim is exactly the A6 sentence, recorded in a
local hash-chained append-only ledger, revocable only by a named
human with a recorded reason (A7). Production needs Sigstore-style
keyless signing and a public transparency log; the artefact says so
on its face.

Deterministic core in pure Python stdlib, matching SkillScan's
constraint, so a remediation run is reproducible on any machine with
Python 3 and a SkillScan checkout — and auditable end to end.

## Front doors (in build order)

1. **CLI first** — `skillsentry scan|remediate|verify <path>` over a
   local folder set; report-only by default, `--apply` writes the
   branch/copy. This is the prove-or-kill vehicle.
2. **GitHub Action / PR bot second** — for skill *authors*: on a PR to a
   skill repo, scan, propose remediation commits on the PR branch, post
   the before → after proof. Permissions limited to the author's own
   repo; never merges.
3. **Hosted watch + badge service last** — the paid layer in
   MONETIZATION.md; not part of this repo.

Built out of that order (2026-12-19, v0.2.0): an **MCP server front
door** (`skillsentry/mcp_server.py`; `skillsentry mcp` /
`skillsentry-mcp`, stdio only) exposing scan / remediate /
pin_status / guard_status over the same pipeline, so MCP clients
can check a skill at install time and SkillSentry can be listed on
the MCP Registry when a listing is approved. It adds no new core
capability and no exception to any rule above — remediation stays
staged-copy-only with no promote tool — and the JSON-RPC protocol
is hand-implemented in stdlib to keep the core dependency-free
(the official `mcp` SDK's 31-package tree, incl. HTTP servers,
was evaluated and rejected for this build).

## Approvals

Local building needs none. Any push, publication, badge launch, or
user-recruitment post is public-facing → Rakshit's go-ahead first, with
the approval count stated beforehand. The commercial
layer stays designed-only throughout.
