<p align="center"><img src="icon.png" width="140" alt=""></p>

# SkillSentry

<!-- mcp-name: io.github.RakTikoo/skillsentry -->

A scanner flags one of your AI-agent skills as risky — then the work starts. SkillSentry fixes the small mechanical problems it can prove (an unpinned fetch, a secret committed by mistake, an MCP tool declared far broader than the code needs), re-runs the unchanged SkillScan on the fixed copy to prove the problem is gone, and pins the vetted version.

![SkillSentry scanning and remediating a sample skill](docs/demo.gif)

*A real run, recorded as it happened: `skillsentry scan` and
`skillsentry remediate` on the shell-automation sample skill (a
CAUTION fixture from the SkillScan samples). Its findings are
flag-only, so nothing is patched and the verdict stays CAUTION.*

**Measured results, method, and limits:** https://raktikoo.github.io/skillsentry/proof.html

**Web page:** https://raktikoo.github.io/tools/skillsentry/

**Standing verdict record (dated, append-only; failures included):** https://raktikoo.github.io/skillsentry/verdict-record.html

**Status: phase 1 built and benchmarked (2026-12-19). Public MIT
repo and PyPI package (`skillsentry-agent`); the hosted watch/badge
layer is designed only and stays off for now; it is planned for
a later phase. The local guard/watch agent layer (`guard` + polling
`watch`, below) and the MCP server front door (`skillsentry mcp`,
below) are built locally (2026-12-19) and not yet in a published
release.** The team layer (`team check` / `team snapshot` /
`team diff`, below) is on `main` and not yet in a
published release; it is designed as the layer a team or company
would run over its installed skills, and stays off by default —
nothing in it runs unless it is invoked.

**Install:** `pip install skillsentry-agent` — plus the engine:
SkillSentry runs on SkillScan 0.10.8 exactly (clone
[RakTikoo/skillscan](https://github.com/RakTikoo/skillscan) and set
`SKILLSENTRY_SKILLSCAN_SRC` to its path, or have `skillscan` on
PATH). No other engine version is accepted, and there is no
fallback scanner: if 0.10.8 cannot be found, SkillSentry stops and
says so.

SkillSentry is the agentic evolution of SkillScan: SkillScan *checks*,
SkillSentry *fixes, re-proves, pins, and watches*.

[SkillScan](https://github.com/RakTikoo/skillscan) — the existing free
MIT tool — scans an AI-agent skill or MCP server before you install it
and gives one deterministic verdict (BLOCK / CAUTION / PASS). Scanning
alone is not a product: free scanners already exist. SkillSentry is
the layer on top that does the next job:

1. Run SkillScan — pinned at **0.10.8 (81 rules)**, unchanged — on the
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

- Test suite: **82 tests, all passing** — per-class fix + abstain
  cases, proof-loop must-never-clear traps, pipeline routing
  (including combination quarantine), lock/watch/badge, the
  guard agent (full cycle, no-change second cycle, quarantine
  immutability, overdue-pin re-verification, watch loop), the
  MCP front door (protocol handshake and tool set, verbatim
  verdicts through the server, quarantine refusal, original-tree
  immutability, stdio session end to end), and the team layer
  (policy matching, blocked/unlisted gate exits, audit-log
  appends, snapshot → diff round trips).
- Benchmark (153 generated cases; `benchmarks/RESULTS.md`):
  patch precision 100% (120/120 patched outcomes, construction-
  checked), remediation recall 100% (120/120), must-abstain 100%
  (23/23 adversarial + trap cases), clean controls untouched
  (10/10). Round 1 of this benchmark caught two stealer shapes
  escaping quarantine (must-abstain 72.7%); the classifier fixes
  are recorded in SPEC.md §7 and the round history in
  benchmarks/RESULTS.md.
- Proof run (10 hand-authored samples in `proof/`; 2026-12-25):
  all 6 planted class risks detected, remediated and re-proven
  (independent re-scan: 4 PASS, 2 CAUTION — both explained on the
  page), 2 benign skills unchanged, 2 quarantine-only shapes
  refused. Measured results and re-run commands:
  [the proof page](https://raktikoo.github.io/skillsentry/proof.html);
  full record in `docs/BENCHMARK_RECORD.md`.
- The engine is never modified, never vendored, and there is no
  fallback scanner: if SkillScan 0.10.8 cannot be found, SkillSentry
  stops and says so.

## Commands

```
skillsentry scan <skill>                      # classify + gate, no edits
skillsentry remediate <skill> [--out DIR] [--evidence FILE] [--pin]
skillsentry pin <skill> [--store DIR]         # write skill.lock
skillsentry guard <skills-dir> [--evidence FILE] [--report-only]
skillsentry watch <skills-dir> [--interval N] # poll; re-run guard on change
skillsentry watch <skill> --lock FILE         # diff vs the lock
skillsentry badge <lock-file> [--store DIR]   # local prototype only
skillsentry revoke <attestation-id> --by NAME --reason TEXT
skillsentry verify-badge <attestation-file> [--skill DIR]
skillsentry mcp                               # MCP server on stdio (or: skillsentry-mcp)
skillsentry team check <skills-dir> --policy FILE [--ci] [--audit-log FILE]
skillsentry team snapshot <skills-dir> --out FILE [--policy FILE] [--audit-log FILE] [--html FILE]
skillsentry team diff <skills-dir> --against FILE [--policy FILE] [--audit-log FILE] [--format text|json|html]
```

## Use it as an MCP server

`skillsentry mcp` (equivalently, the `skillsentry-mcp` command)
runs SkillSentry as a Model Context Protocol server on stdio, so
an MCP client — Claude Code, Cursor, and similar — can check a
skill at the moment you are about to add it. Add it to the
client's MCP config:

```json
{
  "mcpServers": {
    "skillsentry": {
      "command": "skillsentry-mcp",
      "env": { "SKILLSENTRY_SKILLSCAN_SRC": "/path/to/skillscan" }
    }
  }
}
```

(The `env` entry is only needed when SkillScan is not installed as
a package or on PATH — the engine location rules are the same as
the CLI's, and if SkillScan 0.10.8 cannot be found the tools fail
with a plain error rather than substituting another scanner.)

Four tools, each a thin call into the same pipeline the CLI runs:

- **`scan_path`** — scan a folder; returns the verdict and findings
  exactly as the engine reports them. Read-only.
- **`remediate`** — patch a staged copy and prove each fix by
  re-scan; returns what was proven fixed, what was abstained on and
  why. The original tree is never modified, and there is no
  promote tool: moving a proven copy into place stays the guard's
  job or yours. A quarantined skill returns a quarantine report —
  no copy, no cleaning. It runs without an operator evidence
  bundle, so evidence-dependent classes (PIN_FETCH, PIN_DEPS)
  abstain and say what they need; use the CLI's `--evidence` for
  those.
- **`pin_status`** — whether the skill is pinned, and if so a full
  re-verification against its lock (pinwatch check, description /
  annotation / behaviour diffs, fresh scan). Read-only.
- **`guard_status`** — the guard agent's last recorded cycle:
  when it ran, and per skill the last verdict, disposition, and
  re-verify-by date. Read-only; it never runs a cycle.

Limits, stated plainly: stdio transport only, local paths only,
no hosted transport. The protocol is implemented in stdlib
(JSON-RPC over stdio) — no new runtime dependencies — and every
hard rule below applies unchanged through this front door: no
tool can clear or soften a BLOCK, suppress a finding, or present
a quarantined skill as fixed.

## The guard agent

`guard` runs one agent cycle over a directory of installed skills:
inventory, scan each new/changed skill with the unchanged engine,
remediate only the provable classes — on a staged copy, proved by
re-scan, and only then applied to the installed tree — update each
skill's pin, and write a JSON + text report (new / changed / clean /
remediated with before → after verdicts / quarantined /
re-verified / needs-a-human). Unchanged skills are not re-scanned
(a state file tracks content hashes); a pin past its re-verify-by
date is re-verified anyway and reported as overdue. `watch`
(without `--lock`) polls the directory and re-runs the cycle when a
skill's content changes or a pin comes due. `--report-only` shows
what the agent would do and changes nothing.

The agent inherits every hard rule below: quarantined skills are
listed and left byte-identical, never cleaned; flag-only findings,
abstentions, and failed proofs go to the report's needs-a-human
list, untouched; an exceptions file in a tree voids its pin and
blocks the agent from remediating or pinning that tree.

Exit codes mirror SkillScan's (0/1/2/3). Offline by default, stdlib
only, no network calls in the core path. Facts SkillSentry cannot
know offline (a publisher's hash, the current patched version of a
package) come from an operator-supplied evidence file; no evidence,
no patch — the class abstains and says what it needs.

## The team layer (opt-in, local)

The `team` commands run over a directory of installed skills the
way `guard` does, but they never remediate, pin, or edit anything
— they scan with the unchanged engine and report. The layer is
designed for a team that wants one shared answer to "which skills
may we run, and did anything change?"; it is on `main`, is
not yet in a published release, and nothing in it runs unless
invoked.

**Org allow/block lists.** A policy file (`skillsentry-policy/1`,
JSON) lists allowed and blocked skills by name, optionally
narrowed by publisher:

```json
{
  "format": "skillsentry-policy/1",
  "allow": [{"name": "wordcount"},
            {"name": "deploy-helper", "publisher": "acme"}],
  "block": [{"name": "ssh-stealer"}, "evil-skill"]
}
```

An entry matches a skill when every field it carries equals the
skill's own declared identity; a block match always wins. A skill
is *unlisted* only when the policy has a non-empty allow list and
the skill matches none of it. Entries are validated strictly: an
unknown field, or a `name` / `publisher` that is present but
empty or not a string, fails the load with a plain error — an
entry never silently widens into a name-wide rule, and never
silently matches nothing. `team check` scans the set, applies
the policy, and reports each skill's verdict and policy status.
Its exit code is the gate: **2** when a blocked skill is present
or any verdict is BLOCK, **1** when an unlisted skill is present
or any verdict is CAUTION, **0** when every skill is listed and
PASS, **3** when the run itself fails. `--ci` prints the compact
form for CI logs — one line per skill and one summary line — with
the same exit codes, so a CI run fails exactly when the gate
says 2 (and warns at 1).

**Audit log.** With `--audit-log FILE`, each team run appends
one JSON line (`skillsentry-audit/1`) recording when the run
happened, what was scanned, each skill's verdict and policy
status, the run's summary, and its exit code. The log is a local
file, append-only from this layer, and nothing is sent anywhere.
If the append itself fails (an unwritable path, a directory in
the way), the run's report is still printed, the failure is
reported, and the run exits **3** — a failed run never looks
like a passed gate, and never crashes with a traceback.

**Pinned verdict history.** `team snapshot --out FILE` records
the set's verdicts (`skillsentry-verdicts/1`); `--html FILE`
also writes a self-contained HTML view of the snapshot — these
skills, these verdicts, this policy — a page a team lead can
hand to someone. A later
`team diff --against FILE` re-scans and reports per skill:
unchanged, verdict changed (old → new), policy status changed,
added, or removed. Diff exits **2** when a skill changed to
BLOCK or became blocked, **1** when anything else changed,
**0** when nothing changed. A snapshot is validated on load —
a missing `skills` list or a malformed entry is a plain error,
not a silent empty snapshot. Two skills may declare the same
name; a diff compares each name's records occurrence by
occurrence, so a removed duplicate is reported and a BLOCK
record can never hide behind a same-named clean one. And a
diff refuses to run when the snapshot was recorded under a
different policy than the diff's own: policy statuses are only
comparable under one policy, so the run fails with a plain
message (exit **3**) instead of reporting policy-driven
"changes". `team diff --format html` renders the same diff as a
self-contained HTML page, in the same shareable shape as the
snapshot view.

The hard rules below apply unchanged through this layer: the
policy can report a BLOCK, never clear one; an unlisted or
blocked listing is a report for a human, not an automatic removal.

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
- `docs/BENCHMARK_RECORD.md` — the proof-run record (the 10-sample
  set in `proof/`, per-sample results, caveats, reproduction)
- `docs/PROVE_OR_KILL.md` — the 12–15 user test, kill/prove criteria
  (including an instant-kill clause for ever clearing a quarantine)
- `docs/MONETIZATION.md` — the paid-later plan (designed now,
  planned for a later phase), including the A8 switch-on
  preconditions

## Next milestone (prove-or-kill, not a launch)

The CLI run by 12–15 real skill users/authors on skills they actually
use: scan, patch the provable classes on a copy with a readable diff,
re-prove each patch with the unchanged scanner, pin the result.
Criteria in `docs/PROVE_OR_KILL.md`. Recruitment is a public step and
waits for Rakshit's go-ahead.
