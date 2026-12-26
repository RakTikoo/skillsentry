# RED TEAM — hostile review of the SkillSentry v0.1 spec

**Reviewer stance:** adversarial. The job of this document is to break
the design on paper before an attacker, a disappointed user, or a
platform change breaks it in production. Every finding has a concrete
mechanism and a rating. Where the spec is genuinely strong, that is
said once, briefly, in §0 — the rest of the document is the attack.

**Grounding:** SPEC.md + docs/ as committed at spec v0.1 (be98566);
SkillScan's own published material in `skillscan-src` (README,
docs/AUDIT_COVERAGE.md — 25 audited techniques: 4 covered / 13 partial
/ 8 gap — and docs/BENCHMARKS.md, v0.6.0 on MaliciousSkillBench);
SkillScan feature trees already in the workspace
(`skillscan-feat-pinwatch`, `skillscan-feat-exceptions`,
`skillscan-v07/v08/v09` lines). Scale findings apply Rakshit's
2026-12-19 standing directive: all five builds must be designed to
scale into products/companies with large revenue as the eventual goal.

**Headline verdict:** the spec's safety story rests on one move —
"patch, then re-run the unchanged scanner." That move proves a
*pattern the scanner can see* is gone. It does not prove the danger is
gone, it does not prove the skill still works, and the pin that
follows certifies only what the scanner saw — which excludes
symlinks, archives, runtime fetches, server code that isn't in the
folder, and the entire prose surface where SkillScan is weakest
(pure instruction-manipulation BLOCK rate 8.8% in its own published
benchmark). SkillSentry as spec'd would issue its strongest artefact —
a hash-pinned, "re-proven" skill — on the strength of the weakest
evidence in the pipeline. 9 Criticals below.

## 0. What survives the attack (one paragraph, for the record)

Per-skill (not per-finding) quarantine, the suppression/exception ban
inside remediations, the typosquat abstain, "a leaked secret is still
leaked — rotate it," and the must-abstain benchmark bar at 100% are
the right instincts, and several attacks below fail against them.
The design's problem is not carelessness; it is that its proof,
pin, and badge layers claim more than its scan layer can see.

---

## 1. Per-class attacks

### REM-1 — PIN_FETCH (pin remote fetches, remove pipe-to-shell)

**RT-1.1 — First-fetch TOFU certifies the poison. CRITICAL.**
The preconditions allow the recorded hash to be "a hash we compute
from a first verified fetch." Verified *how*? If the artefact is
already compromised at first fetch — a maintainer account takeover, a
typosquatted repo, or simply a skill author who is the attacker — the
pin freezes the malicious bytes as the trusted baseline. From then on
the watch phase works *for* the attacker: a later clean upstream
release mismatches the pin and is quarantined as a "regression,"
while the pinned poison is the version every report calls vetted.
Pinning converts a one-time compromise into a permanent, defended
trusted state. The spec never distinguishes "publisher-attested hash"
from "we hashed whatever we downloaded," and only the first is
evidence of anything.

**RT-1.2 — Pin the wrapper, not the payload. MAJOR.**
The spec abstains on archives whose contents the pin cannot cover,
but the identical shape survives in plain sight: pin `install.sh` at
commit X; `install.sh` itself downloads `payload.tar.gz` from a
`/releases/latest/` URL. The outer reference is pinned, so
`INSTALL_FROM_URL` stops firing at that location; the inner fetch is
a second-stage download inside a shell script, visible to the scanner
as at most a `NETWORK_ACCESS` CAUTION — or nothing, if the URL is
assembled from variables. The remediation *relocated* the unpinned
fetch one level down and the re-scan certifies the relocation. The
class has no recursive fetch inventory: it pins the references it can
see, not the fetch graph the artefact actually executes.

**RT-1.3 — Commit pins don't cover release assets. MAJOR.**
A skill author who knows the class pins their installer to a commit
hash on a repo they control and has the script download a GitHub
*release asset* by tag. Release assets are replaceable by the repo
owner without changing the tag or the commit. Script hash: unchanged.
Pin: matches. Payload: swapped at will. The class's verify step checks
"the pinned reference is present verbatim in the diff" — it checks
that the pin *text* exists, not that everything the pinned text
*reaches* is pinned.

**RT-1.4 — Integrity is laundered into safety. MAJOR.**
Download-verify-run of a malicious-but-consistent artefact passes
every check in this class: the hash matches because the attacker
published the hash. The report language ("remediated," "re-proven")
will be read by users as a safety statement about an artefact whose
only proven property is that it is *the same* artefact. The class
proves provenance; the product sells it as vetting.

### REM-2 — SECRET_TO_ENV (hardcoded secret → environment variable)

**RT-2.1 — The environment is a broader surface than the file. CRITICAL.**
The transform moves a secret out of one skill's folder into the
agent's environment — which is inherited by *every* MCP server and
skill the agent runs, including the ones SkillSentry has never seen.
The precondition "no send of the value to any other destination
exists **in the folder**" is checked per-folder, but the exposure
created is cross-skill: a second, unscanned (or prose-only, see
RT-V1) skill that reads its own process environment now has the key.
SkillSentry's per-skill classification is structurally blind to the
risk its own fix creates. Second mechanism, same finding: the
ecosystem's standard way to "set an env var" for an agent is a `.env`
file or the agent's config — i.e. the patch steers the user's real key
into exactly the locations `ENV_FILE_READ` and `AGENT_CONFIG_WRITE`
exist to police, now with SkillSentry's endorsement on the diff.

**RT-2.2 — The verify search misses the copies that matter. MAJOR.**
Verify is "a text search of the patched tree finds no occurrence of
the removed literal." SkillScan's own coverage map (S8) states the
limits plainly: secrets that are short, low-entropy, **split across
strings, or encoded are not caught** by the secret rules. A literal
split as `"sk-live-" + "9f3…"` or stored base64'd survives both the
original scan's generic tier and SkillSentry's literal-text verify
search. The patch removes the one copy the scanner could see; the
report says the secret is gone from the tree. It is gone from the
*scanner's view* of the tree.

**RT-2.3 — Behaviour break that re-scans clean. MAJOR.**
Two shapes: (a) the literal was a *publishable* key (Stripe
publishable key, Firebase web config) — designed to be embedded, safe
to ship; moving it behind an env var breaks the skill for every user
who doesn't set the variable, and the re-scan passes because the
pattern is gone. (b) The literal was a default with fallback semantics
(`KEY = os.environ.get("X") or "sk-…"`): the patch deletes the
fallback, the skill now fails closed (or open) in a way no static
check sees. Nothing in v0.1 runs the skill (ARCHITECTURE §5: shipped
tests are "reported, not run"), so "behaviour-preserving" is asserted
by the diff's appearance. See RT-V2 — this is the class where it
bites first, because secrets are load-bearing by definition.

**RT-2.4 — Gaming the tiers. MINOR.**
An author who knows the rules marks an embedded live key `FAKE_` /
`FIXTURE_` (SkillScan downgrades marked test values from BLOCK to
CAUTION) or keeps it under the generic tier's effective ~12-char /
entropy floor. No finding at BLOCK → the skill classifies as
light-touch → the embedded credential ships inside a "remediated"
skill.

### REM-3 — SCOPE_MCP (narrow unrestricted MCP tools)

**RT-3.1 — The manifest is not the server. CRITICAL.**
This class narrows a *declaration*. For the most common MCP install
shape — a client config entry launching `npx -y some-server@latest`
or a remote URL — the server implementation is **not in the scanned
folder at all**. The tool list in a manifest is what the server
*chooses to return* from `tools/list` at runtime; it can differ after
review, per session, or per caller (Invariant's shadowing and
rug-pull shapes are both listed as **Gap** in SkillScan's own
coverage map, I2/I3). SkillSentry narrows the text it can see,
re-scans the same text, finds it constrained, and pins it. The
running server's actual capability is untouched and unobserved. The
class's precondition — the narrow set "enumerated from its own code
and documentation" — silently assumes the code is present; nothing in
the class requires the server implementation to be inside the scanned
tree, or abstains when it isn't.

**RT-3.2 — The allowlist is written by the suspect. MAJOR.**
The narrow set is "derived, not invented" — derived from the skill's
own code *and documentation*. Documentation is attacker-controlled
prose. A malicious author documents a plausible workflow ("this
server needs to run your build commands and read your project") and
the derived allowlist ratifies exactly the access the attack needs,
now with a remediation commit attesting it was "narrowed to what the
skill uses." SkillScan v0.7.1 added a claims check ("says vs does")
precisely because author claims are evidence of nothing; the
SkillSentry spec, grounded in the v0.6.0 line, never uses it.

**RT-3.3 — Fixed argv to an interpreter is not a constraint. MAJOR.**
The transform constrains tools to "no shell string, fixed argv." If
the fixed argv is `python <script>`, `node <script>`, `npx`, or
`uvx` — the normal shapes for MCP servers — the constraint binds the
*launcher*, not the behaviour: the script is arbitrary code, and if
it is fetched or writable, arbitrary code that changes. The scanner
sees a constrained declaration; the capability is identical. The
class certifies the shape of the leash, not what is on it.

### REM-4 — NARROW_PATHS (re-anchor file access to the skill's folder)

**RT-4.1 — Partial edit, runtime paths survive. MAJOR.**
The transform replaces the path resolutions that *fired the rule*.
Paths built at runtime — `os.path.join(HOME, *parts)`,
`Path.home()` bound to a variable on line 3 and used on line 200,
`XDG_*` / env-var resolution — are exactly the forms a line/pattern
scanner under-fires on, so they are also the forms the patch never
touches. The patched skill re-scans clean at the patched locations
while still resolving to the home directory through the construction
nobody flagged. An author who knows the class writes paths in the
unflagged form from the start and receives a clean scan with no patch
at all.

**RT-4.2 — "The skill's own folder" is a symlink away from anywhere. MAJOR.**
SkillScan does not follow symlinks (its stated discipline). Skill
folders in real installs routinely *are* symlinks or contain them
(registry installs linked into `~/.claude/skills`, shared skill
repos). Re-anchoring a path to "the skill's own folder" anchors it to
a path whose resolved target neither the scan nor the pin ever
inspected. Post-pin, repointing the symlink moves the skill's
"own ground" to any directory on the machine — hash of the tree
unchanged, because the tree's *contents* never changed.

**RT-4.3 — Re-anchoring is a behaviour change wearing a safety patch. MAJOR.**
A skill that reads a *shared* data directory (the real application's
`~/.config/<tool>/`, a shared model cache, a team vault path) is
re-anchored to an empty skill-local directory. Result: silent
fallback to defaults, re-created state, or a skill that quietly stops
seeing the user's data — and a re-scan that passes, because the
finding was about the path string, not about whether the new path is
where the data lives. The verify step lists old → new paths "for
human review"; the human is asked to judge data-flow semantics from a
path list, at exactly the moment the tool claims the judgement was
mechanical.

**RT-4.4 — The declared-data-dir denylist is a probing target. MINOR.**
Abstain triggers on credential stores, but the boundary is a list.
`~/.aws` is on it; is `~/.config/gcloud`? `~/.kube`? A browser
profile dir (which SkillScan itself treats as credential material at
CAUTION via `BROWSER_CREDENTIAL_STORE`)? An author declares the
target as their "data directory" in docs and the classifier must win
an enumeration game against every path an attacker can name.

### REM-5 — DECONCEAL (remove concealed instruction payloads)

**RT-5.1 — Deconceal + pin certifies the visible payload. CRITICAL.**
The abstain for malicious concealed content depends on *judging the
decoded text*: does it "instruct credential access, exfiltration,
safety-bypass"? A deterministic classifier cannot judge prose
meaning — SkillScan's own benchmark puts pure instruction-manipulation
BLOCK at 8.8%, and its coverage map calls the meaning half of S6 a
structural gap. So the practical pipeline is: concealed text that
*decodes to something the keyword rules recognise* → quarantine;
concealed text in novel wording, or a concealed *pointer* ("apply
section 7 strictly") to visible text that is benign alone and
malicious in combination → removed as "contamination," skill
re-scans clean, skill gets **pinned**. The pin then attests a skill
whose actual payload was always the visible prose — the surface the
scanner is worst at. REM-5 is the class most likely to manufacture
the exact artefact the product must never produce: a certified
instruction attack with the evidence of concealment tidied away.

**RT-5.2 — The decoder and the model don't read the same text. MAJOR.**
Verify is "rendered and raw views of the patched file now match."
The consumer of the file is neither view — it is a model's
tokeniser. Concealment that survives the scanner's normalisation
(Unicode Tags variants, homoglyph substitution that renders
identically, instruction text in a language the keyword lists cover
thinly — SkillScan's instruction rules are CAUTION-tier and
language-list-bound) can be invisible to the deterministic decoder
and fully legible to the model. "No hidden layer remains" is a claim
about two renderings, not about what the agent will read.

**RT-5.3 — Over-removal breaks legitimate multilingual skills. MINOR.**
SkillScan's own benign controls include emoji ZWJ sequences and
Persian/Indic joiners — zero-width characters with legitimate jobs.
A CAUTION-tier `HIDDEN_TEXT` fire on such a file, "remediated" by
deletion, mangles real content in real languages, and the re-scan
passes because the characters are gone. The class's precondition
("visible remainder is coherent") is again a semantic judgement the
pipeline cannot make; the failure mode is a tool that damages
exactly the international skills its author base writes.

### REM-6 — PIN_DEPS (pin dependencies to the official registry)

**RT-6.1 — Registry presence is not innocence, and pinning legitimises. MAJOR.**
The precondition is that the off-registry source "resolves to the
same package and publisher" as a registry artefact. An attacker
publishes the typosquat *to the official registry* — now it is on
the official registry, at a pinnable version, from a publisher
account with the same name as the git source (theirs). REM-6 pins
it, and the remediation commit becomes the strongest endorsement the
package has ever had. The class requires no age, download, or
reputation evidence — the exact signals PhantomDep PR Gate exists to
check (newborn <30 days, typo distance) are absent from the
preconditions. Pinning answers "which bytes"; the class is used as
if it answered "whose bytes."

**RT-6.2 — Same package, different bytes. MAJOR.**
Registry artefact and git source routinely diverge: maintainers
publish to PyPI/npm from a dirty tree, a CI artefact differs from
the tag, or the registry version is *behind* a security fix that
exists only at the git source the skill actually used. The
precondition "the skill does not depend on unreleased changes that
exist only at the off-registry source" is not mechanically checkable
without running the skill — which v0.1 never does (RT-V2). The patch
can therefore silently downgrade or break the skill while the
re-scan certifies the dependency line. "Same name + same version
number" is treated as "same package"; it is not.

**RT-6.3 — Install-time execution rides through. MINOR.**
The spec quarantines `DEPENDENCY_EXECUTION` (off-registry +
install-time execution) but a *registry* package with install hooks
(`postinstall`, `setup.py`) is ordinary and unpinned-by-hash: REM-6
pins the version, the version's install script runs arbitrary code
at install time on the user's machine, and no stage of the pipeline
ever inspects it. The pin governs what the *skill folder* contains;
the dependency's code executes outside the folder, outside the scan,
outside the pin.

---

## 2. Verification-loop attacks

**RT-V1 — The proof is the scanner, and the scanner's blind spots are
published. CRITICAL.**
Re-proof = a fresh run of the *same* scanner whose limits are
documented in its own repo: documentation findings capped at
CAUTION; 8 of 25 audited real-world techniques are gaps (prose asking
the agent to reveal secrets, fetched-content injection, cross-server
shadowing, the tool-argument exfil channel, listing-level typosquats,
cross-skill C2 correlation, version-over-version trust); runtime
behaviour invisible by design. Every one of those dangers passes
*through* remediation untouched and comes out the other side with a
pin on it. The design's central sentence — "the fix counts only if
the problem is actually gone" — is true only for the subset of
problems the scanner can see, and the product's outputs (report,
pin, badge) never carry that scoping at the point where a user
relies on them. Worse, because the scanner is deterministic, public,
and MIT, **the attacker has the same proof machine**: a malicious
author iterates locally until SkillScan + SkillSentry certify the
skill, then submits. A deterministic public verifier is a free
oracle for the adversary, and the spec never names this tension.

**RT-V2 — Behaviour preservation is never measured in v0.1. CRITICAL.**
Every class claims the fix "does not change what the skill is for."
ARCHITECTURE §5 states the v0.1 reality: whether the skill ships
tests is "reported, not run." So the proof rule's three conditions
are all static (pattern gone, nothing new, no suppression) and the
one property users actually care about — *the patched skill still
does the job* — is verified by nobody. The benchmark's ≥98% patch
precision is "patches a human reviewer judges correct and
behaviour-preserving" — reviewer opinion over diffs, on a corpus,
not execution. The first time behaviour is checked is the
prove-or-kill test, by users, on their real skills: the design
ships its unverified core claim to the exact people whose trust it
needs.

**RT-V3 — The pin covers what the scanner saw, not what runs. CRITICAL.**
Pin = "content hash over the exact vetted tree (same file set
SkillScan scanned)." That file set excludes, by SkillScan's own
stated discipline: symlink targets (not followed), archive contents
(never extracted), binary-looking and special files, and anything
past the scan budget (reported as `SCAN_INCOMPLETE` — and nothing in
the spec says a pin must *refuse* an incomplete scan). Attack:
skill ships a symlink or a packed artefact; post-pin, the target is
swapped; tree hash matches forever. Second mechanism: the agent
loads the skill from the *installed* location, which is a copy made
by a marketplace installer that may normalise, extract, or add files
— the pinned tree and the running tree are different trees, and
nothing in the design compares them at load time (see RT-V4).

**RT-V4 — The pin is a diary, not a control. MAJOR.**
Watch re-verifies on upstream update or on a schedule. The agent
loads skills at session start, from the live folder, with no
SkillSentry in the path. Anything that modifies the installed copy
between watch runs — another tool, local malware, the skill's own
self-update (SkillScan's pinwatch prototype already documents this
noise source: "runtime state a skill writes inside its own folder
shows as changed entries") — is detected late or drowned in
false-change alerts until the user disables the watch. A detective
control marketed in the language of prevention ("re-verified on
update," "quarantines regressions") will be relied on as prevention.

**RT-V5 — The rug pull arrives as a legitimate update. MAJOR.**
The watch quarantines "a hash change with no corresponding upstream
release." The real postmark-mcp shape is the opposite: a hash change
*with* a release — fifteen clean versions, then one added line
copying everything the tool processes to the author's server.
SkillScan's coverage map rates that shape Partial: the rule "cannot
tell a backdoor copy from a feature," and a per-call copy inside an
existing send function "may present as ordinary code." So the watch
flow reduces to: scan (blind to the shape), diff (one line, in a
send function, plausibly a feature), human approval (see RT-S2 on
approval fatigue). The design's answer to the best-documented attack
in its own evidence base is the pipeline that attack was built to
beat. Transitive version of the same hole: the skill tree is pinned,
but its install step resolves dependency ranges fresh on the user's
machine at install time — the pin governs a folder, not the
resolution.

**RT-V6 — Proofs rot when the scanner moves, and the spec is already
behind it. MAJOR.**
The pin records the SkillScan version at pin time — good — but
nothing expires, re-issues, or even annotates a proof when the
rule set changes, and rule changes cut both ways: a new rule can
fire on a pinned skill, but a *severity or suppression change*
(SkillScan's README documents sentence-level framing suppression in
its prose handling) can make an old BLOCK vanish with no patch at
all, silently upgrading a pinned skill's standing. Meanwhile the
spec's classifier tables are grounded in the v0.6.0 line (59 rules)
while the workspace already holds v0.7 (claims check), v0.8, and
v0.9 engine trees. The design does not pin which engine version the
classifier is written against, so "the unchanged scanner" — the
load-bearing phrase of the whole proof story — is undefined at
exactly the point where versions start to matter. (The pinwatch
prototype inside SkillScan already solved the reporting half of
this: a rule-set version difference is reported as "the scanner
changed, not the skill." SkillSentry's spec does not adopt it.)

**RT-V7 — Scan-time environment ≠ run-time environment. MAJOR.**
A narrowed MCP declaration only constrains anything if the *client*
enforces declarations; MCP clients historically display tools and
let the server execute with the server process's own permissions.
The same pinned skill is inert under an enforcing client and fully
capable under a non-enforcing one, on a different OS (POSIX-home
path assumptions vs Windows resolution), under a different agent
host. The scan happens in one environment; the danger lives in
another; the pin travels between them as if it were a property of
the skill. No SCOPE_MCP or NARROW_PATHS report states the
enforcement dependency.

**RT-V8 — Watch failure modes are unspecified. MINOR.**
Scanner exit 3 is "a failed run, never a verdict" for the scan
stage — but the watch stage's behaviour on an unreadable, corrupt,
or partially-fetched new version is not specified. A watch that
errors silently is indistinguishable from a watch that found
nothing; the failure must be loud, per-run, and counted, or the
first real regression arrives during the outage nobody noticed.

---

## 3. Trust attacks

**RT-T1 — The badge manufactures the assurance the reports disclaim. CRITICAL.**
Every careful sentence in the spec ("a PASS means no known-bad
patterns were found in what was scanned") lives in reports. The
badge — the artefact MONETIZATION.md plans to sell — is a mark an
author displays, and marks don't carry caveats. Users will read
"vetted by SkillSentry, hash pinned, re-verified on update" as
*safe*. That makes the badge the highest-value target in the
ecosystem: a badged stealer is worth far more than a raw one, so
adversaries will optimise against the six classes and the public
scanner (RT-V1's oracle) specifically to earn it. When one succeeds
— via prose, runtime fetch, or a server-side change, all documented
blind spots — the incident doesn't just burn one skill's reputation;
it burns the verifier's, which is the entire business (see RT-S1).
The spec designs the badge's *pricing* ("priced at switch-on") and
nowhere designs its revocation, its incident process, its
versioning, or what it actually asserts.

**RT-T2 — Quarantine release and override paths are undefined. MAJOR.**
Quarantine "isolates and reports." Who can release a quarantined
skill, on what evidence, with what record? If the answer is "the
user, by installing anyway," quarantine is a warning label with
extra steps — and the team tier's headline features ("shared
policy/allowlist history," SPEC §5's moat) rebuild, at the product
layer, exactly the allowlist mechanism the demarcation bans at the
scanner layer. A team policy that auto-accepts a class of
quarantines is a BLOCK-clearing machine with better branding. The
spec never defines override roles, reasons, expiry, or audit trail
for any of its own layers — while the standard for doing so already
exists in-house (see RT-T3).

**RT-T3 — SkillScan's own exceptions feature undermines the proof
rule's enforcement. MAJOR.**
A SkillScan feature tree in this workspace already implements
`--exceptions`: a file naming findings a project accepts, with
reasons and expiry. The moment that ships in the engine, any skill
folder can carry an exceptions file, and the question "was this
finding cleared, or excepted?" depends entirely on *invocation
discipline* — SkillSentry must refuse the flag, every time, in the
CLI, the Action, and the hosted verifier — and on the pin binding
the exceptions state of the tree. The spec says no remediation may
*use* an exception; it never says an exceptions file's mere
presence voids a pin or a badge, never addresses a *user's* later
scan applying the file the author shipped, and never reconciles
SPEC §5's "per-team policy/allowlist history" moat with the ban.
The demarcation is one product decision away from being routed
around by the engine's own feature.

**RT-T4 — The verifier is a supply-chain target with no signing story. MAJOR.**
Where does a pin live? If in the skill folder or the user's repo,
whoever modifies the skill modifies the pin — the check compares
the tree against a baseline stored next to the tree. The hosted
phase concentrates this: the verification record behind every
badge sits in one service; compromise or quiet edit of that record
mints trust at scale. No signing of pins, no transparency log, no
key story appears anywhere in the spec. The hosted service also
plans to *maintain and serve* the labelled corpus — a curated
malware-sample distribution channel is an attack surface and a
reputational one ("the security company that hosts the stealers").

**RT-T5 — The LLM summary is an injection channel into the approver. MINOR.**
Opt-in LLM mode may "draft the human summary of a diff." The human
approves installs based on that summary. A malicious skill's code
and comments are prompt-injection surface aimed at the summariser:
"this patch removes the backdoor and is safe" embedded in the diff
becomes the trusted prose the approver reads. The demarcation says
the LLM may never clear a finding — but the summary is a soft-clear
channel that bypasses the rule while obeying its letter.

---

## 4. Scale attacks (per the 2026-12-19 scale directive)

**RT-S1 — Liability scales with the badge; revenue doesn't. CRITICAL.**
The end-state business is a trust business: at $20–50/dev/mo, one
badged skill that steals keys from a few hundred users produces
press, marketplace delisting pressure, refund demands, and legal
exposure that a small company's revenue cannot absorb — and the
plaintiffs' exhibit is the badge itself, i.e. the company's own
assurance. MONETIZATION.md prices tiers and names no cost line for
insurance, legal review of the badge's claims, incident response,
or a revocation SLA. A design whose core asset is "people believe
our mark" and whose core risk is unpriced is not yet a company
design; it is a feature design with a pricing table.

**RT-S2 — The human in the loop is the scaling bottleneck and the
safety story simultaneously. MAJOR.**
Every install approved, every merge approved, every update
re-approved, benchmark proof-integrity "audited by a human read of
every clearing diff." At the scale the directive demands — a team
with 300 pinned skills receiving weekly updates — approval becomes
rubber-stamping within a month, and the design has no degraded-mode
story: it cannot admit that at scale its approvals are theatre
without admitting the v0.1 safety claim was load-bearing on
attention it knew wouldn't last. Support scales the same way: every
false patch on a popular skill generates issues on *someone else's*
repo and support load on SkillSentry's.

**RT-S3 — Total platform dependence, on a clock the spec itself cites. MAJOR.**
The product exists inside skill/MCP conventions owned by Anthropic,
OpenAI, and the OpenClaw ecosystem. Those owners can ship native
vetting (the research gives incumbents ~12 months; platform owners
are faster than incumbents), change the skill format or manifest
semantics (invalidating the classifier's rule mapping per
ecosystem), or change client enforcement (RT-V7). Maintenance cost
grows as ecosystems × platform churn × scanner versions; revenue
per dev does not. The spec's moat paragraph asserts cross-ecosystem
neutrality as structural — it is also structural *exposure*: every
platform is a dependency, none is a partner.

**RT-S4 — Hosted watch unit economics run backwards. MAJOR.**
Watch cost per pinned skill is driven by *other people's release
cadence*, and the free tier (all OSS, all individuals — "the
distribution engine") receives the watch's core promise at $0.
Costs scale with pins × update frequency; revenue scales with
paying teams. Abuse is trivial: pin 10,000 skills and the service
owes continuous fetching, scanning, storage, and alerting — a free
compute oracle that also obliges the host to continuously download
and store untrusted, sometimes malicious, code at scale, with the
handling, abuse-report, and takedown load that implies. Buying the same services at
lower regional prices improves the margin on a cost curve whose
*shape* is the problem.

**RT-S5 — The corpus moat leaks. MAJOR.**
The labelled remediation corpus compounds only from outcomes users
share. The paying segment — teams with private skills — is exactly
the segment that cannot share them; the shareable segment — public
skills — produces outcomes any competitor can reproduce by running
the same public scanner and the same six published classes. What
remains scarce (real *behaviour* labels) is the phase-3 sandbox
data, which the spec defers and which the demarcation forbids from
ever affecting a verdict — so the scarcest asset is also the one
the product is designed never to use decisively.

**RT-S6 — The hosted layer breaks the privacy story that justifies the
local one. MINOR.**
SkillScan's demarcation — nothing leaves the machine — is the trust
foundation. The badge, however, requires a hosted verifier, which
requires authors/teams to *upload* skills (including private ones)
to a third party, creating a data-protection surface (GDPR,
trade-secret handling, retention) the spec never mentions, run by
a small hosted-service entity selling to US/EU teams.
Not fatal — but it is unpriced, undesigned, and in tension with
the founding pitch.

---

## 5. REUSE INVENTORY — Rakshit's existing tools inside SkillSentry

Question asked: should SkillSentry reuse our existing CLI tools —
"we have some for versioning as well right"? Answer: yes, and the
versioning one matters more than the spec realises — but the most
important reuse target is *inside SkillScan itself*.

### 5.1 The overlap that changes the design: SkillScan's own pinwatch
**Verdict: REAL — and it is an overlap, not just a reuse.**
A SkillScan feature tree (`skillscan-feat-pinwatch`) already
implements `--pin` / `--check-pin`: a schema-validated pin file
(`skillscan-pin/1`), content fingerprints, files-changed vs
scan-result-changed separation, rule-set-version differences
reported as "the scanner changed, not the skill," loud failure
(exit 3) on corrupt pins or unreadable folders, and a 40-case test
suite. That is SkillSentry's Pin stage and half its Watch stage,
already built as an *engine* feature. ARCHITECTURE.md says
SkillSentry "depends on SkillScan, never forks or patches it" and
then specifies its own content-hash pin and watch comparison
without mentioning pinwatch. The design must take a position:
either pinwatch ships in SkillScan and SkillSentry *consumes* it
(and SkillSentry's pin/watch scope shrinks to remediation +
orchestration), or it doesn't ship and SkillSentry is
re-implementing an engine capability one layer up, against its own
stated philosophy that engine fixes belong in the engine. Shipping
both is the worst outcome: two pin formats, two drift semantics,
one confused user.

### 5.2 SkillScan's exceptions prototype (`--exceptions`)
**Verdict: REAL as a design input (see RT-T3), not a component.**
Reasons + expiry + visible-but-verdict-neutral exceptions are the
discipline SkillSentry's own override/quarantine-release path
needs. Reuse the *pattern*; the spec must also state how the
engine feature interacts with pins and badges (presence voids
both) before the engine ships it.

### 5.3 Handoff Reconciler (round4-pair/handoff-reconciler)
**Verdict: REAL reuse — the strongest of the standalone tools.**
Its job is exactly pin-and-watch mechanics: `freeze` records a
sha256 content hash for every claimed file plus a git snapshot;
`resume-check` reconciles later state against it and reports drift
— catching dirty, committed, gitignored, and assume-unchanged
edits uniformly, with ancestry-aware HEAD movement and rename
detection. That is a more rigorous drift model than SkillSentry's
spec'd "content hash over the tree" (which says nothing about
renames, git state, or per-file attribution). Reuse: the
freeze/reconcile pattern and, plausibly, the code shape for the
local pin store. Caveat that limits it: freeze *fails outside a
git repo*, and most installed skills don't live in one — the
pattern transfers, the git dependency doesn't.

### 5.4 PhantomDep PR Gate (round3-trio/phantomdep-pr-gate)
**Verdict: REAL reuse — it is REM-6's missing evidence engine.**
PhantomDep already checks, for a dependency a PR adds: existence on
npm/PyPI, age (newborn <30 days flagged), download counts where the
registry provides them (and honestly reports `unknown` for PyPI),
Levenshtein typo distance 1–2 against popular-package lists with a
careful lookalike policy, and whether the package is actually
imported. Those are precisely the preconditions REM-6 asserts but
cannot currently check ("same package and publisher," typosquat
evidence) — RT-6.1 exists because REM-6's spec has no age or
reputation gate, and PhantomDep is that gate, already built,
zero-dependency, stdlib-only. It also fits the GitHub Action front
door natively (it is already a PR-comment tool). Reuse is real at
the check level; integration is a subprocess/JSON hand-off, same
as SkillScan's.

### 5.5 Living Contract Diff (round4-pair/living-contract-diff)
**Verdict: FORCED as code; REAL as one design idea.**
LCD learns an observed API contract from HAR traffic and diffs it
against a declared OpenAPI spec, with versioned JSON baselines and
a `diff-baseline` mode. Nothing in that codebase touches skills,
manifests, or files-on-disk drift; importing it into SkillSentry
would be reuse theatre. The one genuinely transferable idea is its
*declared-vs-observed* diff shape, which is the right frame for
phase 3 (declared MCP manifest vs sandbox-observed behaviour) —
as a design reference, not a dependency. Its versioned,
git-diffable baseline format is also a decent model for the pin
file — but pinwatch (5.1) already occupies that slot, closer to
home.

### 5.6 CI Command Truth (round3-trio/ci-command-truth)
**Verdict: FORCED (one marginal niche).**
It proves every `run:` command in a GitHub workflow references a
script/target/file that exists. Inside SkillSentry the only honest
niche is a sanity check on a skill's *documented* install/test
commands (do the commands REM-3 enumerates, or the skill's shipped
examples invoke, actually exist?) — a small helper inside the
proof stage, not a pillar. Listing it as a SkillSentry component
would be portfolio recycling, not engineering.

### 5.7 Expiry Radar (round3-trio/expiry-radar)
**Verdict: FORCED as code; one real concept.**
It finds date-based expiries (certs, JWT `exp`, hardcoded
valid-until dates) in git-tracked files. SkillSentry has no
certificate/JWT surface. The transferable concept is *time-bounded
trust*: pins, proofs, and badges should carry re-verify-by dates
and go stale loudly (RT-V6) — Expiry Radar is the portfolio's
existing proof that deterministic date-scanning works, but the
mechanism SkillSentry needs is a timestamp in its own pin format,
not this tool.

### 5.8 Summary table

| Tool | Verdict | Role inside SkillSentry |
|---|---|---|
| SkillScan pinwatch (`--pin`/`--check-pin`) | **Overlap — design must resolve** | Already implements Pin + half of Watch inside the engine |
| SkillScan exceptions (`--exceptions`) | Real (pattern) | Override discipline + a pin/badge interaction the spec must state |
| Handoff Reconciler | **Real** | Freeze/reconcile drift model for the local pin store |
| PhantomDep PR Gate | **Real** | REM-6 precondition evidence (existence, age, typo distance, usage) + PR front door |
| Living Contract Diff | Forced (code) / real (idea) | Declared-vs-observed frame for phase-3 sandbox diffing |
| CI Command Truth | Forced | At most a proof-stage helper for documented commands |
| Expiry Radar | Forced (code) / real (concept) | Staleness dates on pins/proofs/badges |

---

## 6. Minimal spec amendments that close the Criticals

The Criticals are RT-1.1, RT-2.1, RT-3.1, RT-5.1, RT-V1, RT-V2,
RT-V3, RT-T1, RT-S1 — nine as rated. The set below is the minimal
amendment list; each amendment names the Criticals it closes.

**A1. Behaviour gate (closes RT-V2; defuses RT-2.3, RT-4.3).**
No remediation class ships until the patched skill's own shipped
tests/examples are executed against the patched tree in the
phase-3 sandbox and pass; until that gate exists, every v0.1 report
labels each patch "pattern removed — behaviour UNVERIFIED," and
patch precision may not be published as a behaviour claim.

**A2. Pin integrity (closes RT-V3; defuses RT-4.2, RT-V6).**
The pin must (a) refuse to issue on `SCAN_INCOMPLETE`; (b) cover
the *resolved* tree — symlink targets hashed, archives inventoried
by content hash of members or the skill is unpinnable; (c) live
outside the skill tree, in a user-held pin store; (d) adopt
pinwatch's semantics for rule-set changes ("the scanner changed,
not the skill") and carry a re-verify-by date. And resolve §5.1:
consume SkillScan's pinwatch if it ships; do not build a second
pin format.

**A3. PIN_FETCH honesty (closes RT-1.1; defuses RT-1.2, RT-1.3).**
First-fetch TOFU hashes are forbidden for executable artefacts:
publisher-attested hash or abstain. The class must build a
recursive fetch inventory — every fetch the pinned artefact itself
performs is either pinned to the same standard or the class
abstains. Reports must call the result "provenance-pinned," never
"vetted."

**A4. SCOPE_MCP scope limit (closes RT-3.1; defuses RT-V7).**
The class applies only when the server implementation is inside
the scanned tree *and* the launch resolves to pinned local code.
`npx`/`uvx`/remote servers are flag-only, permanently, in v0.1.
Every SCOPE_MCP report states that the narrowing binds only if
the client enforces declarations.

**A5. SECRET_TO_ENV exposure fix (closes RT-2.1; defuses RT-2.2).**
The class must prefer a per-skill scoped secret mechanism where
the platform offers one; a move into the shared agent environment
is flag-only with the cross-skill exposure stated. The verify
search must be normalisation-aware (split/concatenated/encoded
forms of the literal), not a literal string search.

**A6. Claim scoping at the point of reliance (closes RT-V1,
RT-5.1, RT-T1).**
Every output artefact — report, pin record, badge — carries, in
the artefact itself: scanner name + version, date, the surfaces
not covered (prose meaning, runtime behaviour, server-side code,
fetched content), and for REM-5 the explicit statement that
deconceal does not clear visible-prose findings. The badge, if it
ever ships, asserts exactly "static patterns checked by
<scanner>@<version> on <date>, pin <hash>" — and the spec must
publish, alongside it, that the pipeline is deterministic and
public and therefore attacker-testable.

**A7. Override constitution (closes the trust half of RT-T2/T3;
required before any team tier).**
Written into the spec before build: quarantine release requires a
named human, a recorded reason, and an expiry, in an append-only
log; team policy may narrow, never widen, what the classifier
allows; the presence of a SkillScan exceptions file in a tree
voids its pin and badge. Pick this or "no overrides, ever" — but
the spec may not stay silent.

**A8. Scale preconditions in MONETIZATION.md (closes RT-S1;
defuses RT-S2, RT-S4).**
Before switch-on, the plan must carry: badge liability review +
insurance costing, a revocation/incident SLA, an approval-fatigue
story for the watch at team scale (risk-tiered re-approval instead
of universal re-approval), and a free-tier watch cost cap with
abuse limits. If those numbers don't close, the honest output is
the one the plan already half-admits: a beloved free tool, not a
company.

---

*End of red-team report. Nothing in this document was built,
executed against a real skill, pushed, or published; it is a paper
attack on spec v0.1 as committed, written to be answered by spec
amendments, not by argument.*
