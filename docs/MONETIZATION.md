# Monetization plan — designed now, switched on later

**Status: DESIGN ONLY. Nothing is charged, advertised, or sold while
the H-1B gate is on. The switch-on point is after the move to India
(Feb–Mar 2027), with the business set up there first.**

## The split (open core)

| Free forever (MIT, this repo) | Paid later (hosted, separate from this repo) |
|---|---|
| The remediation classes, classifier, proof checker, pinning, CLI — local runs on your own machine, unlimited | Continuous watch service: re-scan + re-verify every pinned skill on every upstream update, quarantine-and-alert on regressions |
| SkillScan engine underneath (its own MIT repo, free) | The "vetted" badge service: a versioned, hash-pinned, re-verified badge a skill author/marketplace displays, backed by the hosted verification record |
| Community-contributed remediation patterns and corpus cases | Team tier: shared policy/allowlist history, org-wide inventory, CI gates for companies, private skill sets, priority support |
| | The labelled remediation/behaviour corpus, maintained and served by the service (the compounding data asset) |

Why this split works with MIT: people are not paying for the code —
they can already read it. They pay for (1) the *continuous* work (watching
every update of every skill they run, forever, is a service, not a
download), (2) the trust record behind the badge, which only a neutral
hosted verifier can issue credibly, and (3) not running it themselves.
That is the Postman shape the five builds share: free tool everyone
uses, paid hosted layer teams buy. The five builds share one
commercial chassis — FabReady's hosted/billing base is reused here
(see its MONETIZATION.md).

## Pricing (from the 2026-12-18 research comparables)

Comparables: scanning itself is $0 (Snyk Agent Scan and Cisco MCP
Scanner are free and open source; OpenAI owns Promptfoo) — so **no
tier charges for scanning or for a one-off local patch**. The
dev-tool security-agent anchor is CodeRabbit-like $24–48/dev/mo.

- **Team watch: $20–50/dev/mo (designed range)** — inventory, pinning,
  update watch with quarantine-and-alert, shared policy history.
  Final number set from the prove-or-kill test's would-pay answers,
  not from a guess.
- **Author / marketplace badge: per-skill or per-catalogue fee,
  priced at switch-on** — a displayed badge is worth something only if
  the verification behind it is trusted; pricing waits until the badge
  has a track record from the free phase.
- **Free for open-source skills and individual local use** — that is
  the distribution engine, not lost revenue.

## The honest risk, priced in

The research rates this build's window as the tightest of the five:
incumbent security platforms (Snyk's roadmap in particular) are moving
toward skill coverage, and enterprise buyers default to incumbents.
The designed defence is the wedge the incumbents are structurally
worst at — cross-ecosystem, on-machine remediation for authors and
mid-size teams, neutral between rival platforms — plus the remediation
corpus, which only exists if the free phase generates it. If the
prove-or-kill test shows patching is wanted but watching is not, the
honest fallback is a beloved free tool that feeds the other builds'
reputation, not a business — and the plan says so in advance
(see PROVE_OR_KILL.md, partial-prove clause).

## What has to be true (the $10M conditions, from the research)

SkillSentry reaches scale only if (i) it becomes the default
pre-install / pre-merge step for skills in at least one ecosystem's
real workflow, (ii) the watch/badge layer converts that position into
recurring revenue before incumbent skill coverage lands (~12-month
window from Dec 2026), and (iii) the remediation corpus makes its
first-pass patch-and-prove rate measurably better than "ask an LLM to
fix it." At $20–50/dev/mo, $10M ARR needs roughly 17–40k paying devs
or an equivalent author/marketplace tier — plausible only if (i)
holds. Standalone, this build is also the portfolio's reputation
engine in agent security, which is value the other four builds draw on
even below that line.

## Switch-on preconditions (red-team A8, recorded 2026-12-19)

The hosted layer may not switch on until all four exist, in writing:

1. **Badge liability review + insurance costing** — the badge is an
   attestation other people rely on; what SkillSentry is liable for
   when a badged skill turns bad must be reviewed and priced before
   the first badge is sold (red-team RT-S1: this liability is
   currently unpriced).
2. **Revocation / incident SLA** — how fast a badge is revoked and
   relying parties notified when a badged skill is compromised,
   stated as a commitment the service can actually keep.
3. **Approval-fatigue story** — watch re-approvals must be
   risk-tiered so routine updates do not train users to rubber-stamp;
   the tiering design is part of the product, not an afterthought.
4. **Free-tier watch cost cap with abuse limits** — the free watch
   tier has a hard cost ceiling and per-account abuse limits set
   before launch, so adoption cannot become an unbounded bill.

## Timeline

1. **Now → India move:** build, benchmark publicly, prove-or-kill user
   test (free), waitlist only. No prices shown, no payment links.
2. **Switch-on (post-move, business entity + payment rails in place):**
   hosted watch launches first (closest to the recurring outcome),
   badge service second, on the shared FabReady chassis. Spend stays
   proportional to paying usage; costs bought at India pricing where
   offered (Rakshit's standing note, 2026-12-18).
3. **After first paying cohort:** team tier, second ecosystem's
   marketplace integration.
