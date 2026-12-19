# Prove-or-kill test — SkillSentry (from the 2026-12-18 research)

## The test

Ship the thinnest end-to-end form (the CLI: scan → remediate in a
branch/copy → re-prove → pin) to 12–15 real skill *users and authors*
recruited from SkillScan's existing audience (its repo's issue/PR
community, the agent-skill ecosystem around Claude Code / Codex /
OpenClaw) — with one ask:

> Run it on the third-party skills you actually have installed — and
> let it patch the ones it says it can prove a fix for.

Recruitment posts are public-facing → drafted locally, posted only on
Rakshit's go-ahead, with the approval count stated. No advertising, no
paid promotion (H-1B gate). Reddit is out (standing ruling from the
FabReady ramp); the SkillScan repo community and direct asks to known
skill authors are the channels.

## Kill criteria (2–3 weeks from first user run)

- Fewer than 4 of 12–15 let it patch a real skill they actually use, OR
- Fewer than 3 say they would have paid for the patched + pinned +
  watched result (price probe: $20–50/dev/mo for a team, or a per-skill
  vetted-badge fee for authors — amount recorded, not pitched), OR
- Any tester catches SkillSentry clearing — or offering to clear — a
  finding it should have quarantined. That is an instant kill of the
  *remediation claim* regardless of the other numbers: the build stops,
  the case is written up, and the class involved is pulled until the
  failure is understood.

Kill means: stop SkillSentry as build #2's lead shape, write the
anatomy (which step users refused — the patch? the pin? letting a tool
touch skills at all?), and carry the lesson into build #3 (SlopShield)
per the staggered plan. Per the standing failure rule, no direction
closes on "it failed" without the anatomy and at least one new
experiment.

## Prove criteria

- Users let it patch real, in-use skills (the branch/diff is the trust
  test — the same test FabReady runs with boards), AND
- At least 3 patched skills are *merged / installed by their owners*
  on the strength of the re-scan proof (not just "the diff looked
  fine"), AND
- At least one author or team asks for the watch: "tell me when an
  update changes what I pinned" — pull for the continuous half of the
  product, not praise for the one-off patch, is the signal. (The
  research is explicit: scanning is free elsewhere; remediation +
  continuous monitoring is the sellable shape. A test that proves
  patching but finds no pull for watching proves a feature, not the
  product — record it as a partial prove and say so.)

## What we record per user (with their permission)

Skills scanned (count + ecosystems), findings by bucket
(remediated / abstained / flag-only / quarantined), patches merged or
rejected and why (rejections and reverts are the highest-value data),
would-pay answer + amount, time saved vs fixing by hand, and any case
where the user disagreed with a classification.

## Cost

Near zero: deterministic remediation + the unchanged stdlib scanner;
any LLM use is explanation-only, opt-in, on free tiers / local models.
No paid API keys.
