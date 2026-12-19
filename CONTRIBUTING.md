# Contributing to SkillSentry

SkillSentry is MIT-licensed and developed in the open. Help is
welcome — especially evidence over opinion:

- **Real-world runs.** Run `skillsentry scan` / `remediate` on
  skills you actually have installed and file what it got wrong,
  what it missed, and what it refused that it should have fixed
  (or fixed that it should have refused). This feeds the
  prove-or-kill test in `docs/PROVE_OR_KILL.md`.
- **Benchmark fixtures.** New remediation or must-abstain cases for
  `benchmarks/` — especially stealer shapes and scanner-evasion
  attempts. A fixture that breaks the proof loop is the most
  valuable contribution there is.
- **Engine findings.** SkillSentry never patches SkillScan. If a
  scan result looks wrong, the issue belongs on
  [SkillScan](https://github.com/RakTikoo/skillscan/issues) — but
  tell us too, because proofs and pins are bound to the engine
  version.

House rules that are not negotiable (they are the product):

- A deterministic BLOCK is never cleared or softened — not by a
  patch, not by an LLM, not by an exception list.
- Malicious shapes are quarantined, never cleaned into something
  installable.
- Every claim carries its scope: what was checked, by which
  scanner version, and what was not covered.

Not open for contribution: the hosted watch/badge layer and
billing (designed in `docs/MONETIZATION.md`, not built, not in
this repo's roadmap for community work).
