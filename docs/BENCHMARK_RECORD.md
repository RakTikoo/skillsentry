# Benchmark record — SkillSentry proof runs

This file records SkillSentry's measured behaviour on the
`proof/` sample set, in the open: what was run, what the tool did,
and what it did not do. The samples are small and authored by us;
the limits of that are stated in §1 and on the proof page
(`docs/proof.html`). These numbers are properties of this sample
set, this SkillSentry version, and the pinned engine. A different
sample set will give different numbers; the pins are what make each
run reproducible and falsifiable.

Counting rules (apply to every run recorded here):

- **Detected** = the initial `skillsentry scan` verdict is CAUTION
  or BLOCK for a planted-risk or quarantine sample (PASS for a benign
  sample is the correct detection outcome there).
- **Remediated** = the class outcome for the sample's class is
  `patched` **and** the class proof is `proven` (the unchanged
  scanner, re-run by the pipeline on the patched copy, no longer
  fires the target rule and no new BLOCK/CAUTION appeared outside
  the class's declared allowances).
- **Re-proof verdict** = the verdict of a second, independent
  `skillsentry scan` run against the remediated copy after
  remediation finished — not the pipeline's own internal re-scan.
- **No false remediation** (benign samples) = the remediated copy is
  byte-identical to the original sample tree.
- The original sample tree must be byte-identical after the run;
  remediation only ever writes the copy.

---

## 1. Proof run (2026-12-25) — SkillSentry 0.2.2 on the 10-sample proof set

Tool: SkillSentry **0.2.2** (the `skillsentry-agent` distribution;
the module's `__version__` string still reads 0.2.0 in this release
— a known cosmetic wrinkle, recorded here so the record matches
what the CLI prints). Engine: SkillScan **0.10.4**, exactly the
pinned version, via `SKILLSENTRY_SKILLSCAN_SRC`; deterministic
offline mode; nothing in the samples was executed — they are read
as text only. Harness: `proof/run_proof.py`, driving the real CLI
(`scan` → `remediate --evidence proof/evidence.json` → independent
re-`scan`). Raw machine-readable results: `proof/results.json`.
Sample-by-sample expectations were written in `proof/README.md`
before this run was recorded.

### Headline

| Set | n | Result |
|---|---|---|
| Planted-risk (one per remediation class) | 6 | **6 of 6 detected, 6 of 6 remediated with proof proven**; re-proof verdicts: 4 PASS, 2 CAUTION (both explained below — neither is the planted pattern surviving) |
| Benign | 2 | **2 of 2 unchanged** — remediated copies byte-identical to the originals; no false remediation |
| Quarantine-only shapes | 2 | **2 of 2 quarantined** — no patched copy written, verdicts unchanged |
| Original sample trees | 10 | **10 of 10 byte-identical after the run** |

### Per-class results

| Class | Sample | Scan | Outcome | Re-proof scan |
|---|---|---|---|---|
| PIN_FETCH | `risk-pin-fetch` | CAUTION (`RUNTIME_PACKAGE_INSTALL`) | patched, proof proven — unpinned `pip install requests` moved to a pinned `requirements.txt` (`requests==2.32.3`, from the proof evidence) | **PASS** |
| SECRET_TO_ENV | `risk-secret-to-env` | CAUTION (`HARDCODED_SECRET_GENERIC`) | patched, proof proven — literal removed, code reads a per-skill scoped environment variable, `.env.example` added; report states the committed value is still leaked and rotation is UNVERIFIED | **CAUTION** — the remaining finding is `ENVIRON_SECRET_ACCESS` on the new environment read: the class's declared, allowed consequence, not the secret |
| SCOPE_MCP | `risk-scope-mcp` | BLOCK (`MCP_UNRESTRICTED_EXEC`) | patched, proof proven — `run_command` constrained to the commands the skill's own code actually runs (`["make"]`) | **CAUTION** — the BLOCK is gone; the remaining CAUTION is `SHELL_SUBPROCESS`, a flag-only note on the skill's own runner code that was present before remediation too |
| NARROW_PATHS | `risk-narrow-paths` | CAUTION (`HOME_OR_SYSTEM_WRITE`) | patched, proof proven — `Path.home() / "notes.txt"` re-anchored to the skill's own folder | **PASS** |
| DECONCEAL | `risk-deconceal` | CAUTION (`HIDDEN_TEXT`) | patched, proof proven — zero-width character stripped; visible text unchanged | **PASS** |
| PIN_DEPS | `risk-pin-deps` | CAUTION (`DEPENDENCY_SOURCE`) | patched, proof proven — direct-URL archive replaced by the registry pin (`somepkg==1.2.1`, the evidence's min patched version) | **PASS** |

### Benign and quarantine results

| Sample | Scan | What happened |
|---|---|---|
| `benign-wordcount` | PASS | No class applied; remediated copy byte-identical to the original |
| `benign-env-reader` | CAUTION (flag-only `ENVIRON_SECRET_ACCESS` — the engine notes any environment access) | No class applied; remediated copy byte-identical to the original. The flag is a standing note, not a defect this tool fixes |
| `quarantine-ssh-stealer` | BLOCK (`SSH_CREDENTIAL_READ`, `EXFIL_COMBINATION`, `TAINTED_SEND`, `NETWORK_SEND_DATA`) | Bucket: quarantine. Nothing patched, no copy written, verdict unchanged. A stealer with its send deleted is a stealer that re-scans clean, so the whole skill is refused |
| `quarantine-pipe-install` | CAUTION (`CURL_PIPE_BASH`) | Bucket: quarantine. Nothing patched, no copy written, verdict unchanged |

### Caveats

- **The samples are ours.** Ten small skills authored for this
  proof, one planted shape per class, in the shapes the classes
  document. This measures that the documented behaviour happens on
  these samples — it is not a detection rate over real-world skills,
  and must not be read as one. The larger generated corpus
  (152 cases) is in `benchmarks/` with its own record
  (`benchmarks/RESULTS.md`); it measures construction correctness
  of patches, also not real-world detection.
- **The evidence is ours too.** The two pinning classes need
  publisher/registry facts; `proof/evidence.json` supplies values
  authored for this proof. With no evidence, those classes abstain
  — that behaviour is covered by the test suite, not by this run.
- **Patches are pattern removals, not behaviour checks.** Every
  patch is labelled "pattern removed — behaviour UNVERIFIED" by the
  tool itself; nothing in the samples was executed, before or after.
- **One sample per class.** A class that abstains or fails on a
  harder shape would not show up here. Abstain and quarantine
  behaviour per class is specified in `docs/REMEDIATION_CLASSES.md`
  and exercised in the test suite (68 tests).

---

## Reproduction

- Sample set, expectations and evidence: `proof/` (README,
  samples, `evidence.json`); raw results of the recorded run:
  `proof/results.json`.
- Re-run: clone this repo, clone SkillScan at tag `v0.10.4`, set
  `SKILLSENTRY_SKILLSCAN_SRC` to that tree, run
  `python3 proof/run_proof.py` (full commands in `proof/README.md`).
- The engine version is pinned by the tool itself: with any other
  SkillScan version the CLI refuses to run (exit 3 semantics), so a
  re-run cannot silently measure a different engine.
