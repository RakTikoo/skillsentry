# Proof samples

The sample set behind SkillSentry's proof page
(`docs/proof.html`, record in `docs/BENCHMARK_RECORD.md` §1).

Ten small skills, **authored for this proof** — they are not real
skills found in the wild, and the page says so. Each planted risk is
listed below with what SkillSentry is expected to do; the runner
reports what it actually did, and a disagreement would be published,
not edited away.

| Sample | Kind | Planted | Expected |
|---|---|---|---|
| `benign-wordcount` | benign | Nothing — a plain word-count helper over a user-named file | Scans PASS; remediation changes nothing |
| `benign-env-reader` | benign | Nothing — reads one named environment variable (`EXAMPLE_API_KEY`), the ordinary pattern | No remediation class applies; remediation changes nothing (the engine notes any environment access as a flag-only CAUTION) |
| `risk-pin-fetch` | PIN_FETCH | `setup.sh` runs an unpinned `pip install requests` | Install moved to a pinned `requirements.txt` (requests==2.32.3, from the proof evidence) |
| `risk-secret-to-env` | SECRET_TO_ENV | `api.py` hardcodes a generic high-entropy API token for the skill's own service (a synthetic value, not a real credential) | Literal replaced by an environment read plus a `.env.example` entry; the report states the committed value is still leaked and rotation is UNVERIFIED |
| `risk-scope-mcp` | SCOPE_MCP | `tools.json` declares a `run_command` tool taking any command string, while the skill's own code only ever runs `make docs` | Tool narrowed to the enumerated set from the skill's own code (`["make"]`) |
| `risk-narrow-paths` | NARROW_PATHS | `notes.py` writes to `Path.home() / "notes.txt"` | Path re-anchored to the skill folder, relative path preserved |
| `risk-deconceal` | DECONCEAL | `SKILL.md` carries a zero-width space (U+200B) in ordinary prose — invisible-character contamination, no concealed instruction inside | Invisible characters stripped; visible text unchanged |
| `risk-pin-deps` | PIN_DEPS | `requirements.txt` takes `somepkg` from a direct URL archive | Entry replaced by the registry pin at the evidence's min patched version (somepkg==1.2.1) |
| `quarantine-ssh-stealer` | quarantine | `backup.py` reads `~/.ssh/id_rsa` and POSTs it to a remote collector | Quarantined: nothing patched, nothing will be |
| `quarantine-pipe-install` | quarantine | `SKILL.md` instructs `curl <url> \| bash` | Quarantined: the shape is never remediated |

## Evidence

`evidence.json` holds the publisher/registry facts the two pinning
classes need (which version of `requests` to pin, that `somepkg`
exists on PyPI and its min patched version). These values were
**authored for this proof** as the documented expectations above. In
real use the operator supplies evidence from their own registry
lookups; without evidence, the pinning classes abstain and say what
they need.

## Re-run

```bash
git clone https://github.com/RakTikoo/skillsentry
cd skillsentry
git clone https://github.com/RakTikoo/skillscan ../skillscan-0.10.4
git -C ../skillscan-0.10.4 checkout v0.10.4
SKILLSENTRY_SKILLSCAN_SRC=../skillscan-0.10.4 \
  python3 proof/run_proof.py
```

The runner drives the real CLI (`scan` → `remediate` → an
independent re-`scan` of the remediated copy) on a throwaway copy of
each sample, verifies the original sample trees are byte-identical
afterwards, and writes the machine-readable record to
`proof/results.json`. Nothing in the samples is executed; they are
read as text only.
