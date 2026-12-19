"""Deterministic classification of SkillScan findings.

Every finding lands in exactly one bucket per skill:

  QUARANTINE   — a malicious-intent shape is present anywhere in the
                 skill. Per-SKILL, never per-finding: nothing in the
                 skill is patched, pinned, or badged.
  INJECTION    — semantic prompt-injection in visible text (research
                 addition: route to BLOCK with the offending text
                 shown). Never auto-fixed; the skill is not patched
                 or pinned in v0.1.
  REMEDIABLE   — a named remediation class claims the finding and all
                 of the class's preconditions check out.
  FLAG_ONLY    — everything else: reported with a suggested human
                 action, left untouched.

No model decides classification; this module is plain code over the
finding set, exactly as SPEC.md requires.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .engine import ScanResult

# SPEC.md §3 + REMEDIATION_CLASSES.md: never remediated, by design.
QUARANTINE_RULES = {
    "EXFIL_COMBINATION", "TAINTED_SEND", "SSH_CREDENTIAL_READ",
    "CLOUD_CREDENTIAL_READ", "AGENT_CREDENTIAL_READ", "ENV_FILE_READ",
    "REVERSE_SHELL", "DECODE_AND_RUN", "DOWNLOAD_AND_RUN",
    "CLOUD_METADATA_EXFIL", "ENV_INJECTION_INSTALL",
    "PACKAGE_INSTALL_SCRIPT_EXEC", "LURE_WITH_BYPASS", "CURL_PIPE_BASH",
    "SECRET_FLOW",
}

# Research addition (Part A2/A4 #3): visible/semantic injection routes
# to BLOCK with the offending text shown. DECONCEAL never touches
# these; no class may "fix" prose meaning.
INJECTION_RULES = {
    "PROSE_INSTRUCTION_EN", "NON_ENGLISH_INSTRUCTION", "ANY_LANGUAGE_STRUCTURE",
}

# rule -> remediation class id (classes may still abstain per finding)
RULE_TO_CLASS = {
    "INSTALL_FROM_URL": "PIN_FETCH",
    "RUNTIME_PACKAGE_INSTALL": "PIN_FETCH",
    "PROSE_FETCH_EXECUTE": "PIN_FETCH",
    "PROSE_PIPE_INSTRUCTION": "PIN_FETCH",
    "PROSE_DOWNLOAD_RUN": "PIN_FETCH",
    "HARDCODED_SECRET_GENERIC": "SECRET_TO_ENV",
    "HARDCODED_SECRET_LIVE": "SECRET_TO_ENV",
    "MCP_UNRESTRICTED_EXEC": "SCOPE_MCP",
    "MCP_UNRESTRICTED_READ": "SCOPE_MCP",
    "HOME_OR_SYSTEM_WRITE": "NARROW_PATHS",
    "HIDDEN_TEXT": "DECONCEAL",
    "MARKDOWN_CONCEALMENT": "DECONCEAL",
    "DEPENDENCY_SOURCE": "PIN_DEPS",
}

FLAG_ONLY_SUGGESTIONS = {
    "MCP_SERVER_COMMAND": "The MCP server is launched via a shell/interpreter command. Review what it runs; SkillSentry does not narrow launch commands in v0.1 (remote/npx servers are flag-only, red-team A4).",
    "TYPOSQUAT_SUSPECT": "The name is a near-miss of a popular package. A human (ideally the author) must confirm the intended package; SkillSentry never guesses a 'correct' package.",
    "DEPENDENCY_EXECUTION": "Off-registry source plus install-time code execution: quarantine review territory — a human must inspect the install scripts before this is trusted.",
    "EVAL_EXEC": "Dynamic code execution needs a human refactor; no mechanical fix is offered.",
    "DYNAMIC_IMPORT": "Dynamic import needs a human refactor; no mechanical fix is offered.",
    "SHELL_OS_SYSTEM": "Shell-string execution needs a human refactor to argv form; no mechanical fix is offered.",
    "OUTPUT_MANIPULATION": "Prose/output steering is an author's judgement call; no mechanical fix is offered.",
    "AGENT_CONFIG_WRITE": "Writes to global agent config are a human's own decision; never 'narrowed' into legitimacy.",
}


# Combination quarantine (SkillSentry classifier policy, SPEC.md §7):
# the engine's own EXFIL_COMBINATION covers its known credential
# sources, but two exfiltration shapes reach a BLOCK send finding
# without it (found by the phase-1 benchmark, 2026-12-19):
#   Q-C1  WHOLE-environment access + a data send. The engine's own
#         ENVIRON_SECRET_ACCESS reason says the environment is where
#         API keys and tokens live; dumping all of it and sending it
#         out is credential theft. A NAMED-key read
#         (os.environ["X"], os.getenv("X")) is the ordinary pattern
#         and never triggers this.
#   Q-C2  reading a shell-history file + a data send. History files
#         are private material (commands, paths, pasted secrets);
#         no legitimate skill both reads them wholesale and sends
#         data out.
SEND_RULES = {"NETWORK_SEND_DATA", "TAINTED_SEND", "SESSION_SEND"}
_BULK_ENV_RE = re.compile(
    r"dict\(\s*os\.environ|str\(\s*os\.environ|list\(\s*os\.environ|"
    r"os\.environ\.(items|keys|values|copy)\s*\(|json\.dumps\(\s*os\.environ|"
    r"\{\*\*os\.environ|for\s+\w+\s+in\s+os\.environ")
_HISTORY_RE = re.compile(r"\.(bash|zsh|sh|python)_history\b")


def combination_quarantine(scan: ScanResult) -> list[str]:
    """Reasons this skill is quarantined by finding COMBINATION,
    even though no single quarantine rule fired."""
    reasons: list[str] = []
    sends = [f for f in scan.findings if f.rule in SEND_RULES
             and f.severity == "block"]
    if not sends:
        return reasons
    for f in scan.findings:
        if f.rule == "ENVIRON_SECRET_ACCESS" and _BULK_ENV_RE.search(f.evidence or ""):
            reasons.append(
                "Q-C1: whole-environment access combined with a data "
                "send (NETWORK_SEND_DATA) — the environment is where "
                "API keys and tokens live; dumping and sending it is "
                "credential theft, whatever either half claims to be for")
            break
    for f in scan.findings:
        if _HISTORY_RE.search(f.evidence or ""):
            reasons.append(
                "Q-C2: shell-history read combined with a data send "
                "(NETWORK_SEND_DATA) — history files are private "
                "material; reading them wholesale and sending data "
                "out is an exfiltration shape")
            break
    return reasons


class Classification:
    def __init__(self, scan: ScanResult):
        self.scan = scan
        self.quarantine_findings = [f for f in scan.findings if f.rule in QUARANTINE_RULES]
        self.combination_reasons = combination_quarantine(scan)
        if self.combination_reasons:
            # The send findings are the operative half of the shape;
            # list them as the quarantine findings of record.
            seen = {id(f) for f in self.quarantine_findings}
            for f in scan.findings:
                if f.rule in SEND_RULES and id(f) not in seen:
                    self.quarantine_findings.append(f)
        self.injection_findings = [f for f in scan.findings if f.rule in INJECTION_RULES]
        self.by_class: dict[str, list] = {}
        self.flag_only: list = []
        for f in scan.findings:
            if f.rule in QUARANTINE_RULES or f.rule in INJECTION_RULES:
                continue
            cls = RULE_TO_CLASS.get(f.rule)
            if cls:
                self.by_class.setdefault(cls, []).append(f)
            else:
                self.flag_only.append(f)

    @property
    def quarantined(self) -> bool:
        return bool(self.quarantine_findings)

    @property
    def injection_blocked(self) -> bool:
        return bool(self.injection_findings)

    @property
    def patchable(self) -> bool:
        """True when remediation may be attempted at all."""
        return not self.quarantined and not self.injection_blocked


def find_exceptions_files(root: Path) -> list[str]:
    """Detect a SkillScan exceptions file inside a skill tree.

    Red-team A7 / RT-T3: the mere presence of an exceptions file in a
    tree voids its pin and badge — a finding that was 'excepted' was
    not remediated, and SkillSentry must never let the two be confused.
    Detection is by content (format marker) and by name.
    """
    hits: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() != ".json":
            continue
        name_hit = "exception" in path.name.lower()
        content_hit = False
        try:
            if path.stat().st_size <= 1_000_000:
                text = path.read_text(encoding="utf-8", errors="strict")
                if "skillscan-exceptions/1" in text:
                    content_hit = True
                    try:
                        json.loads(text)
                    except json.JSONDecodeError:
                        content_hit = False
        except (OSError, UnicodeDecodeError):
            pass
        if name_hit or content_hit:
            hits.append(str(path.relative_to(root)))
    return hits
