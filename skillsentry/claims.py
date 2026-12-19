"""Claim scoping (red-team A6 / RT-V1).

The re-scan proof covers only what the scanner can see. Every
artefact SkillSentry emits — report, lock record, badge — carries
this scope inside itself, at the point where a user relies on it,
so the claim can never travel further than the evidence.
"""

from __future__ import annotations

from . import ENGINE_NAME, ENGINE_VERSION

NOT_COVERED = [
    "the meaning of prose instructions (semantic prompt-injection is routed to BLOCK, never certified away)",
    "runtime behaviour — nothing in the skill was executed",
    "code that runs on a server elsewhere (remote MCP servers are flag-only)",
    "content the skill fetches at run time",
    "whether a patched skill still does its job — patches are labelled 'pattern removed — behaviour UNVERIFIED'",
]


def claim_scope(issued: str) -> dict:
    return {
        "asserts": (f"Static patterns checked by {ENGINE_NAME}@{ENGINE_VERSION} on {issued}; "
                    "the listed findings were removed and re-verified by re-running the "
                    "unchanged scanner."),
        "does_not_assert": "that the skill is safe",
        "not_covered": list(NOT_COVERED),
        "oracle_warning": ("The pipeline is deterministic and public, so a skill author "
                           "can test against it. A clean result means these findings were "
                           "fixed and re-verified — never that a skill is 'safe'."),
        "engine": {"name": ENGINE_NAME, "version": ENGINE_VERSION},
        "issued": issued,
    }


def claim_scope_text(scope: dict) -> str:
    lines = [
        "CLAIM SCOPE (read before relying on this):",
        f"  Asserts: {scope['asserts']}",
        f"  Does NOT assert: {scope['does_not_assert']}.",
        "  Not covered:",
    ]
    lines += [f"    - {item}" for item in scope["not_covered"]]
    lines.append(f"  {scope['oracle_warning']}")
    return "\n".join(lines)
