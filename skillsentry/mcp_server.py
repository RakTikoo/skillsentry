"""The MCP front door: SkillSentry as an MCP server (stdio).

Exposes the existing pipeline to MCP clients (Claude Code, Cursor,
…) so a client can scan a skill, remediate it on a staged copy with
proof, check its pin, and read the guard's last cycle — without a
shell. This module contains no scanner and no remediation logic of
its own; every tool is a thin call into the same library functions
the CLI uses, and every hard rule is inherited whole:

  - a deterministic BLOCK is never cleared or softened — there is
    no tool that suppresses a finding, edits a verdict, or marks
    anything "fixed" that the pipeline did not prove fixed;
  - a quarantined skill stays quarantined: `remediate` on one
    returns the pipeline's quarantine report, produces no patched
    copy, and touches nothing;
  - `remediate` writes only to a separate staged copy (the pipeline
    guarantees this; this module additionally refuses any output
    path that overlaps the original tree). There is deliberately
    NO promote/apply tool: moving a proven copy into place is the
    guard agent's job under its own rules, or a human's;
  - the engine is the unchanged SkillScan, located exactly as the
    CLI locates it (installed package or SKILLSENTRY_SKILLSCAN_SRC);
    if it cannot be found, tools fail with a plain error — there is
    no fallback scanner here either.

Protocol: minimal JSON-RPC 2.0 over stdio (newline-delimited),
implementing `initialize`, `ping`, `tools/list`, and `tools/call`.
Implemented by hand, with zero new runtime dependencies, on
purpose: the official `mcp` Python SDK was evaluated for this
build (v2.4.0, 2026-12-19) — it installs, but it pulls in 31
packages including HTTP server stacks (uvicorn, starlette, httpx)
for what is a stdio-only front door, and ARCHITECTURE.md fixes
this project's core as pure Python stdlib, matching SkillScan's
constraint. The protocol surface an MCP stdio client actually
exercises is small and deterministic, so it is implemented
directly and covered by protocol-level tests.

Limits (stated, not implied): stdio transport only; local paths
only (no URLs, no uploads); `remediate` runs WITHOUT an operator
evidence bundle, so evidence-dependent classes (PIN_FETCH,
PIN_DEPS) abstain and say what they need — use the CLI with
`--evidence` for those; `guard_status` only READS the guard's
recorded state, it never runs a cycle.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import __version__
from .agent import default_state_path, find_lock, load_state
from .classify import Classification
from .engine import EngineError, locate_engine
from .lockfile import default_store, load_lock
from .pipeline import remediate_skill
from .remediate import Evidence
from .watch import watch as run_watch

SERVER_NAME = "skillsentry"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

INSTRUCTIONS = (
    "SkillSentry checks and provably fixes AI-agent skills and MCP configs "
    "using the unchanged SkillScan engine. scan_path reports findings "
    "exactly as the engine reports them. remediate patches a staged COPY "
    "only and proves each fix by re-running the unchanged scanner; it "
    "never edits the original tree, and a quarantined skill is returned "
    "as quarantined, never cleaned. A BLOCK verdict is never cleared or "
    "softened by any tool here."
)


# ---------------------------------------------------------------- tools

TOOLS = [
    {
        "name": "scan_path",
        "description": (
            "Scan a skill or MCP config folder with the unchanged SkillScan "
            "engine and return the verdict and findings exactly as the "
            "engine reports them (rule ids, severities, files, lines). "
            "Read-only: nothing is patched, pinned, or written."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "Local path to the skill/config folder."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "remediate",
        "description": (
            "Apply SkillSentry's provable fixes to a STAGED COPY of the "
            "skill and prove each one by re-running the unchanged scanner. "
            "Returns the full pipeline report: what was proven fixed, what "
            "was abstained on and why, and the verdict before -> after. "
            "The original tree is never modified, and there is no promote "
            "step — review the staged copy and move it yourself. A "
            "quarantined skill returns a quarantine report and no copy is "
            "produced. Runs without an operator evidence bundle, so "
            "evidence-dependent classes abstain and say what they need."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "Local path to the skill folder (never modified)."},
                "out": {"type": "string",
                        "description": "Where to write the staged patched copy "
                                       "(default: <name>-patched next to the original). "
                                       "Must not overlap the original tree."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "pin_status",
        "description": (
            "Report the pin state of a skill: whether a skill.lock exists "
            "for it in the pin store, and if so re-verify the tree against "
            "the lock (the engine's pinwatch check plus description / "
            "annotation / behaviour-surface diffs and a fresh scan). "
            "Statuses include ok, changed, block, quarantine, void "
            "(exceptions file present), and error. Read-only."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "Local path to the skill folder."},
                "lock": {"type": "string",
                         "description": "Explicit skill.lock file to verify against "
                                        "(default: look the skill up in the pin store)."},
                "store": {"type": "string",
                          "description": "Pin store directory (default: the standard "
                                         "SkillSentry store)."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "guard_status",
        "description": (
            "Report the guard agent's last recorded cycle state from its "
            "state file: when the last cycle ran, and per skill the last "
            "verdict, disposition, pin and re-verify-by date, plus the "
            "summary of the newest written guard report when one exists. "
            "Read-only: this never runs a guard cycle. If the guard has "
            "never run, it says so."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "store": {"type": "string",
                          "description": "Pin store directory the guard uses "
                                         "(default: the standard SkillSentry store)."},
                "state": {"type": "string",
                          "description": "Explicit guard state file "
                                         "(default: <store>/guard-state.json)."},
            },
        },
    },
]


class ToolError(Exception):
    """A tool-level failure, reported to the client as an error result."""


def _require_dir(path_arg: object, what: str = "path") -> Path:
    if not isinstance(path_arg, str) or not path_arg:
        raise ToolError(f"'{what}' must be a non-empty local path string")
    root = Path(path_arg).expanduser()
    if not root.is_dir():
        raise ToolError(f"{what} is not an existing directory: {path_arg}")
    return root.resolve()


def _finding_dict(f) -> dict:
    return {"rule": f.rule, "severity": f.severity, "file": f.file,
            "line": f.line, "reason": f.reason, "evidence": f.evidence,
            "count": f.count, "owasp": f.owasp}


def _tool_scan_path(engine, args: dict) -> dict:
    root = _require_dir(args.get("path"))
    scan = engine.scan(root)
    classification = Classification(scan)
    return {
        "skill_path": str(root),
        "engine": {"name": "SkillScan", "version": engine.version},
        "verdict": scan.verdict,
        "exit_code": scan.exit_code,
        "scanned_files": scan.scanned_files,
        "skipped_files": scan.skipped_files,
        "scan_incomplete": scan.scan_incomplete,
        "findings": [_finding_dict(f) for f in scan.findings],
        "claims_check": scan.claims_check,
        "classification": {
            "quarantined": classification.quarantined,
            "injection_blocked": classification.injection_blocked,
            "combination_quarantine": classification.combination_reasons,
        },
    }


def _tool_remediate(engine, args: dict) -> dict:
    root = _require_dir(args.get("path"))
    if args.get("out"):
        out = Path(str(args["out"])).expanduser().resolve()
    else:
        out = root.with_name(root.name + "-patched")
    # The pipeline only ever writes to the staged copy — but it would
    # happily replace an existing output directory, so this front door
    # refuses any output that overlaps the original tree at all.
    if out == root or root in out.parents or out in root.parents:
        raise ToolError(
            f"refusing output path {out}: it overlaps the original tree {root}; "
            "remediation writes to a separate staged copy only")
    # No evidence bundle over MCP (see module docstring): classes
    # that need publisher/registry evidence abstain and say so.
    return remediate_skill(engine, root, out, Evidence())


def _tool_pin_status(engine, args: dict) -> dict:
    root = _require_dir(args.get("path"))
    store = Path(args["store"]).expanduser().resolve() if args.get("store") \
        else default_store()
    if args.get("lock"):
        lock_path = Path(str(args["lock"])).expanduser().resolve()
        if not lock_path.is_file():
            raise ToolError(f"lock file not found: {lock_path}")
        lock = load_lock(lock_path)
    else:
        lock_path, lock = find_lock(store, root)
        if lock_path is None:
            return {"skill_path": str(root), "pinned": False,
                    "store": str(store),
                    "note": "no skill.lock for this skill in the pin store; "
                            "nothing has been pinned, so there is nothing "
                            "to verify against"}
    result = run_watch(engine, root, lock_path, store)
    result = dict(result)
    result["pinned"] = True
    result["lock_file"] = str(lock_path)
    result["lock"] = {
        "skill": lock["skill"], "verdict_at_pin": lock["verdict"],
        "tree_hash": lock["tree_hash"], "issued": lock["issued"],
        "re_verify_by": lock["re_verify_by"],
        "engine": lock["engine"], "revoked": lock.get("revoked"),
    }
    return result


def _tool_guard_status(args: dict) -> dict:
    store = Path(args["store"]).expanduser().resolve() if args.get("store") \
        else default_store()
    state_path = Path(args["state"]).expanduser().resolve() if args.get("state") \
        else default_state_path(store)
    state = load_state(state_path)
    recorded = state_path.is_file() and bool(state.get("last_cycle"))
    result: dict = {
        "store": str(store),
        "state_file": str(state_path),
        "guard_has_run": recorded,
        "last_cycle": state.get("last_cycle"),
        "skills": [
            {"path": path, "name": entry.get("name"),
             "verdict": entry.get("verdict"), "bucket": entry.get("bucket"),
             "lock": entry.get("lock"),
             "re_verify_by": entry.get("re_verify_by"),
             "last_cycle": entry.get("last_cycle")}
            for path, entry in sorted(state.get("skills", {}).items())
        ],
        "latest_report": None,
    }
    if not recorded:
        result["note"] = ("no guard cycle has been recorded for this store; "
                          "run `skillsentry guard <skills-dir>` to start one")
    reports_dir = store / "guard-reports"
    if reports_dir.is_dir():
        written = sorted(reports_dir.glob("guard-*.json"))
        if written:
            try:
                newest = json.loads(written[-1].read_text(encoding="utf-8"))
                result["latest_report"] = {
                    "file": str(written[-1]),
                    "mode": newest.get("mode"),
                    "started": newest.get("started"),
                    "finished": newest.get("finished"),
                    "summary": newest.get("summary"),
                }
            except (json.JSONDecodeError, OSError):
                result["latest_report"] = {"file": str(written[-1]),
                                            "error": "newest guard report is unreadable"}
    return result


_TOOL_IMPLS = {
    "scan_path": _tool_scan_path,
    "remediate": _tool_remediate,
    "pin_status": _tool_pin_status,
}


def call_tool(name: str, args: dict) -> dict:
    """Run one tool and return its result dict. Raises ToolError for
    tool-level failures and EngineError when the engine is unusable."""
    if name == "guard_status":
        return _tool_guard_status(args or {})
    impl = _TOOL_IMPLS.get(name)
    if impl is None:
        raise ToolError(f"unknown tool: {name}")
    engine = locate_engine()
    return impl(engine, args or {})


# ---------------------------------------------------------------- protocol

def _result(msg_id, result) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _error(msg_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _tool_result(payload: dict, is_error: bool = False) -> dict:
    return {"content": [{"type": "text",
                         "text": json.dumps(payload, indent=2)}],
            "isError": is_error}


def handle_message(msg: dict) -> dict | None:
    """Handle one JSON-RPC message; returns the response dict, or
    None for notifications (which are never answered)."""
    if not isinstance(msg, dict):
        return _error(None, -32600, "invalid request: expected a JSON object")
    method = msg.get("method")
    msg_id = msg.get("id")
    if method is None:
        return _error(msg_id, -32600, "invalid request: no method")
    if msg_id is None:  # notification
        return None

    if method == "initialize":
        params = msg.get("params") or {}
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS \
            else DEFAULT_PROTOCOL_VERSION
        return _result(msg_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": __version__},
            "instructions": INSTRUCTIONS,
        })
    if method == "ping":
        return _result(msg_id, {})
    if method == "tools/list":
        return _result(msg_id, {"tools": TOOLS})
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(args, dict):
            return _error(msg_id, -32602,
                          "invalid params: tools/call needs a tool 'name' "
                          "and an 'arguments' object")
        try:
            payload = call_tool(name, args)
        except ToolError as exc:
            return _result(msg_id, _tool_result({"error": str(exc)}, is_error=True))
        except EngineError as exc:
            return _result(msg_id, _tool_result({"error": str(exc)}, is_error=True))
        return _result(msg_id, _tool_result(payload))
    return _error(msg_id, -32601, f"method not found: {method}")


def serve(in_stream=None, out_stream=None) -> int:
    """The stdio loop: one JSON-RPC message per line, responses on
    stdout only — stdout is the protocol channel, so nothing else
    may ever be printed there."""
    in_stream = in_stream or sys.stdin
    out_stream = out_stream or sys.stdout
    for line in in_stream:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            response = _error(None, -32700, f"parse error: {exc}")
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()
            continue
        response = handle_message(msg)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    return serve()


if __name__ == "__main__":
    raise SystemExit(main())
