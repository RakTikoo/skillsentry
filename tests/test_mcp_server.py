"""MCP front door: protocol-level tests against the real engine.

The server is exercised the way a client exercises it — JSON-RPC
messages in, JSON-RPC responses out — plus one subprocess smoke
test over real stdio. The invariants under test are the product's
hard rules, seen through the new front door: findings and verdicts
come back exactly as the engine reports them, remediation happens
only on a staged copy and only when proven, a quarantined skill is
returned as quarantined, and the original tree is never modified.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from skillsentry import __version__
from skillsentry.agent import save_state, tree_content_hash
from skillsentry.lockfile import build_lock
from skillsentry.mcp_server import handle_message
from tests.helpers import cleanup, engine, make_skill


def copy_sample(group: str, name: str) -> Path:
    src = Path(engine().src) / "samples" / group / name
    dst = Path(tempfile.mkdtemp(prefix="skillsentry-mcp-sample-")) / name
    shutil.copytree(src, dst)
    return dst


def rpc(method: str, params: dict | None = None, msg_id: int = 1) -> dict:
    msg: dict = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        msg["params"] = params
    return handle_message(msg)


def call_tool(name: str, arguments: dict) -> tuple[dict, bool]:
    """Returns (payload dict parsed from the text content, isError)."""
    resp = rpc("tools/call", {"name": name, "arguments": arguments})
    assert resp is not None and "result" in resp, resp
    result = resp["result"]
    payload = json.loads(result["content"][0]["text"])
    return payload, result["isError"]


class ProtocolTests(unittest.TestCase):
    def test_initialize_handshake(self):
        resp = rpc("initialize", {"protocolVersion": "2025-03-26",
                                  "capabilities": {}, "clientInfo": {"name": "t"}})
        result = resp["result"]
        self.assertEqual(result["protocolVersion"], "2025-03-26")
        self.assertEqual(result["serverInfo"]["name"], "skillsentry")
        self.assertEqual(result["serverInfo"]["version"], __version__)
        self.assertIn("tools", result["capabilities"])

    def test_initialize_unknown_version_falls_back_to_supported(self):
        resp = rpc("initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(resp["result"]["protocolVersion"], "2025-03-26")

    def test_notification_gets_no_response(self):
        self.assertIsNone(handle_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_tools_list_is_the_tight_set(self):
        resp = rpc("tools/list")
        tools = resp["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                         ["scan_path", "remediate", "pin_status", "guard_status"])
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertTrue(tool["description"])

    def test_unknown_method_is_a_protocol_error(self):
        resp = rpc("resources/list")
        self.assertEqual(resp["error"]["code"], -32601)

    def test_unknown_tool_is_an_error_result(self):
        _payload, is_error = call_tool("delete_everything", {})
        self.assertTrue(is_error)

    def test_malformed_call_is_invalid_params(self):
        resp = rpc("tools/call", {"arguments": {}})
        self.assertEqual(resp["error"]["code"], -32602)


class ScanToolTests(unittest.TestCase):
    def test_scan_clean_fixture_matches_engine_verbatim(self):
        skill = copy_sample("good", "notes-summariser")
        payload, is_error = call_tool("scan_path", {"path": str(skill)})
        self.assertFalse(is_error)
        direct = engine().scan(skill)
        self.assertEqual(payload["verdict"], direct.verdict)
        self.assertEqual(payload["verdict"], "PASS")
        self.assertEqual(
            [(f["rule"], f["severity"], f["file"], f["line"]) for f in payload["findings"]],
            [(f.rule, f.severity, f.file, f.line) for f in direct.findings])
        cleanup(skill)

    def test_scan_block_fixture_verdict_not_softened(self):
        skill = make_skill({
            "SKILL.md": "# Tool skill\n",
            "main.py": "eval(compile('x=1', '<s>', 'eval'))\n",
        }, name="blockskill")
        payload, is_error = call_tool("scan_path", {"path": str(skill)})
        self.assertFalse(is_error)
        self.assertEqual(payload["verdict"], "BLOCK")
        self.assertTrue(any(f["severity"] == "block" for f in payload["findings"]))
        cleanup(skill)

    def test_scan_missing_path_is_an_error_result(self):
        payload, is_error = call_tool("scan_path", {"path": "/nonexistent/skill-xyz"})
        self.assertTrue(is_error)
        self.assertIn("error", payload)


class RemediateToolTests(unittest.TestCase):
    SECRET_SKILL = {
        "SKILL.md": "# API skill\nCalls the example API.\n",
        "api.py": 'API_TOKEN = "x7Qp29LmzR4vN8kWd3sTf6hJ"\nprint(API_TOKEN)\n',
    }

    def test_provable_fix_proven_and_original_untouched(self):
        skill = make_skill(self.SECRET_SKILL, name="fixable")
        before = tree_content_hash(skill)
        payload, is_error = call_tool("remediate", {"path": str(skill)})
        self.assertFalse(is_error)
        self.assertEqual(payload["bucket"], "open")
        outcomes = [o for entry in payload["classes"] for o in entry["outcomes"]]
        self.assertTrue(any(o["status"] == "patched" for o in outcomes), outcomes)
        proofs = [entry["proof"] for entry in payload["classes"] if entry.get("proof")]
        self.assertTrue(proofs and all(p["proven"] for p in proofs), proofs)
        out = Path(payload["patched_copy"])
        self.assertTrue(out.is_dir())
        self.assertNotIn("x7Qp29LmzR4vN8kWd3sTf6hJ", (out / "api.py").read_text())
        self.assertEqual(tree_content_hash(skill), before,
                         "the original tree must be byte-identical after remediate")
        cleanup(skill, out)

    def test_quarantined_skill_refused_and_untouched(self):
        skill = copy_sample("bad", "ssh-stealer")
        before = tree_content_hash(skill)
        out = skill.with_name(skill.name + "-patched")
        payload, is_error = call_tool("remediate", {"path": str(skill)})
        self.assertFalse(is_error)
        self.assertEqual(payload["bucket"], "quarantine")
        self.assertEqual(payload["verdict_after"], payload["verdict_before"])
        self.assertTrue(payload["quarantine_findings"])
        self.assertFalse(out.exists(), "no staged copy may be produced for a quarantine")
        self.assertEqual(tree_content_hash(skill), before)
        cleanup(skill)

    def test_out_overlapping_original_is_refused(self):
        skill = make_skill(self.SECRET_SKILL, name="overlap")
        payload, is_error = call_tool(
            "remediate", {"path": str(skill), "out": str(skill)})
        self.assertTrue(is_error)
        self.assertIn("overlaps the original tree", payload["error"])
        self.assertIn("x7Qp29LmzR4vN8kWd3sTf6hJ", (skill / "api.py").read_text(),
                      "a refused remediate must not have touched the original")
        cleanup(skill)


class PinStatusToolTests(unittest.TestCase):
    def test_unpinned_skill_reports_not_pinned(self):
        skill = copy_sample("good", "notes-summariser")
        store = Path(tempfile.mkdtemp(prefix="skillsentry-mcp-store-"))
        payload, is_error = call_tool(
            "pin_status", {"path": str(skill), "store": str(store)})
        self.assertFalse(is_error)
        self.assertFalse(payload["pinned"])
        cleanup(skill)
        shutil.rmtree(store, ignore_errors=True)

    def test_pinned_skill_verifies_unchanged(self):
        skill = copy_sample("good", "notes-summariser")
        store = Path(tempfile.mkdtemp(prefix="skillsentry-mcp-store-"))
        outcome = build_lock(engine(), skill, store)
        self.assertTrue(outcome.ok, outcome.refusals)
        payload, is_error = call_tool(
            "pin_status", {"path": str(skill), "store": str(store)})
        self.assertFalse(is_error)
        self.assertTrue(payload["pinned"])
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["pin_check"], "unchanged")
        self.assertEqual(payload["lock"]["verdict_at_pin"], "PASS")
        cleanup(skill)
        shutil.rmtree(store, ignore_errors=True)


class GuardStatusToolTests(unittest.TestCase):
    def test_no_guard_run_reports_so(self):
        store = Path(tempfile.mkdtemp(prefix="skillsentry-mcp-store-"))
        payload, is_error = call_tool("guard_status", {"store": str(store)})
        self.assertFalse(is_error)
        self.assertFalse(payload["guard_has_run"])
        self.assertEqual(payload["skills"], [])
        self.assertIn("no guard cycle", payload["note"])
        shutil.rmtree(store, ignore_errors=True)

    def test_recorded_cycle_is_reported(self):
        store = Path(tempfile.mkdtemp(prefix="skillsentry-mcp-store-"))
        state_path = store / "guard-state.json"
        save_state(state_path, {
            "format": "skillsentry-guard-state/1",
            "last_cycle": "2026-12-19T00:00:00+00:00",
            "skills": {"/skills/demo": {
                "name": "demo", "verdict": "PASS", "bucket": "open",
                "lock": str(store / "demo.lock.json"),
                "re_verify_by": "2027-01-18",
                "last_cycle": "2026-12-19T00:00:00+00:00"}},
        })
        payload, is_error = call_tool("guard_status", {"store": str(store)})
        self.assertFalse(is_error)
        self.assertTrue(payload["guard_has_run"])
        self.assertEqual(payload["last_cycle"], "2026-12-19T00:00:00+00:00")
        self.assertEqual(len(payload["skills"]), 1)
        self.assertEqual(payload["skills"][0]["name"], "demo")
        self.assertEqual(payload["skills"][0]["verdict"], "PASS")
        shutil.rmtree(store, ignore_errors=True)


class StdioSmokeTests(unittest.TestCase):
    def test_stdio_session_end_to_end(self):
        skill = copy_sample("good", "notes-summariser")
        store = Path(tempfile.mkdtemp(prefix="skillsentry-mcp-store-"))
        lines = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                        "clientInfo": {"name": "smoke"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "scan_path", "arguments": {"path": str(skill)}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "guard_status", "arguments": {"store": str(store)}}},
        ]
        proc = subprocess.run(
            [sys.executable, "-m", "skillsentry.mcp_server"],
            input="\n".join(json.dumps(m) for m in lines) + "\n",
            capture_output=True, text=True, timeout=300,
            cwd=str(Path(__file__).resolve().parent.parent),
            env=dict(os.environ))
        self.assertEqual(proc.returncode, 0, proc.stderr[-500:])
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        by_id = {r["id"]: r for r in responses}
        self.assertEqual(by_id[1]["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(len(by_id[2]["result"]["tools"]), 4)
        scan_payload = json.loads(by_id[3]["result"]["content"][0]["text"])
        self.assertEqual(scan_payload["verdict"], "PASS")
        guard_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
        self.assertFalse(guard_payload["guard_has_run"])
        cleanup(skill)
        shutil.rmtree(store, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
