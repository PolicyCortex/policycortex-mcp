"""Comprehensive functional & defense-in-depth security test suite for policycortex-mcp."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from policycortex_mcp import server, verify_ledger  # noqa: E402


class PolicyCortexMcpSecurityAndFunctionalTests(unittest.TestCase):
    def test_zero_pythonpath_stdio_execution_matches_mcp_inspector(self) -> None:
        """MCP Inspector strips PYTHONPATH; verify python3 -m policycortex_mcp works with minimal env."""
        minimal_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp")}
        proc = subprocess.Popen(
            [sys.executable, "-m", "policycortex_mcp"],
            cwd=str(REPO_ROOT),
            env=minimal_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        init_req = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "inspector", "version": "2.13"}},
        }) + "\n"
        proc.stdin.write(init_req.encode("utf-8"))
        proc.stdin.flush()
        resp_line = proc.stdout.readline().decode("utf-8")
        proc.stdin.close()
        proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
        proc.wait(timeout=5)
        parsed = json.loads(resp_line)
        self.assertEqual(parsed["result"]["serverInfo"]["version"], "1.0.3")
        self.assertEqual(proc.returncode, 0)

    def test_lsp_content_length_stdio_framing(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-m", "policycortex_mcp"],
            cwd=str(REPO_ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None
        body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping", "params": {}}).encode("utf-8")
        frame = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        proc.stdin.write(frame)
        proc.stdin.flush()
        hdr = proc.stdout.readline().decode("ascii")
        self.assertTrue(hdr.startswith("Content-Length:"))
        out_len = int(hdr.split(":", 1)[1].strip())
        blank = proc.stdout.readline()
        self.assertIn(blank, (b"\r\n", b"\n"))
        out_body = json.loads(proc.stdout.read(out_len).decode("utf-8"))
        self.assertEqual(out_body["id"], 7)
        proc.stdin.close()
        proc.stdout.close()
        proc.wait(timeout=5)

    def test_demo_cli_output_is_clean_and_human_readable(self) -> None:
        res = subprocess.run(
            [sys.executable, "-m", "policycortex_mcp", "--demo"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("ALL 3 MCP TOOLS VERIFIED HEALTHY.", res.stdout)
        self.assertIn("POA&M-2026-NIST53-008", res.stdout)
        self.assertIn("INTACT", res.stdout)
        self.assertIn("725 records", res.stdout)

    def test_public_sample_poam_credibility_and_ledger_three_proofs(self) -> None:
        poam = server.review_poam_records(use_public_sample=True)
        self.assertEqual(poam["totalRecords"], 16)
        self.assertEqual(poam["statusGroups"], {"active": 14, "closed": 2})
        self.assertEqual(poam["activeSeverityGroups"], {"critical": 1, "high": 7, "medium": 5, "low": 1})
        self.assertEqual(poam["repeatedIds"], {})
        self.assertEqual(poam["missingIds"], [])
        cids = {r["poamId"]: r["controlId"] for r in poam["records"]}
        self.assertEqual(cids["POA&M-2026-NIST53-006"], "SC-8")
        self.assertEqual(cids["POA&M-DEMO-CRIT-01"], "SI-2")
        self.assertEqual(cids["POA&M-DEMO-HIGH-01"], "AC-6")
        for r in poam["records"]:
            self.assertNotIn("control gap", r["weaknessName"].lower())
            self.assertNotIn("2026-12-10", r["scheduledCompletion"])
            self.assertTrue(r["detectedDate"])
            self.assertGreaterEqual(r["milestoneCount"], 1)
            if r["stateGroup"] == "closed":
                self.assertTrue(r["actualCompletionDate"])

        ledger = server.verify_evidence_ledger_tool(use_public_sample=True)
        self.assertEqual(ledger["status"], "INTACT")
        self.assertEqual(ledger["recordCount"], 725)
        self.assertTrue(ledger["matchesPublishedHeadDigest"])
        self.assertEqual(
            ledger["counts"],
            {"state_capture": 721, "change_record": 2, "declared_gap": 1, "agency_record": 1},
        )
        self.assertEqual(
            set(ledger["proofShowcase"].keys()),
            {"state_capture", "change_record", "declared_gap", "agency_record"},
        )

    def test_lookup_capabilities_topic_filter_returns_focused_section_only(self) -> None:
        full = server.lookup_capabilities_tool()
        self.assertIn("deploymentModels", full)
        self.assertIn("publicSectorProcurement", full)

        emass = server.lookup_capabilities_tool(topic="eMASS")
        self.assertEqual(emass["matchedSections"], ["emassAndFederalRmf"])
        self.assertIn("emassAndFederalRmf", emass)
        self.assertIn("focusSummary", emass)
        self.assertNotIn("deploymentModels", emass)
        self.assertNotIn("publicSectorProcurement", emass)
        self.assertNotIn("frameworks", emass)

    def test_http_oversized_body_rejected_413_raw_and_base64(self) -> None:
        huge = "x" * (server.MAX_HTTP_BODY_BYTES + 100)
        r1 = server.lambda_handler({"httpMethod": "POST", "path": "/mcp", "body": huge})
        self.assertEqual(r1["statusCode"], 413)

        b64_huge = base64.b64encode(huge.encode("utf-8")).decode("ascii")
        r2 = server.lambda_handler({"httpMethod": "POST", "path": "/mcp", "isBase64Encoded": True, "body": b64_huge})
        self.assertEqual(r2["statusCode"], 413)

    def test_deeply_nested_json_rejected_without_recursion_error(self) -> None:
        nested: dict | list = "leaf"
        for _ in range(40):
            nested = [nested]
        resp = server.lambda_handler({
            "httpMethod": "POST",
            "path": "/mcp",
            "body": json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "review_poam", "arguments": {"extra": nested}}}),
        })
        self.assertEqual(resp["statusCode"], 400)
        self.assertIn("nesting depth", resp["body"])

        # Also test verify_ledger.canonical directly
        with self.assertRaises(verify_ledger.SchemaError):
            verify_ledger.canonical(nested)

    def test_poam_and_ledger_record_caps_enforced(self) -> None:
        too_many_poam = [{"poamId": f"P-{i}", "controlId": "AC-2"} for i in range(server.MAX_POAM_RECORDS + 1)]
        with self.assertRaises(ValueError):
            server.review_poam_records(records=too_many_poam)

        too_many_lines = ["{}" for _ in range(server.MAX_LEDGER_LINES + 1)]
        with self.assertRaises(ValueError):
            server.verify_evidence_ledger_tool(jsonl_lines=too_many_lines)

    def test_rpc_batch_size_cap_enforced(self) -> None:
        batch = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(server.MAX_RPC_BATCH_ITEMS + 1)]
        resp = server.lambda_handler({"httpMethod": "POST", "path": "/mcp", "body": json.dumps(batch)})
        self.assertEqual(resp["statusCode"], 400)
        self.assertIn("Batch size", resp["body"])

    def test_onboarding_html_escapes_resolve_customer_and_sets_csp(self) -> None:
        fake_boto3 = types.ModuleType("boto3")
        fake_client = mock.MagicMock()
        fake_client.resolve_customer.return_value = {
            "CustomerAWSAccountId": "<script>alert(1)</script>",
            "ProductCode": 'prod"><img src=x onerror=alert(2)>',
            "CustomerIdentifier": "cust-123",
            "LicenseArn": "arn:aws:license",
        }
        fake_boto3.client = mock.MagicMock(return_value=fake_client)  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"boto3": fake_boto3}):
            resp = server.lambda_handler({
                "httpMethod": "POST",
                "path": "/mcp/onboarding",
                "body": "x-amzn-marketplace-token=testtoken123",
            })
        self.assertEqual(resp["statusCode"], 200)
        self.assertNotIn("<script>alert(1)</script>", resp["body"])
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", resp["body"])
        self.assertIn("Content-Security-Policy", resp["headers"])
        self.assertEqual(resp["headers"]["X-Content-Type-Options"], "nosniff")
        self.assertEqual(resp["headers"]["X-Frame-Options"], "DENY")
        self.assertEqual(resp["headers"]["X-Robots-Tag"], "noindex, nofollow")

    def test_mcp_and_well_known_emit_x_robots_tag_noindex(self) -> None:
        for path in ("/mcp", "/mcp/.well-known/glama.json"):
            resp = server.lambda_handler({"httpMethod": "GET", "path": path})
            self.assertEqual(resp["statusCode"], 200)
            self.assertEqual(resp["headers"]["X-Robots-Tag"], "noindex, nofollow")


if __name__ == "__main__":
    unittest.main()
