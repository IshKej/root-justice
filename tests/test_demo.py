"""Offline deterministic tests for ``root-justice demo`` (artex_antidote.demo)."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from artex_antidote import cli
from artex_antidote.demo import LOOPBACK_HOST, format_demo_report, run_demo
from artex_antidote.evidence import EvidenceStore
from artex_antidote.reporter import validate_stix_bundle


def _pick_free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LOOPBACK_HOST, 0))
        return int(sock.getsockname()[1])


class TestDemo(unittest.TestCase):
    def test_run_demo_all_steps_and_evidence_chain(self) -> None:
        buf = io.StringIO()
        summary = run_demo(stream=buf)

        self.assertTrue(summary["ok"])
        self.assertEqual(summary["exit_code"], 0)
        self.assertFalse(summary["artifacts_retained"])

        by_name = {step["name"]: step for step in summary["steps"]}
        self.assertEqual(len(by_name), 5)
        self.assertTrue(by_name["benign_passthrough"]["passed"])
        self.assertEqual(by_name["benign_passthrough"]["status"], 200)

        self.assertTrue(by_name["sqli_probe"]["passed"])
        self.assertEqual(by_name["sqli_probe"]["status"], 429)

        self.assertTrue(by_name["traversal_probe"]["passed"])
        self.assertEqual(by_name["traversal_probe"]["status"], 429)

        self.assertTrue(by_name["canary_decoy"]["passed"])
        self.assertEqual(by_name["canary_decoy"]["status"], 200)
        self.assertTrue(by_name["canary_decoy"]["incident_stream"])

        self.assertTrue(by_name["blocked_followup"]["passed"])
        self.assertEqual(by_name["blocked_followup"]["status"], 403)

        chain = summary["chain_integrity"]
        self.assertTrue(chain["intact"])
        self.assertEqual(chain["verified_records"], 4)
        self.assertIsNone(chain["broken_at_index"])

        stix = summary["stix"]
        self.assertTrue(stix["valid"])
        self.assertEqual(stix["errors"], [])
        self.assertGreaterEqual(stix["object_count"], 2)
        self.assertEqual(stix["indicator_count"], 1)

        self.assertEqual(summary["virtual_patch_count"], 2)
        self.assertEqual(summary["stats"]["blocked_ips"], 1)
        self.assertEqual(summary["stats"]["reportable_events"], 4)

        # Temp directory must be cleaned up when out_dir is not provided.
        self.assertFalse(Path(summary["out_dir"]).exists())

        # Human walkthrough output must be readable and strictly ASCII.
        output = buf.getvalue()
        self.assertIn("Root Justice -- Local Offline Showcase", output)
        self.assertIn("Result: OK", output)
        output.encode("ascii")

    def test_run_demo_retains_artifacts_with_out_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "demo_artifacts"
            summary = run_demo(out_dir=str(out_dir), stream=io.StringIO())

            self.assertTrue(summary["ok"])
            self.assertTrue(summary["artifacts_retained"])
            self.assertTrue(out_dir.is_dir())

            ledger_path = out_dir / "evidence_ledger.jsonl"
            stix_path = out_dir / "stix_bundle.json"
            dashboard_path = out_dir / "dashboard.html"

            self.assertTrue(ledger_path.is_file())
            self.assertTrue(stix_path.is_file())
            self.assertTrue(dashboard_path.is_file())

            chain = EvidenceStore(str(ledger_path)).verify_chain()
            self.assertTrue(chain["intact"])
            self.assertEqual(chain["verified_records"], 4)

            bundle = json.loads(stix_path.read_text(encoding="utf-8"))
            validation = validate_stix_bundle(bundle)
            self.assertTrue(validation["valid"])

            html = dashboard_path.read_text(encoding="utf-8")
            self.assertIn("Root Justice", html)
            self.assertIn("ENFORCING", html)
            self.assertIn("INTACT", html)

    def test_run_demo_json_output(self) -> None:
        buf = io.StringIO()
        summary = run_demo(as_json=True, stream=buf)
        parsed = json.loads(buf.getvalue())

        self.assertTrue(summary["ok"])
        self.assertEqual(parsed["ok"], True)
        self.assertEqual(parsed["exit_code"], 0)
        self.assertEqual(len(parsed["steps"]), 5)
        self.assertTrue(parsed["chain_integrity"]["intact"])
        self.assertTrue(parsed["stix"]["valid"])

    def test_format_demo_report_cp1252_safe(self) -> None:
        summary = run_demo(stream=io.StringIO())
        report = format_demo_report(summary)
        # Must encode cleanly on Windows cp1252 and plain ASCII terminals.
        report.encode("cp1252", errors="strict")
        report.encode("ascii", errors="strict")

    def test_run_demo_keep_alive_serves_dashboard_and_shuts_down_cleanly(self) -> None:
        stop_event = threading.Event()
        observed: dict = {}

        def _check_live_routes(summary: dict) -> None:
            port = int(summary["port"])
            try:
                conn = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=5.0)
                try:
                    conn.request("GET", "/dashboard")
                    dash_resp = conn.getresponse()
                    observed["dashboard_status"] = dash_resp.status
                    observed["dashboard_body"] = dash_resp.read().decode("utf-8", errors="replace")
                finally:
                    conn.close()

                conn = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=5.0)
                try:
                    conn.request("GET", "/healthz")
                    health_resp = conn.getresponse()
                    observed["health_status"] = health_resp.status
                    observed["health_json"] = json.loads(health_resp.read().decode("utf-8"))
                finally:
                    conn.close()
            finally:
                stop_event.set()

        buf = io.StringIO()
        summary = run_demo(
            keep_alive=True,
            stream=buf,
            stop_event=stop_event,
            on_ready=_check_live_routes,
        )

        self.assertTrue(summary["ok"])
        self.assertEqual(observed.get("dashboard_status"), 200)
        self.assertIn("Root Justice", observed.get("dashboard_body", ""))
        self.assertIn("INTACT", observed.get("dashboard_body", ""))
        self.assertEqual(observed.get("health_status"), 200)
        self.assertEqual(observed.get("health_json", {}).get("status"), "ok")
        self.assertIn("Keeping demo shield alive", buf.getvalue())

        # After shutdown, temp directory is cleaned up and shield port is closed.
        self.assertFalse(Path(summary["out_dir"]).exists())
        with self.assertRaises(OSError):
            with socket.create_connection((LOOPBACK_HOST, int(summary["port"])), timeout=1.0):
                pass

    def test_run_demo_explicit_port(self) -> None:
        port = _pick_free_loopback_port()
        summary = run_demo(port=port, stream=io.StringIO())
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["port"], port)
        self.assertEqual(summary["shield_url"], f"http://{LOOPBACK_HOST}:{port}")

    def test_cli_dispatch_in_process(self) -> None:
        buf = io.StringIO()
        with mock.patch.object(sys, "argv", ["root-justice", "demo", "--json"]):
            with contextlib.redirect_stdout(buf):
                cli.main()
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertTrue(parsed["chain_integrity"]["intact"])

    def test_cli_subprocess_demo_and_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "artex_antidote.cli", "demo"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("Result: OK", proc.stdout)
        self.assertIn("[PASS]", proc.stdout)

        proc_json = subprocess.run(
            [sys.executable, "-m", "artex_antidote.cli", "demo", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, msg=proc_json.stderr)
        payload = json.loads(proc_json.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["chain_integrity"]["verified_records"], 4)


if __name__ == "__main__":
    unittest.main()
