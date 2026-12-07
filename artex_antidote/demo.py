"""One-command local offline showcase for Root Justice.

Starts a tiny local dummy upstream and a real Root Justice edge shield in
``--enforce`` mode on ``127.0.0.1``, fires a deterministic sequence of benign
and simulated automated-scanner requests strictly over loopback, verifies the
hash-chained evidence ledger and STIX 2.1 bundle, and prints a concise
walkthrough.

Strictly defensive, 100% offline, Python 3.10+ standard library only.
"""

from __future__ import annotations

import http.client
import json
import shutil
import signal
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

from .dashboard import build_stats, render_dashboard
from .decoy import CANARY_MARKER
from .reporter import build_stix_bundle, validate_stix_bundle
from .server import ShieldEngine, make_handler

LOOPBACK_HOST = "127.0.0.1"
DEMO_INCIDENT_TITLE = "Root Justice Local Demo Incident"

# Deterministic loopback scenario:
# 1) Benign user traffic -> forwarded to dummy upstream (200 JSON)
# 2) Exploit probes (SQLi + traversal) -> virtual-patched + 429 warning banner
# 3) Canary probe (/.env) -> synthetic ARTEX-CANARY decoy + IP containment
# 4) Follow-up probe (/wp-admin) -> blocked IP short-circuit (403 banner)
DEMO_SCENARIO: Tuple[Dict[str, str], ...] = (
    {
        "name": "benign_passthrough",
        "label": "Benign user request",
        "method": "GET",
        "path": "/",
        "user_agent": "Mozilla/5.0 (compatible; RootJusticeDemo/1.0)",
        "expected_outcome": "upstream_200",
    },
    {
        "name": "sqli_probe",
        "label": "Simulated SQLi probe",
        "method": "GET",
        "path": "/api/users?id=1&expr=sleep(5)",
        "user_agent": "sqlmap/1.7",
        "expected_outcome": "backoff_429",
    },
    {
        "name": "traversal_probe",
        "label": "Simulated path-traversal probe",
        "method": "GET",
        "path": "/api/files?path=../../etc/passwd",
        "user_agent": "nuclei/3.0",
        "expected_outcome": "backoff_429",
    },
    {
        "name": "canary_decoy",
        "label": "Canary honeypot probe (/.env)",
        "method": "GET",
        "path": "/.env",
        "user_agent": "nuclei/3.0",
        "expected_outcome": "decoy_200",
    },
    {
        "name": "blocked_followup",
        "label": "Follow-up probe from contained scanner",
        "method": "GET",
        "path": "/wp-admin",
        "user_agent": "nuclei/3.0",
        "expected_outcome": "block_403",
    },
)


def _make_upstream_handler() -> type[BaseHTTPRequestHandler]:
    """Build a minimal loopback-only dummy upstream returning 200 OK JSON."""

    class DemoUpstreamHandler(BaseHTTPRequestHandler):
        server_version = "RootJusticeDemoUpstream/1.0"

        def _handle(self) -> None:
            payload = json.dumps(
                {
                    "service": "demo-upstream",
                    "status": "ok",
                    "method": self.command,
                    "path": self.path,
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_GET = _handle
        do_POST = _handle
        do_HEAD = _handle

        def log_message(self, *args: Any) -> None:  # silence stderr request log
            return

    return DemoUpstreamHandler


def _start_server(
    host: str,
    port: int,
    handler_cls: type[BaseHTTPRequestHandler],
) -> Tuple[ThreadingHTTPServer, threading.Thread, int]:
    """Start a ThreadingHTTPServer on a daemon thread and return (server, thread, port)."""
    httpd = ThreadingHTTPServer((host, port), handler_cls)
    actual_port = int(httpd.server_address[1])
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    return httpd, thread, actual_port


def _stop_server(
    httpd: Optional[ThreadingHTTPServer],
    thread: Optional[threading.Thread],
) -> None:
    """Cleanly stop a ThreadingHTTPServer and join its serving thread."""
    if httpd is not None:
        try:
            httpd.shutdown()
        finally:
            httpd.server_close()
    if thread is not None and thread.is_alive():
        thread.join(timeout=5.0)


def _loopback_request(
    port: int,
    method: str,
    path: str,
    user_agent: str,
    timeout: float = 5.0,
) -> Tuple[int, Dict[str, str], bytes]:
    """Send a single HTTP request directly to 127.0.0.1:<port> (ignores proxies)."""
    conn = http.client.HTTPConnection(LOOPBACK_HOST, port, timeout=timeout)
    try:
        conn.request(
            method,
            path,
            headers={
                "Host": f"{LOOPBACK_HOST}:{port}",
                "User-Agent": user_agent,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        body = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), headers, body
    finally:
        conn.close()


def _classify_step(
    spec: Dict[str, str],
    status: int,
    headers: Dict[str, str],
    body: bytes,
) -> Dict[str, Any]:
    """Verify one scenario step against its expected defensive outcome."""
    text = body.decode("utf-8", errors="replace")
    expected = spec["expected_outcome"]
    passed = False
    action = "unknown"
    detail = ""

    if expected == "upstream_200":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = {}
        passed = status == 200 and parsed.get("service") == "demo-upstream"
        action = "ALLOWED (upstream)"
        detail = "forwarded to dummy upstream (200 JSON)"
    elif expected == "backoff_429":
        passed = status == 429 and "Automated or unauthorized activity" in text
        action = "VIRTUAL-PATCHED (429)"
        detail = "rate-limited with warning banner + path virtual-patched"
    elif expected == "decoy_200":
        has_canary = CANARY_MARKER in text
        has_stream = bool(headers.get("incident-stream"))
        passed = status == 200 and has_canary and has_stream
        action = "DECOY SERVED (200)"
        detail = f"served synthetic {CANARY_MARKER} loot + contained source IP"
    elif expected == "block_403":
        passed = status == 403 and "Automated or unauthorized activity" in text
        action = "BLOCKED (403)"
        detail = "blocked immediately by containment registry"

    return {
        "name": spec["name"],
        "label": spec["label"],
        "method": spec["method"],
        "path": spec["path"],
        "user_agent": spec["user_agent"],
        "status": status,
        "action": action,
        "detail": detail,
        "expected_outcome": expected,
        "passed": passed,
        "incident_stream": headers.get("incident-stream", ""),
    }


def format_demo_report(summary: Dict[str, Any]) -> str:
    """Format a pure-ASCII terminal walkthrough safe for cp1252 and UTF-8 consoles."""
    lines: List[str] = [
        "========================================================================",
        "Root Justice -- Local Offline Showcase (127.0.0.1 loopback only)",
        "========================================================================",
        f"Shield URL:   {summary['shield_url']} (mode: ENFORCE)",
        f"Upstream URL: {summary['upstream_url']} (local dummy JSON origin)",
        f"Dashboard:    {summary['dashboard_url']}",
        "",
        "Scenario Steps:",
    ]

    for idx, step in enumerate(summary["steps"], start=1):
        tag = "PASS" if step["passed"] else "FAIL"
        lines.append(
            f"  [{tag}] {idx}. {step['label']}: "
            f"{step['method']} {step['path']} (UA: {step['user_agent']})"
        )
        lines.append(
            f"         -> HTTP {step['status']} | {step['action']} -- {step['detail']}"
        )

    chain = summary["chain_integrity"]
    stix = summary["stix"]
    stats = summary["stats"]
    chain_status = "INTACT" if chain.get("intact") else "BROKEN"
    stix_status = "VALID" if stix.get("valid") else "INVALID"

    lines.extend(
        [
            "",
            "Evidence & STIX 2.1 Verification:",
            f"  - Hash-chained ledger: {chain_status} "
            f"({chain.get('verified_records', 0)} records verified)",
            f"  - Reportable records:  {stats.get('reportable_events', 0)} "
            f"| Blocked IPs: {stats.get('blocked_ips', 0)} "
            f"| Virtual patches: {summary.get('virtual_patch_count', 0)}",
            f"  - STIX 2.1 bundle:     {stix_status} "
            f"({stix.get('object_count', 0)} objects, "
            f"{stix.get('indicator_count', 0)} indicator(s))",
        ]
    )

    if summary.get("artifacts_retained"):
        lines.append(f"  - Artifacts written:   {summary['out_dir']}")
    else:
        lines.append("  - Temp directory:      cleaned up automatically on exit")

    lines.append(
        f"  - Elapsed time:        {summary.get('elapsed_ms', 0)} ms"
    )
    lines.append(
        "========================================================================"
    )
    overall = "OK (all checks passed)" if summary.get("ok") else "FAILED"
    lines.append(f"Result: {overall}")
    return "\n".join(lines)


def _wait_until_stopped(stop_event: threading.Event) -> None:
    """Wait until stop_event is set or SIGINT/SIGTERM is received."""
    prev_handlers: Dict[int, Any] = {}

    def _request_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is None:
            continue
        try:
            prev_handlers[sig] = signal.getsignal(sig)
            signal.signal(sig, _request_stop)
        except (ValueError, OSError, RuntimeError):
            pass

    try:
        while not stop_event.wait(timeout=0.25):
            pass
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        for sig, prev in prev_handlers.items():
            try:
                signal.signal(sig, prev)
            except (ValueError, OSError, RuntimeError):
                pass


def run_demo(
    *,
    port: int = 0,
    out_dir: Optional[str] = None,
    keep_alive: bool = False,
    as_json: bool = False,
    stream: Optional[TextIO] = None,
    stop_event: Optional[threading.Event] = None,
    on_ready: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Run the offline loopback Root Justice showcase and return a summary dict.

    Parameters
    ----------
    port:
        Local port on ``127.0.0.1`` for the shield server (``0`` picks an
        ephemeral free port).
    out_dir:
        Optional directory to retain the demo evidence ledger, STIX 2.1 bundle,
        and dashboard HTML. When omitted, a temporary directory is created and
        deleted on exit.
    keep_alive:
        When ``True``, keep the shield (and ``/dashboard``) running until
        Ctrl-C (or ``stop_event`` is set).
    as_json:
        When ``True``, emit structured JSON to ``stream`` instead of the human
        walkthrough.
    stream:
        Output stream for terminal output (defaults to ``sys.stdout``).
    stop_event:
        Optional :class:`threading.Event` used to terminate ``keep_alive``
        cleanly in tests or embedded callers.
    on_ready:
        Optional callback invoked with the summary dict right before entering
        the ``keep_alive`` wait loop (useful for tests verifying live routes).
    """
    out_stream = stream if stream is not None else sys.stdout
    t0 = time.monotonic()

    retain_dir = bool(out_dir)
    if retain_dir:
        work_path = Path(out_dir).resolve()
        work_path.mkdir(parents=True, exist_ok=True)
    else:
        work_path = Path(tempfile.mkdtemp(prefix="root-justice-demo-"))

    evidence_path = work_path / "evidence_ledger.jsonl"

    upstream_httpd: Optional[ThreadingHTTPServer] = None
    upstream_thread: Optional[threading.Thread] = None
    shield_httpd: Optional[ThreadingHTTPServer] = None
    shield_thread: Optional[threading.Thread] = None

    try:
        upstream_httpd, upstream_thread, upstream_port = _start_server(
            LOOPBACK_HOST, 0, _make_upstream_handler()
        )
        upstream_url = f"http://{LOOPBACK_HOST}:{upstream_port}"

        engine = ShieldEngine(
            evidence_path=str(evidence_path),
            enforce=True,
            upstream=upstream_url,
            decoy_enabled=True,
            tarpit_enabled=True,
            tarpit_delay=0.0,
            tarpit_max_duration=0.1,
        )
        shield_httpd, shield_thread, shield_port = _start_server(
            LOOPBACK_HOST, int(port), make_handler(engine)
        )
        shield_url = f"http://{LOOPBACK_HOST}:{shield_port}"
        dashboard_url = f"{shield_url}/dashboard"
        health_url = f"{shield_url}/healthz"

        steps: List[Dict[str, Any]] = []
        for spec in DEMO_SCENARIO:
            status, headers, body = _loopback_request(
                shield_port,
                spec["method"],
                spec["path"],
                spec["user_agent"],
            )
            steps.append(_classify_step(spec, status, headers, body))

        # Verify chain integrity, STIX 2.1 bundle, and live dashboard stats.
        chain = engine.store.verify_chain()
        reportable = engine.store.reportable_records()
        stix_bundle = build_stix_bundle(reportable, DEMO_INCIDENT_TITLE)
        stix_validation = validate_stix_bundle(stix_bundle)
        stats = build_stats(engine.store, engine.shield, enforce=True)
        patch_snapshot = engine.patches.snapshot()

        if retain_dir:
            (work_path / "stix_bundle.json").write_text(
                json.dumps(stix_bundle, indent=2), encoding="utf-8"
            )
            (work_path / "dashboard.html").write_text(
                render_dashboard(stats), encoding="utf-8"
            )

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        all_steps_passed = all(s["passed"] for s in steps)
        chain_ok = bool(chain.get("intact")) and int(chain.get("verified_records", 0)) >= 4
        stix_ok = bool(stix_validation.get("valid")) and len(stix_bundle.get("objects", [])) >= 2
        ok = all_steps_passed and chain_ok and stix_ok

        summary: Dict[str, Any] = {
            "ok": ok,
            "exit_code": 0 if ok else 1,
            "shield_url": shield_url,
            "upstream_url": upstream_url,
            "dashboard_url": dashboard_url,
            "health_url": health_url,
            "port": shield_port,
            "out_dir": str(work_path),
            "evidence_path": str(evidence_path),
            "artifacts_retained": retain_dir,
            "keep_alive": keep_alive,
            "elapsed_ms": elapsed_ms,
            "steps": steps,
            "chain_integrity": chain,
            "stats": stats,
            "virtual_patch_count": len(patch_snapshot.get("patched_paths", {})),
            "stix": {
                "valid": bool(stix_validation.get("valid")),
                "errors": list(stix_validation.get("errors", [])),
                "object_count": len(stix_bundle.get("objects", [])),
                "indicator_count": sum(
                    1 for obj in stix_bundle.get("objects", []) if obj.get("type") == "indicator"
                ),
            },
        }

        if as_json:
            print(json.dumps(summary, indent=2), file=out_stream)
        else:
            print(format_demo_report(summary), file=out_stream)
            if keep_alive:
                print(
                    f"\nKeeping demo shield alive on {dashboard_url} "
                    f"(health: {health_url}). Press Ctrl-C to stop.",
                    file=out_stream,
                    flush=True,
                )

        if keep_alive:
            if on_ready is not None:
                on_ready(summary)
            _wait_until_stopped(stop_event if stop_event is not None else threading.Event())

        return summary
    finally:
        _stop_server(shield_httpd, shield_thread)
        _stop_server(upstream_httpd, upstream_thread)
        if not retain_dir:
            shutil.rmtree(work_path, ignore_errors=True)
