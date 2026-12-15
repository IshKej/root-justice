"""Offline tests for the opt-in ``--statute-notice`` flag (issue #12).

Verifies the CLI parsing and wiring from ``root-justice serve`` through
``_run_serve`` into ``ShieldEngine``, and from ``server.serve()`` into the
engine, without ever binding a socket: ``ThreadingHTTPServer`` is faked in
both modules. Default behavior (no statute text unless explicitly enabled)
is covered by the banner tests in ``tests/test_server_hardening_fixes.py``.
"""

from __future__ import annotations

import contextlib
import io
import signal
import sys
import unittest

from artex_antidote import cli, server


class _FakeHTTPD:
    """Stand-in for ThreadingHTTPServer: records the address, never blocks.

    serve_forever raises SIGINT, which is the shutdown path both callers
    handle: ``_run_serve`` catches the resulting KeyboardInterrupt on the main
    thread, and ``server.serve``'s own SIGINT handler sets its stop event.
    """

    instances = []

    def __init__(self, addr, handler):
        self.addr = addr
        self.handler = handler
        _FakeHTTPD.instances.append(self)

    def serve_forever(self):
        signal.raise_signal(signal.SIGINT)

    def shutdown(self):
        pass

    def server_close(self):
        pass


class _FakeEngine:
    """Records the kwargs ShieldEngine was built with."""

    calls = []

    def __init__(self, **kwargs):
        _FakeEngine.calls.append(kwargs)


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    old = sys.argv
    sys.argv = ["root-justice"] + argv
    code = 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            cli.main()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    finally:
        sys.argv = old
    return out.getvalue(), err.getvalue(), code


class StatuteNoticeWiringTests(unittest.TestCase):
    def setUp(self):
        _FakeEngine.calls = []
        _FakeHTTPD.instances = []
        self._orig_cli_engine = cli.ShieldEngine
        self._orig_cli_httpd = cli.ThreadingHTTPServer
        self._orig_srv_engine = server.ShieldEngine
        self._orig_srv_httpd = server.ThreadingHTTPServer
        cli.ShieldEngine = _FakeEngine
        cli.ThreadingHTTPServer = _FakeHTTPD
        server.ShieldEngine = _FakeEngine
        server.ThreadingHTTPServer = _FakeHTTPD

    def tearDown(self):
        cli.ShieldEngine = self._orig_cli_engine
        cli.ThreadingHTTPServer = self._orig_cli_httpd
        server.ShieldEngine = self._orig_srv_engine
        server.ThreadingHTTPServer = self._orig_srv_httpd

    def test_flag_defaults_off(self):
        stdout, _, code = _run_cli(["serve", "--port", "0"])
        self.assertEqual(code, 0)
        self.assertEqual(len(_FakeEngine.calls), 1)
        self.assertIs(_FakeEngine.calls[0]["statute_notice"], False)
        self.assertIn("LOG-ONLY", stdout)

    def test_flag_enables_statute_notice(self):
        _, _, code = _run_cli(["serve", "--port", "0", "--statute-notice"])
        self.assertEqual(code, 0)
        self.assertEqual(len(_FakeEngine.calls), 1)
        self.assertIs(_FakeEngine.calls[0]["statute_notice"], True)

    def test_serve_function_defaults_off(self):
        with contextlib.redirect_stdout(io.StringIO()):
            server.serve(port=0)
        self.assertIs(_FakeEngine.calls[0]["statute_notice"], False)

    def test_serve_function_forwards_statute_notice(self):
        with contextlib.redirect_stdout(io.StringIO()):
            server.serve(port=0, statute_notice=True)
        self.assertIs(_FakeEngine.calls[0]["statute_notice"], True)


if __name__ == "__main__":
    unittest.main()
