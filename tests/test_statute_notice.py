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
import sys
import unittest
from unittest.mock import patch

from artex_antidote import cli, server


class _FakeHTTPD:
    """Stand-in for ThreadingHTTPServer that does not bind a socket."""

    def __init__(self, addr, handler):
        pass

    def serve_forever(self):
        return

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
        for module in (cli, server):
            for name, fake in (
                ("ShieldEngine", _FakeEngine),
                ("ThreadingHTTPServer", _FakeHTTPD),
            ):
                patcher = patch.object(module, name, fake)
                patcher.start()
                self.addCleanup(patcher.stop)

    def _serve(self, **kwargs):
        # Exercise argument wiring without starting a thread or installing
        # process-wide signal handlers that would outlive this test.
        with (
            patch.object(server, "threading") as threading,
            patch.object(server, "signal"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            threading.Event.return_value.wait.return_value = True
            server.serve(port=0, **kwargs)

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
        self._serve()
        self.assertIs(_FakeEngine.calls[0]["statute_notice"], False)

    def test_serve_function_forwards_statute_notice(self):
        self._serve(statute_notice=True)
        self.assertIs(_FakeEngine.calls[0]["statute_notice"], True)


if __name__ == "__main__":
    unittest.main()
