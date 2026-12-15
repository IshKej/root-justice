"""Unit tests for origin attribution and the CrowdSec decisions export.

Covers ``TrustedProxies``, ``resolve_origin`` and ``ResolvedOrigin.to_dict``
from ``artex_antidote.origin``, plus ``export_crowdsec_decisions`` from
``artex_antidote.server``. Fully offline and deterministic: the export is
written under a temporary directory and no server is started.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from artex_antidote.origin import (
    CONFIDENCE_ASSERTED,
    CONFIDENCE_SOCKET,
    CONFIDENCE_TRUSTED,
    OriginHop,
    ResolvedOrigin,
    TrustedProxies,
    resolve_origin,
)
from artex_antidote.server import export_crowdsec_decisions


class _FakePatches:
    """Minimal stand-in for the patch registry export_crowdsec_decisions reads."""

    def __init__(self, blocked_ips):
        self._blocked_ips = dict(blocked_ips)

    def snapshot(self):
        return {"blocked_ips": dict(self._blocked_ips)}


class TrustedProxiesTests(unittest.TestCase):
    def test_plain_ip_membership(self):
        proxies = TrustedProxies(["10.0.0.1"])
        self.assertTrue(proxies.contains("10.0.0.1"))
        self.assertFalse(proxies.contains("10.0.0.2"))

    def test_cidr_membership(self):
        proxies = TrustedProxies(["10.0.0.0/24", "2001:db8::/32"])
        self.assertTrue(proxies.contains("10.0.0.99"))
        self.assertTrue(proxies.contains("2001:db8::1"))
        self.assertFalse(proxies.contains("10.0.1.1"))
        self.assertFalse(proxies.contains("2001:db9::1"))

    def test_invalid_entries_are_ignored(self):
        proxies = TrustedProxies(["not-an-ip", "", "  ", "10.0.0.0/24"])
        self.assertTrue(proxies.contains("10.0.0.7"))
        self.assertFalse(proxies.contains("192.0.2.1"))

    def test_invalid_query_ip_is_not_contained(self):
        proxies = TrustedProxies(["0.0.0.0/0"])
        self.assertFalse(proxies.contains("not-an-ip"))
        self.assertFalse(proxies.contains(""))

    def test_empty_allowlist_contains_nothing(self):
        self.assertFalse(TrustedProxies().contains("127.0.0.1"))


class ResolveOriginTests(unittest.TestCase):
    def test_invalid_socket_peer_is_asserted_only(self):
        result = resolve_origin("not-an-ip", {}, TrustedProxies(["10.0.0.1"]))
        self.assertEqual(result.attributed_ip, "not-an-ip")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_ASSERTED)
        self.assertFalse(result.is_reportable)
        self.assertEqual(len(result.chain), 1)
        self.assertEqual(result.chain[0].source, "socket")
        self.assertIn("not a valid address", result.notes[0])

    def test_direct_peer_without_forwarded_headers_is_the_origin(self):
        result = resolve_origin("203.0.113.9", {}, TrustedProxies(["10.0.0.1"]))
        self.assertEqual(result.attributed_ip, "203.0.113.9")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_SOCKET)
        self.assertTrue(result.is_reportable)
        self.assertEqual(len(result.chain), 1)
        self.assertEqual(result.notes, [])

    def test_untrusted_peer_makes_xff_a_lead_only(self):
        headers = {"x-forwarded-for": "198.51.100.7, 192.0.2.3"}
        result = resolve_origin("203.0.113.9", headers, TrustedProxies(["10.0.0.1"]))
        # The real TCP peer wins; the header values are spoofable leads.
        self.assertEqual(result.attributed_ip, "203.0.113.9")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_SOCKET)
        self.assertTrue(result.is_reportable)
        self.assertEqual(len(result.chain), 3)
        for hop in result.chain[1:]:
            self.assertEqual(hop.confidence, CONFIDENCE_ASSERTED)
        self.assertTrue(any("lead only" in n for n in result.notes))

    def test_malformed_xff_entries_are_skipped(self):
        headers = {"x-forwarded-for": "junk, 198.51.100.7"}
        result = resolve_origin("203.0.113.9", headers)
        self.assertEqual([h.ip for h in result.chain[1:]], ["198.51.100.7"])

    def test_trusted_proxy_without_xff_is_the_origin_itself(self):
        result = resolve_origin("10.0.0.1", {}, TrustedProxies(["10.0.0.1"]))
        self.assertEqual(result.attributed_ip, "10.0.0.1")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_TRUSTED)
        self.assertTrue(result.is_reportable)
        self.assertTrue(any("proxy itself" in n for n in result.notes))

    def test_trusted_proxy_attributes_the_client_it_reports(self):
        # Proxy 10.0.0.1 (the socket peer) saw the client directly and appended
        # its XFF hop: the client is attributed with trusted confidence.
        headers = {"x-forwarded-for": "198.51.100.7"}
        result = resolve_origin("10.0.0.1", headers, TrustedProxies(["10.0.0.1"]))
        self.assertEqual(result.attributed_ip, "198.51.100.7")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_TRUSTED)
        self.assertTrue(result.is_reportable)

    def test_multi_hop_chain_stops_at_first_untrusted_hop(self):
        # Chain: client -> proxy-b (192.0.2.2, untrusted) -> proxy-a (10.0.0.1,
        # trusted) -> us. XFF left-to-right: client, proxy-b. Walking from the
        # trusted peer inward, proxy-b is the origin the trusted segment vouches
        # for; the client further left is only an asserted lead.
        headers = {"x-forwarded-for": "198.51.100.7, 192.0.2.2"}
        result = resolve_origin("10.0.0.1", headers, TrustedProxies(["10.0.0.1"]))
        self.assertEqual(result.attributed_ip, "192.0.2.2")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_TRUSTED)
        self.assertTrue(result.is_reportable)
        client_hop = result.chain[-1]
        self.assertEqual(client_hop.ip, "198.51.100.7")
        self.assertEqual(client_hop.confidence, CONFIDENCE_ASSERTED)

    def test_two_trusted_proxies_attribute_the_client(self):
        # Chain: client -> proxy-b (10.0.0.2, trusted) -> proxy-a (10.0.0.1,
        # trusted) -> us. Both proxies are on the allowlist, so the client
        # reported through the trusted segment is attributable.
        headers = {"x-forwarded-for": "198.51.100.7, 10.0.0.2"}
        proxies = TrustedProxies(["10.0.0.1", "10.0.0.2"])
        result = resolve_origin("10.0.0.1", headers, proxies)
        self.assertEqual(result.attributed_ip, "198.51.100.7")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_TRUSTED)
        self.assertTrue(result.is_reportable)
        self.assertTrue(any(h.is_trusted_proxy for h in result.chain))

    def test_all_proxy_chain_attributes_leftmost_trusted_hop(self):
        # Every XFF hop is itself a trusted proxy; nothing claimed to be the
        # client, so the furthest trusted hop stands as the origin.
        headers = {"x-forwarded-for": "10.0.0.2, 10.0.0.3"}
        proxies = TrustedProxies(["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        result = resolve_origin("10.0.0.1", headers, proxies)
        self.assertEqual(result.attributed_ip, "10.0.0.2")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_TRUSTED)

    def test_case_insensitive_xff_header_name(self):
        headers = {"X-Forwarded-For": "198.51.100.7"}
        result = resolve_origin("10.0.0.1", headers, TrustedProxies(["10.0.0.1"]))
        self.assertEqual(result.attributed_ip, "198.51.100.7")

    def test_default_allowlist_trusts_nothing(self):
        result = resolve_origin("10.0.0.1", {"x-forwarded-for": "198.51.100.7"})
        self.assertEqual(result.attributed_ip, "10.0.0.1")
        self.assertEqual(result.attributed_confidence, CONFIDENCE_SOCKET)


class ResolvedOriginTests(unittest.TestCase):
    def test_asserted_only_attribution_is_not_reportable(self):
        resolved = ResolvedOrigin(
            attributed_ip="198.51.100.7",
            attributed_confidence=CONFIDENCE_ASSERTED,
            chain=[OriginHop("198.51.100.7", "x-forwarded-for", CONFIDENCE_ASSERTED)],
        )
        self.assertFalse(resolved.is_reportable)

    def test_to_dict_shape(self):
        resolved = ResolvedOrigin(
            attributed_ip="203.0.113.9",
            attributed_confidence=CONFIDENCE_SOCKET,
            chain=[OriginHop("203.0.113.9", "socket", CONFIDENCE_SOCKET, True)],
            notes=["example note"],
        )
        payload = resolved.to_dict()
        self.assertEqual(payload["attributed_ip"], "203.0.113.9")
        self.assertEqual(payload["attributed_confidence"], CONFIDENCE_SOCKET)
        self.assertTrue(payload["is_reportable"])
        self.assertEqual(payload["notes"], ["example note"])
        self.assertEqual(
            payload["chain"],
            [
                {
                    "ip": "203.0.113.9",
                    "source": "socket",
                    "confidence": CONFIDENCE_SOCKET,
                    "is_trusted_proxy": True,
                }
            ],
        )


class ExportCrowdsecDecisionsTests(unittest.TestCase):
    def test_empty_registry_writes_empty_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = export_crowdsec_decisions(_FakePatches({}), str(Path(tmp) / "d.json"))
            self.assertEqual(json.loads(Path(out).read_text(encoding="utf-8")), [])

    def test_writes_ban_decisions_for_blocked_ips(self):
        patches = _FakePatches({"203.0.113.9": "scanner: nuclei", "198.51.100.7": "ai-agent probe"})
        with tempfile.TemporaryDirectory() as tmp:
            out = export_crowdsec_decisions(patches, str(Path(tmp) / "d.json"))
            decisions = json.loads(Path(out).read_text(encoding="utf-8"))
        self.assertEqual(len(decisions), 2)
        by_ip = {d["value"]: d for d in decisions}
        self.assertEqual(by_ip["203.0.113.9"]["reason"], "scanner: nuclei")
        for decision in decisions:
            self.assertEqual(decision["scope"], "Ip")
            self.assertEqual(decision["type"], "ban")
            self.assertEqual(decision["duration"], "4h")
            self.assertEqual(decision["origin"], "root-justice")

    def test_custom_duration_is_honored(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = export_crowdsec_decisions(
                _FakePatches({"203.0.113.9": "r"}),
                str(Path(tmp) / "d.json"),
                duration="24h",
            )
            decisions = json.loads(Path(out).read_text(encoding="utf-8"))
        self.assertEqual(decisions[0]["duration"], "24h")

    def test_creates_missing_parent_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nested" / "deeper" / "decisions.json"
            out = export_crowdsec_decisions(_FakePatches({"203.0.113.9": "r"}), str(target))
            self.assertEqual(out, str(target))
            self.assertTrue(target.exists())


if __name__ == "__main__":
    unittest.main()
