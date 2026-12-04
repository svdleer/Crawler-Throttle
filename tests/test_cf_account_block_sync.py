"""Tests for cf_account_block_sync.py with a fake Cloudflare API. Run: python3 -m unittest discover -s tests"""
import ipaddress
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import cf_account_block_sync as s  # noqa: E402
import crawler_control  # noqa: E402

CFG = {"CF_ZONE_ID": "z1", "CF_RULESET_ID": "rs1", "CF_PERMANENT_BLOCK_RULE_ID": "r1",
       "CF_ACCOUNT_ID": "acct123456", "CF_ACCOUNT_BLOCK_SYNC": "apply"}


class FakeApi:
    def __init__(self, source_ips, existing=(), enabled=True, other_rules=()):
        self.cc = crawler_control
        self.expr = "(ip.src in {" + " ".join(source_ips) + "})"
        self.enabled = enabled
        self.rules = {}
        self.next_id = 1
        for value in existing:
            self._add(value, s.NOTE)
        for value in other_rules:
            self._add(value, "manual block")
        self.calls = []

    def _add(self, value, note):
        target = "ip6" if ":" in value and "/" not in value else ("ip_range" if "/" in value else "ip")
        rid = f"id{self.next_id}"; self.next_id += 1
        self.rules[rid] = {"id": rid, "notes": note, "configuration": {"target": target, "value": value}}

    def call(self, path, method="GET", body=None):
        self.calls.append((method, path.split("?")[0]))
        if path.startswith("/zones/z1/rulesets/rs1"):
            return {"result": {"rules": [{"id": "r1", "enabled": self.enabled, "expression": self.expr}]}}
        if method == "GET" and "/access_rules/rules" in path:
            hits = [r for r in self.rules.values() if s.NOTE.lower() in r["notes"].lower()]
            return {"result": hits, "result_info": {"total_pages": 1}}
        if method == "POST":
            self._add(body["configuration"]["value"], body["notes"])
            return {"result": {}}
        if method == "DELETE":
            del self.rules[path.rsplit("/", 1)[1]]
            return {"result": {}}
        raise AssertionError(path)

    def mirrored(self):
        return {r["configuration"]["value"] for r in self.rules.values() if r["notes"] == s.NOTE}


TRUSTED = [ipaddress.ip_network("185.231.19.0/24")]


class SyncTests(unittest.TestCase):
    def test_adds_missing_and_removes_stale_only_own(self):
        api = FakeApi(["1.1.1.1", "2.2.2.2", "2001:db8::5"], existing=["2.2.2.2", "9.9.9.9"], other_rules=["9.9.9.9", "8.8.8.8"])
        r = s.sync(CFG, False, api=api, trusted=TRUSTED, exclude=lambda e: None)
        self.assertEqual((r["added"], r["removed"]), (2, 1))
        self.assertEqual(api.mirrored(), {"1.1.1.1", "2.2.2.2", "2001:db8::5"})
        others = {x["configuration"]["value"] for x in api.rules.values() if x["notes"] != s.NOTE}
        self.assertEqual(others, {"9.9.9.9", "8.8.8.8"})   # manual rules untouched
        self.assertTrue(any(x["configuration"]["target"] == "ip6" for x in api.rules.values()))

    def test_trusted_and_placeholder_skipped(self):
        api = FakeApi(["185.231.19.3", "192.0.2.1", "3.3.3.3"])
        r = s.sync(CFG, False, api=api, trusted=TRUSTED, exclude=lambda e: None)
        self.assertEqual(api.mirrored(), {"3.3.3.3"})
        self.assertTrue(any("Plesk-trusted" in x for x in r["skipped"]))

    def test_dry_run_changes_nothing(self):
        api = FakeApi(["1.1.1.1"], existing=["9.9.9.9"])
        r = s.sync(CFG, True, api=api, trusted=TRUSTED, exclude=lambda e: None)
        self.assertEqual((r["to_add"], r["to_remove"]), (1, 1))
        self.assertEqual(api.mirrored(), {"9.9.9.9"})
        self.assertFalse(any(m in ("POST", "DELETE") for m, _ in api.calls))

    def test_off_does_no_api_calls(self):
        self.assertEqual(s.sync({**CFG, "CF_ACCOUNT_BLOCK_SYNC": "off"}, False, api=object(), trusted=[]), {"mode": "off"})

    def test_remove_cap(self):
        api = FakeApi([], existing=[f"10.0.0.{i}" for i in range(80)])
        r = s.sync({**CFG, "CF_ACCOUNT_BLOCK_MAX_REMOVE": "50"}, False, api=api, trusted=[], exclude=lambda e: None)
        self.assertEqual((r["removed"], r["deferred"]), (50, 30))

    def test_source_read_failure_removes_nothing(self):
        api = FakeApi(["1.1.1.1"], existing=["9.9.9.9"])
        api.call = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("API down"))
        with self.assertRaises(RuntimeError):
            s.sync(CFG, False, api=api, trusted=[], exclude=lambda e: None)

    def test_exclusions_are_skipped_and_removed(self):
        api = FakeApi(["104.28.30.74", "5.102.169.100", "4.4.4.4"], existing=["104.28.30.74"])
        exclude = lambda e: ("shared egress network" if e.startswith("104.28.") else
                             "residential owner/ASN" if e.startswith("5.102.") else None)
        r = s.sync(CFG, False, api=api, trusted=[], exclude=exclude)
        self.assertEqual(api.mirrored(), {"4.4.4.4"})       # previously mirrored WARP IP removed
        self.assertEqual((r["added"], r["removed"], r["skipped_count"]), (1, 1, 2))

    def test_default_filter_skips_warp(self):
        reason = s.residential_filter({})
        self.assertEqual(reason("104.28.30.74"), "shared egress network")
        self.assertIsNone(reason("4.4.4.4"))

    def test_ipv6_notation_does_not_flap(self):
        """Cloudflare returns IPv6 in expanded form; a second run must change nothing."""
        api = FakeApi(["2001:db8::5", "1.1.1.1"])
        s.sync(CFG, False, api=api, trusted=[], exclude=lambda e: None)
        for rule in api.rules.values():          # simulate Cloudflare's stored notation
            if rule["configuration"]["target"] == "ip6":
                rule["configuration"]["value"] = "2001:0db8:0000:0000:0000:0000:0000:0005"
        r = s.sync(CFG, False, api=api, trusted=[], exclude=lambda e: None)
        self.assertEqual((r["to_add"], r["to_remove"]), (0, 0))

    def test_targets(self):
        self.assertEqual(s.target_for("1.2.3.4"), ("ip", "1.2.3.4"))
        self.assertEqual(s.target_for("1.2.3.0/24"), ("ip_range", "1.2.3.0/24"))
        self.assertIsNone(s.target_for("212.58.112.0/20"))
        self.assertEqual(s.target_for("2001:db8::/48"), ("ip_range", "2001:db8::/48"))
        self.assertIsNone(s.target_for("not-an-ip"))


if __name__ == "__main__":
    unittest.main()
