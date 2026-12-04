"""Tests for scraper_stats.py and the dashboard block. Run: python3 -m unittest discover -s tests"""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import render_status  # noqa: E402
import scraper_stats  # noqa: E402


def log_line(day, hhmm, kind, ip, host):
    ctx = json.dumps({"ip": ip, "host": host, "path": "nieuws/1/x"})
    return f"[{day} {hhmm}:00] production.INFO: {kind} {ctx}\n"


class LinesSinceTests(unittest.TestCase):
    def test_only_today_across_block_boundaries(self):
        tmp = Path(tempfile.mkdtemp()) / "scraper-challenge.log"
        with tmp.open("w") as fh:
            for i in range(30000):
                fh.write(log_line("2026-12-03", "10:00", "would_challenge", f"1.1.1.{i % 200}", "www.dordrecht.net"))
            for i in range(5000):
                fh.write(log_line("2026-12-04", "11:00", "challenge_shown", f"2.2.2.{i % 50}", "www.ambacht.net"))
        lines = list(scraper_stats.lines_since(tmp, "2026-12-04", block=4096))
        self.assertEqual(len(lines), 5000)
        self.assertTrue(all(l.startswith(b"[2026-12-04") for l in lines))

    def test_counts(self):
        tmp = Path(tempfile.mkdtemp()) / "scraper-challenge.log"
        tmp.write_text(
            log_line("2026-12-03", "23:59", "challenge_shown", "9.9.9.9", "www.dordrecht.net")
            + log_line("2026-12-04", "08:00", "challenge_shown", "1.1.1.1", "www.dordrecht.net")
            + log_line("2026-12-04", "08:01", "challenge_shown", "1.1.1.1", "www.dordrecht.net")
            + log_line("2026-12-04", "08:02", "challenge_passed", "1.1.1.1", "www.dordrecht.net")
            + log_line("2026-12-04", "09:00", "would_challenge", "3.3.3.3", "www.s-gravendeel.net")
            + "garbage line\n")
        c = scraper_stats.challenge_counts(tmp, "2026-12-04")
        self.assertEqual((c["shown"], c["shown_ips"], c["passed"], c["not_challenged"]), (2, 1, 1, 1))
        self.assertEqual(c["last_shown"], "08:01")
        hosts = {r["host"]: r for r in c["by_host"]}
        self.assertEqual(hosts["dordrecht.net"]["shown"], 2)
        self.assertEqual(hosts["s-gravendeel.net"]["not_challenged"], 1)


class SummaryTests(unittest.TestCase):
    def test_none_without_detector_output(self):
        self.assertIsNone(scraper_stats.scraper_summary({"SCRAPER_CANDIDATES_FILE": "/nonexistent.json"}))

    def test_switch_off(self):
        self.assertIsNone(scraper_stats.scraper_summary({"SCRAPER_DASHBOARD": "off"}))

    def test_detector_and_app(self):
        d = Path(tempfile.mkdtemp())
        cand = d / "c.json"
        cand.write_text(json.dumps({"generated_at": "2026-12-04T16:00:00+00:00", "window_minutes": 60, "min_req": 30,
                                    "min_distinct": 30, "candidate_count": 1, "candidate_requests": 600,
                                    "candidates": [{"ip": "62.45.114.40", "requests": 600, "distinct_content": 600, "ua": "Chrome/152"}]}))
        app = d / "app"; (app / "storage/logs").mkdir(parents=True)
        (app / ".env").write_text("APP_KEY=secret\nSCRAPER_CHALLENGE_MODE=enforce\nSCRAPER_CHALLENGE_EXCLUDED_HOSTS=s-gravendeel.net\nTURNSTILE_SECRET_KEY=x\n")
        today = datetime.now().strftime("%Y-%m-%d")
        (app / "storage/logs/scraper-challenge.log").write_text(log_line(today, "10:00", "challenge_shown", "1.1.1.1", "www.dordrecht.net"))
        s = scraper_stats.scraper_summary({"SCRAPER_CANDIDATES_FILE": str(cand), "SCRAPER_APP_DIR": str(app)},
                                          now=datetime(2026, 12, 4, 16, 1, tzinfo=timezone.utc))
        self.assertEqual(s["detector"]["age_seconds"], 60)
        self.assertEqual(s["challenge"]["mode"], "enforce")
        self.assertEqual(s["challenge"]["excluded_hosts"], ["s-gravendeel.net"])
        self.assertEqual(s["challenge"]["today"]["shown"], 1)
        self.assertNotIn("secret", json.dumps(s))   # only the two allowed .env keys are read

        html = render_status.scraper_panel(s)
        for text in ("Scraper detection", "enforce", "s-gravendeel.net", "≥30 requests", "62.45.114.40", "dordrecht.net"):
            self.assertIn(text, html)


class PanelTests(unittest.TestCase):
    def test_hidden_without_data(self):
        self.assertEqual(render_status.scraper_panel(None), "")

    def test_error_and_escaping(self):
        html = render_status.scraper_panel({"error": "ValueError: <bad>"})
        self.assertIn("&lt;bad&gt;", html)

    def test_stale_warning(self):
        html = render_status.scraper_panel({"detector": {"age_seconds": 3600, "candidate_count": 0}, "challenge": None})
        self.assertIn("stale", html)


if __name__ == "__main__":
    unittest.main()
