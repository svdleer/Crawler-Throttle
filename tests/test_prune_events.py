"""Tests for prune_events.py. Run: python3 -m unittest discover -s tests"""
import gzip
import json
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import prune_events  # noqa: E402

NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)


def line(days_ago: float, n: int) -> str:
    return json.dumps({"at": (NOW - timedelta(days=days_ago)).isoformat(), "type": "t", "n": n}) + "\n"


class PruneTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.events = self.dir / "events.ndjson"
        self.archive = self.dir / "archive"

    def write(self, text):
        self.events.write_text(text)

    def test_splits_old_and_recent_and_keeps_junk(self):
        self.write(line(30, 1) + line(8, 2) + "not json\n" + json.dumps({"type": "no-at"}) + "\n" + line(6, 3) + line(0, 4))
        r = prune_events.prune(self.events, self.archive, 7, settle_seconds=0, now=NOW)
        self.assertEqual((r["archived"], r["kept"]), (2, 4))
        kept = self.events.read_text().splitlines()
        self.assertIn("not json", kept)
        self.assertEqual([json.loads(l)["n"] for l in kept if l.startswith('{"at"')], [3, 4])
        archived = gzip.open(next(self.archive.iterdir())).read().decode().splitlines()
        self.assertEqual([json.loads(l)["n"] for l in archived], [1, 2])

    def test_dry_run_changes_nothing(self):
        text = line(30, 1) + line(0, 2)
        self.write(text)
        r = prune_events.prune(self.events, self.archive, 7, dry_run=True, now=NOW)
        self.assertEqual(r["archived"], 1)
        self.assertEqual(self.events.read_text(), text)
        self.assertFalse(self.archive.exists())

    def test_nothing_old(self):
        self.write(line(1, 1))
        r = prune_events.prune(self.events, self.archive, 7, now=NOW)
        self.assertEqual(r["status"], "nothing-to-archive")

    def test_partial_last_line_is_not_lost(self):
        self.write(line(30, 1) + line(0, 2) + '{"at": "2026-12-03T11:00:00+00:00", "n": 3')
        prune_events.prune(self.events, self.archive, 7, settle_seconds=0, now=NOW)
        self.assertTrue(self.events.read_text().endswith('"n": 3'))

    def test_concurrent_appends_are_kept(self):
        """A writer appending throughout the prune (incl. during the rename) loses nothing."""
        self.write("".join(line(30, i) for i in range(20000)) + "".join(line(0, i) for i in range(1000)))
        stop = threading.Event()
        written = []

        def writer():
            n = 100000
            while not stop.is_set():
                with self.events.open("a") as fh:   # same pattern as crawler_control.py
                    fh.write(line(0, n))
                written.append(n)
                n += 1
                time.sleep(0.0005)

        t = threading.Thread(target=writer)
        t.start()
        try:
            prune_events.prune(self.events, self.archive, 7, settle_seconds=0.3, now=NOW)
        finally:
            time.sleep(0.05)
            stop.set()
            t.join()
        got = {json.loads(l)["n"] for l in self.events.read_text().splitlines() if json.loads(l)["n"] >= 100000}
        self.assertTrue(written)
        self.assertEqual(set(written) - got, set(), f"lost {len(set(written) - got)} of {len(written)} concurrent lines")


if __name__ == "__main__":
    unittest.main()
