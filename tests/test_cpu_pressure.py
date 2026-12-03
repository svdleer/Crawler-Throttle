"""Unit tests for the CPU pressure (PSI) rules. Run: python3 -m unittest discover -s tests"""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import betterbot_rate  # noqa: E402
import cpu_pressure  # noqa: E402
import pressure_429  # noqa: E402


def psi_file(avg10: float, avg60: float = 0.0) -> str:
    handle = tempfile.NamedTemporaryFile("w", delete=False, suffix=".psi")
    handle.write(f"some avg10={avg10:.2f} avg60={avg60:.2f} avg300=1.00 total=123\n"
                 "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
    handle.close()
    return handle.name


def fake_pressure(avg10: float):
    path = psi_file(avg10)
    return lambda: cpu_pressure.cpu_pressure(path)


class CpuPressureTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(cpu_pressure.cpu_pressure(psi_file(42.5, 30.0))["avg10"], 42.5)

    def test_missing_file_is_none(self):
        self.assertIsNone(cpu_pressure.cpu_pressure("/nonexistent/psi"))

    def test_threshold_disabled_and_invalid(self):
        self.assertEqual(cpu_pressure.psi_threshold({}, "X"), 0.0)
        self.assertEqual(cpu_pressure.psi_threshold({"X": "40"}, "X"), 40.0)
        self.assertEqual(cpu_pressure.psi_threshold({"X": "abc"}, "X"), 0.0)
        self.assertEqual(cpu_pressure.psi_threshold({"X": "150"}, "X"), 0.0)

    def test_at_or_above(self):
        psi = {"avg10": 40.0}
        self.assertTrue(cpu_pressure.at_or_above(psi, "avg10", 40))
        self.assertFalse(cpu_pressure.at_or_above(psi, "avg10", 0))
        self.assertFalse(cpu_pressure.at_or_above(None, "avg10", 40))


class Pressure429Tests(unittest.TestCase):
    cfg = {"PRESSURE_PSI_AVG10": "40", "PRESSURE_PSI_HOLD_SECONDS": "120"}

    def test_psi_triggers_and_holds(self):
        with mock.patch.object(pressure_429, "cpu_pressure", fake_pressure(55)):
            high, m = pressure_429.psi_state(self.cfg, {}, 1000.0)
        self.assertTrue(high)
        self.assertEqual(m["psi_high_until"], 1120.0)
        with mock.patch.object(pressure_429, "cpu_pressure", fake_pressure(5)):
            still, _ = pressure_429.psi_state(self.cfg, m, 1100.0)
            after, m2 = pressure_429.psi_state(self.cfg, m, 1121.0)
        self.assertTrue(still)
        self.assertFalse(after)
        self.assertIsNone(m2["psi_high_until"])

    def test_disabled_without_key(self):
        with mock.patch.object(pressure_429, "cpu_pressure", fake_pressure(99)):
            high, _ = pressure_429.psi_state({}, {}, 1000.0)
        self.assertFalse(high)

    def test_psi_alone_needs_saturated_pool(self):
        cfg = {"PRESSURE_LOAD": "10", "PRESSURE_POOL_MIN": "12"}
        busy = "php-fpm: pool digisteden.nl\n" * 15
        with mock.patch.object(pressure_429, "service_status", return_value=(15, 0, busy)):
            p, m = pressure_429.compute_pressure(cfg, load=4.0, psi_high=True)
        self.assertTrue(p)
        self.assertEqual(m["trigger"], "psi")
        with mock.patch.object(pressure_429, "service_status", return_value=(5, 3, "php-fpm: pool digisteden.nl\n" * 5)):
            p, m = pressure_429.compute_pressure(cfg, load=4.0, psi_high=True)
        self.assertFalse(p)
        self.assertIsNone(m["trigger"])

    def test_load_only_unchanged(self):
        cfg = {"PRESSURE_LOAD": "10", "PRESSURE_POOL_MIN": "12"}
        busy = "php-fpm: pool digisteden.nl\n" * 15
        with mock.patch.object(pressure_429, "service_status", return_value=(15, 0, busy)):
            self.assertTrue(pressure_429.compute_pressure(cfg, load=12.0)[0])
            self.assertFalse(pressure_429.compute_pressure(cfg, load=8.0)[0])


class BetterbotTests(unittest.TestCase):
    def test_psi_only_tightens(self):
        cfg = {}
        self.assertEqual(betterbot_rate.rate_band(2.0, cfg), "low")
        self.assertEqual(betterbot_rate.rate_band(2.0, cfg, psi_high=True), "high")
        self.assertEqual(betterbot_rate.rate_band(20.0, cfg, psi_high=False), "high")
        self.assertEqual(betterbot_rate.rate_band(8.0, cfg), "normal")

    def test_psi_state_hold(self):
        cfg = {"BETTER_BOT_RATE_HIGH_PSI_AVG10": "50", "BETTER_BOT_RATE_PSI_HOLD_SECONDS": "120"}
        with mock.patch.object(betterbot_rate, "cpu_pressure", fake_pressure(60)):
            high, m = betterbot_rate.psi_state(cfg, {}, 0.0)
        with mock.patch.object(betterbot_rate, "cpu_pressure", fake_pressure(10)):
            held, _ = betterbot_rate.psi_state(cfg, m, 60.0)
            done, _ = betterbot_rate.psi_state(cfg, m, 121.0)
        self.assertEqual((high, held, done), (True, True, False))


if __name__ == "__main__":
    unittest.main()
