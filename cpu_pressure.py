"""Linux CPU pressure (PSI) helpers shared by the crawler-guard controllers.

/proc/pressure/cpu "some avg10" is the percentage of the last 10 seconds in which
at least one runnable task had to wait for a CPU. It reacts within seconds,
where the 1-minute load average needs about a minute to follow a spike.

Every threshold read here is optional: a missing key, an empty value or 0
disables the PSI rule, so hosts without these keys keep their old behaviour.
"""
from __future__ import annotations

import sys
from pathlib import Path


def cpu_pressure(path: str = "/proc/pressure/cpu") -> dict[str, float] | None:
    """Return {"avg10", "avg60", "avg300"} in percent, or None when PSI is unavailable."""
    try:
        for line in Path(path).read_text().splitlines():
            if line.startswith("some "):
                fields = dict(item.split("=", 1) for item in line.split()[1:])
                return {key: float(fields[key]) for key in ("avg10", "avg60", "avg300")}
    except (OSError, KeyError, ValueError):
        return None
    return None


def psi_threshold(config: dict[str, str], key: str) -> float:
    """Threshold in percent from config; 0 means the rule is disabled.

    An invalid value disables the rule with a warning instead of raising: the
    callers also do other work (pressure_429 syncs the firewall ipsets) that a
    typo in one optional key must not stop.
    """
    raw = config.get(key, "0") or "0"
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not 0 <= value <= 100:
        print(f"cpu_pressure: ignoring {key}={raw!r} (expected 0-100); rule disabled", file=sys.stderr)
        return 0.0
    return value


def at_or_above(psi: dict[str, float] | None, window: str, threshold: float) -> bool:
    """True when the PSI rule is enabled, PSI is readable and psi[window] >= threshold."""
    return threshold > 0 and psi is not None and psi.get(window) is not None and psi[window] >= threshold
