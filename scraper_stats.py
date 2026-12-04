"""Scraper detector + Turnstile challenge figures for the dashboard.

Returns None when the scraper detector is not installed on this host (no
candidates file), so the dashboard simply hides the block (e.g. Iris).

Config keys (crawler-guard.env, all optional):
  SCRAPER_DASHBOARD=off                 hide the block even when the detector runs
  SCRAPER_CANDIDATES_FILE=<path>        detector output (default state/scraper-candidates.json)
  SCRAPER_APP_DIR=<laravel root>        enables today's challenge counts from
                                        <root>/storage/logs/scraper-challenge.log and reads
                                        SCRAPER_CHALLENGE_MODE / _EXCLUDED_HOSTS from <root>/.env
Only those two non-secret .env keys are read; nothing else from the app.
"""
from __future__ import annotations

import collections
import json
import re
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_CANDIDATES = Path("/opt/scripts/crawler-guard/state/scraper-candidates.json")
LOG_LINE = re.compile(rb"^\[(\d{4}-\d\d-\d\d) (\d\d:\d\d):\d\d\] \S+\.\w+: (\w+) (\{.*\})\s*$")
APP_ENV_KEYS = ("SCRAPER_CHALLENGE_MODE", "SCRAPER_CHALLENGE_EXCLUDED_HOSTS")
MAX_TAIL_BYTES = 32 * 1024 * 1024   # never read more than this per refresh


def lines_since(path: Path, day: str, block: int = 262144):
    """Yield the log lines dated `day` or later, reading backwards from the end
    and stopping at the first full block that starts before `day`."""
    marker = ("[" + day).encode()
    with path.open("rb") as handle:
        handle.seek(0, 2)
        position = end = handle.tell()
        data = b""
        while position > 0 and end - position < MAX_TAIL_BYTES:
            step = min(block, position)
            position -= step
            handle.seek(position)
            data = handle.read(step) + data
            first_complete = data.find(b"\n") + 1 if position > 0 else 0
            head = data[first_complete:first_complete + 12]
            if head.startswith(b"[") and head[:11] < marker[:11]:
                break
    if position > 0:
        data = data[data.find(b"\n") + 1:]   # first line may be cut off mid-way
    for raw in data.splitlines():
        if raw.startswith(b"[") and raw[1:11] >= marker[1:11]:
            yield raw


def read_app_env(app_dir: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        for raw in (app_dir / ".env").read_text(errors="ignore").splitlines():
            key, _, value = raw.partition("=")
            if key.strip() in APP_ENV_KEYS:
                values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


def challenge_counts(log_path: Path, day: str) -> dict:
    kinds = collections.Counter()
    ips = collections.defaultdict(set)
    hosts = collections.defaultdict(collections.Counter)
    last_shown = None
    for raw in lines_since(log_path, day):
        m = LOG_LINE.match(raw)
        if not m or m.group(1).decode() != day:
            continue
        kind = m.group(3).decode()
        try:
            ctx = json.loads(m.group(4))
        except ValueError:
            ctx = {}
        host = re.sub(r"^www\.", "", str(ctx.get("host") or "?").lower())
        kinds[kind] += 1
        ips[kind].add(ctx.get("ip"))
        hosts[host][kind] += 1
        if kind == "challenge_shown":
            last_shown = m.group(2).decode()
    by_host = [{"host": h, "shown": c["challenge_shown"], "passed": c["challenge_passed"],
                "failed": c["challenge_failed_turnstile"], "not_challenged": c["would_challenge"]}
               for h, c in hosts.items()]
    by_host.sort(key=lambda r: -(r["shown"] + r["not_challenged"]))
    return {
        "shown": kinds["challenge_shown"], "shown_ips": len(ips["challenge_shown"]),
        "passed": kinds["challenge_passed"], "passed_ips": len(ips["challenge_passed"]),
        "failed": kinds["challenge_failed_turnstile"],
        "honeypot": kinds["honeypot_triggered"],
        "not_challenged": kinds["would_challenge"], "not_challenged_ips": len(ips["would_challenge"]),
        "last_shown": last_shown, "by_host": by_host[:8],
    }


def scraper_summary(config: dict[str, str], now: datetime | None = None) -> dict | None:
    if config.get("SCRAPER_DASHBOARD", "on").lower() in {"off", "0", "false"}:
        return None
    candidates_path = Path(config.get("SCRAPER_CANDIDATES_FILE") or DEFAULT_CANDIDATES)
    if not candidates_path.exists():
        return None
    now = now or datetime.now(timezone.utc)
    try:
        report = json.loads(candidates_path.read_text())
    except (OSError, ValueError):
        report = {}
    generated = report.get("generated_at")
    try:
        age = int((now - datetime.fromisoformat(generated)).total_seconds()) if generated else None
    except ValueError:
        age = None
    summary = {
        "detector": {
            "generated_at": generated, "age_seconds": age,
            "window_minutes": report.get("window_minutes"),
            "min_req": report.get("min_req"), "min_distinct": report.get("min_distinct"),
            "candidate_count": report.get("candidate_count", 0),
            "candidate_requests": report.get("candidate_requests", 0),
            "top": [{"ip": c.get("ip"), "requests": c.get("requests"), "distinct": c.get("distinct_content"),
                     "ua": (c.get("ua") or "")[-40:]} for c in (report.get("candidates") or [])[:5]],
        },
        "challenge": None,
    }
    app_dir = config.get("SCRAPER_APP_DIR", "").strip()
    if app_dir:
        app = Path(app_dir)
        env = read_app_env(app)
        log_path = app / "storage/logs/scraper-challenge.log"
        local_day = datetime.now().strftime("%Y-%m-%d")   # Laravel logs in server-local time
        counts = challenge_counts(log_path, local_day) if log_path.exists() else None
        summary["challenge"] = {
            "mode": env.get("SCRAPER_CHALLENGE_MODE", "unknown"),
            "excluded_hosts": [h.strip() for h in env.get("SCRAPER_CHALLENGE_EXCLUDED_HOSTS", "").split(",") if h.strip()],
            "day": local_day, "today": counts,
        }
    return summary
