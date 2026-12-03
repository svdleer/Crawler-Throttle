#!/usr/bin/env python3
"""Build a local control-plane dashboard summary without Cloudflare API calls."""
from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

LOCAL_TZ = ZoneInfo("Europe/Amsterdam")


def local_time(value: str) -> str:
    try:
        dt = datetime.fromisoformat(value)
        return dt.astimezone(LOCAL_TZ).strftime("%d %b %H:%M:%S")
    except (TypeError, ValueError):
        return value

ESCALATION = (
    {"level": 1, "duration": "5 minuten", "action": "Tijdelijke 429"},
    {"level": 2, "duration": "1 uur", "action": "Tijdelijke 429"},
    {"level": 3, "duration": "2 uur", "action": "Tijdelijke 429"},
    {"level": 4, "duration": "blijvend", "action": "Permanent block proposal"},
)


def short_local_time(value: str) -> str:
    """Compact local timestamp for expiry columns."""
    try:
        dt = datetime.fromisoformat(value)
        return dt.astimezone(LOCAL_TZ).strftime("%d %b %H:%M")
    except (TypeError, ValueError):
        return value


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def recent_slow_queries(config: dict[str, str], limit: int = 12) -> list[dict]:
    """Parse a compact, safe recent view of the MariaDB slow-query log."""
    candidates = [config.get("MYSQL_SLOW_LOG_FILE"), "/var/log/mysql/iris-slow.log", "/var/log/slow/mysql-slow.log"]
    log_path = next((Path(value) for value in candidates if value and Path(value).exists()), None)
    if log_path is None:
        return []
    try:
        with log_path.open("rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - 5 * 1024 * 1024))
            text = stream.read().decode("utf-8", errors="replace")
    except OSError:
        return []

    records = []
    for entry in text.split("# Time: ")[1:]:
        metrics = re.search(r"# Query_time:\s*([0-9.]+)\s+Lock_time:\s*([0-9.]+).*?Rows_examined:\s*(\d+)", entry)
        if metrics is None:
            continue
        user = re.search(r"# User@Host:\s*([^\[]+)", entry)
        database = re.search(r"(?:^|\n)use `?([^`;\n]+)`?;", entry)
        schema = re.search(r"# Thread_id:\s*\d+\s+Schema:\s*([^\s]+)", entry)
        lines = entry.splitlines()
        timestamp_index = next((index for index, line in enumerate(lines) if line.startswith("SET timestamp=")), None)
        if timestamp_index is None:
            continue
        query_parts = []
        for line in lines[timestamp_index + 1:]:
            if not line or line.startswith("#"):
                continue
            query_parts.append(line.strip())
            if sum(len(part) for part in query_parts) >= 1200:
                break
        query = " ".join(query_parts)
        if not query:
            continue
        query = "".join(character if character.isprintable() else " " for character in query)
        query = re.sub(r"\s+", " ", query)[:500]
        if query.count("�") >= 3 or (query.upper().startswith("UPDATE") and "\\x" in query):
            update = re.match(r"(UPDATE\s+`?[^\s`]+`?\s+SET\s+`?[^\s=`]+`?)", query, flags=re.IGNORECASE)
            query = (update.group(1) + " = [binary payload]") if update else "[binary SQL payload]"
        records.append({
            "query_time": f"{float(metrics.group(1)):.2f}s",
            "lock_time": f"{float(metrics.group(2)):.2f}s",
            "rows_examined": metrics.group(3),
            "user": (user.group(1).strip() if user else "—"),
            "database": (database.group(1).strip() if database else (schema.group(1).strip() if schema else "—")),
            "query": query,
            "_seconds": float(metrics.group(1)),
        })
    records.sort(key=lambda item: item["_seconds"], reverse=True)
    for record in records:
        record.pop("_seconds", None)
    return records[:limit]


def parse(value: str) -> datetime:
    return datetime.fromisoformat(value)


def view(record: dict, status: str) -> dict:
    domains = record.get("domains", [])
    domain = record.get("domain") or (domains[0] if domains else "—")
    return {
        "ip": record.get("ip", "—"),
        "domain": domain,
        "level": record.get("level", "—"),
        "until": short_local_time(record.get("until") or record.get("permanent_until") or "—"),
        "owner": record.get("owner", "unknown"),
        "asn": record.get("asn", "—"),
        "country": record.get("country", "—"),
        "network_class": record.get("network_class", "unknown"),
        "ip_tooltip": record.get("crawler_status", "Crawler list status not checked"),
        "reason": record.get("reason", "—"),
        "status": status,
    }


def transition_view(event: dict) -> dict:
    kind = event.get("type", "unknown")
    level = event.get("level", "—")
    if kind == "temporary_403":
        duration = event.get("duration_seconds", 0)
        description = f"Temporary Nginx 429 scheduled: level {level}, {duration // 60} minute(s)"
    elif kind == "temporary_expired":
        description = f"Temporary Nginx 429 expired after level {level}"
    elif kind == "permanent_block":
        duration = event.get("duration_seconds", 0)
        description = f"Permanent block started: maximum {duration // 3600} hour(s)"
    elif kind == "permanent_expired":
        description = "Permanent block expired and removed"
    elif kind == "temporary_removed":
        description = "Temporary block removed from local policy"
    elif kind == "whitelisted":
        description = "IP added to whitelist; crawler enforcement removed"
    elif kind == "unblocked":
        description = "Block deleted; IP may be detected again later"
    elif kind == "residential_ignored":
        description = "Residential traffic observed; no crawler enforcement"
    elif kind == "residential_unblocked":
        description = "Residential enforcement removed by consumer-network guard"
    elif kind == "internal_unblocked":
        description = "Internal/loopback enforcement removed"
    elif kind == "tooling_disabled":
        description = "Crawler tooling disabled; enforcement cleared"
    elif kind == "php_fpm_restart":
        load = event.get("load", "?")
        description = f"PHP-FPM 8.4 restart · load {load}"
    elif kind == "php_fpm_overload_sample":
        load = event.get("load", "?")
        samples = event.get("samples", "?")
        description = f"PHP-FPM overload sample · load {load} · sample {samples}/3"
    else:
        description = "Onbekende policy-transitie"
    return {"at": local_time(event.get("at", "—")), "ip": event.get("ip", "—"), "domain": event.get("domain", "—"), "level": level, "reason": event.get("reason", "—"), "description": description}


def main() -> None:
    if len(sys.argv) != 5:
        raise SystemExit("usage: build_dashboard_summary.py CONFIG POLICY_LAST CONTROL_STATE OUTPUT")
    _, config_path, policy_path, state_path, output_path = sys.argv
    config = {}
    for line in Path(config_path).read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key, value = line.split('=', 1); config[key.strip()] = value.strip()
    slow_queries = recent_slow_queries(config)
    policy = read_json(Path(policy_path), {})
    state = read_json(Path(state_path), {"records": {}, "events": []})
    # Read events from NDJSON file instead of state
    events_file = Path('/opt/scripts/crawler-guard/state/events.ndjson')
    events = []
    if events_file.exists():
        for line in events_file.read_text().splitlines():
            if line.strip():
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    current = datetime.now(timezone.utc)
    cutoff = current - timedelta(hours=24)
    mode = policy.get("mode", "dry-run")
    records = list(state.get("records", {}).values())
    active = [view(record, "Temporary Nginx 429 scheduled" if mode == "dry-run" else "Temporary Nginx 429 active") for record in records if record.get("until") and parse(record["until"]) > current]
    permanent = [view(record, "Permanent block proposal" if mode == "dry-run" else "Permanent block") for record in records if record.get("permanent")]
    nominations = [view(record, "Recidivism nomination") for record in records if not record.get("permanent")]
    # Filter events to last 24 hours and exclude non-policy events
    recent_events = []
    policy_event_types = {'temporary_403', 'temporary_expired', 'permanent_block', 'permanent_expired', 'temporary_removed', 'whitelisted', 'unblocked', 'residential_ignored', 'residential_unblocked', 'internal_unblocked', 'tooling_disabled'}
    for event in events:
        try:
            if parse(event.get("at", "")) >= cutoff and event.get("type") in policy_event_types:
                recent_events.append(event)
        except (TypeError, ValueError):
            continue
    recent = [transition_view(event) for event in recent_events[-50:]]
    light_state = read_json(Path('/opt/scripts/crawler-guard/state/light-monitor-state.json'), {'ips': {}})
    hour_cutoff = current.timestamp() - 3600
    def _full_url(ev):
        # ev is [ts, path] or [ts, path, host]; build full URL when host present
        host = ev[2] if len(ev) > 2 else ''
        path = ev[1]
        return ('https://' + host + path) if host and host != '-' else path
    url_counts = Counter(_full_url(ev) for events in light_state.get('ips', {}).values() for ev in events if ev and ev[0] >= hour_cutoff)
    top_urls_1h = [{'url': url, 'requests': count} for url, count in url_counts.most_common(10)]
    # Server load: read from most recent system_load_sample event
    load_1 = load_5 = load_15 = None
    cpu_count = os.cpu_count() or 1
    
    # Find the most recent load event
    for event in reversed(events):
        if event.get("type") == "system_load_sample":
            load_1 = event.get("load")
            load_5 = event.get("load_5")
            load_15 = event.get("load_15")
            if event.get("cpu_count"):
                cpu_count = event.get("cpu_count")
            break
    
    # Fallback to latest.json if no event found
    if load_1 is None:
        try:
            state_dir = Path(state_path).parent
            latest = json.loads((state_dir / 'latest.json').read_text())
            if 'load' in latest:
                load_1 = latest.get('load')
                load_5 = latest.get('load_5')
                load_15 = latest.get('load_15')
                if latest.get('cpu_count'):
                    cpu_count = latest.get('cpu_count')
        except Exception:
            pass
    
    # Last fallback to /proc/loadavg
    if load_1 is None:
        try:
            parts = Path('/proc/loadavg').read_text().split()
            load_1, load_5, load_15 = float(parts[0]), float(parts[1]), float(parts[2])
        except Exception:
            pass
    # Level based on absolute 1-minute load: <5 green, 5-10 amber/orange, >10 red.
    # Thresholds align with the PHP-FPM overload trigger (load 10).
    load_green_max = float(config.get("LOAD_GREEN_MAX", 5))
    load_amber_max = float(config.get("LOAD_AMBER_MAX", 10))
    if load_1 is None:
        load_level = "unknown"
        load_per_core = None
    else:
        load_per_core = load_1 / cpu_count
        load_level = "green" if load_1 < load_green_max else ("amber" if load_1 <= load_amber_max else "red")
    output = {
        "generated_at": current.isoformat(),
        "mode": mode,
        "load_1": load_1,
        "load_5": load_5,
        "load_15": load_15,
        "cpu_count": cpu_count,
        "load_per_core": round(load_per_core, 2) if load_per_core is not None else None,
        "load_level": load_level,
        "tooling_enabled": config.get("TOOLING_ENABLED", "on") == "on",
        "dry_run_enabled": config.get("MODE", "apply") == "dry-run" or config.get("POLICY_MODE", "apply") == "dry-run",
        "top_urls_1h": top_urls_1h,
        "slow_queries": slow_queries,
        "active_temp_blocks": active,
        "permanent_blocks": permanent,
        "recidive_nominations": nominations,
        "escalation": list(ESCALATION),
        "recent_transitions": recent,
        "transition_counts_24h": {
            "temporary_started": sum(event.get("type") == "temporary_403" for event in recent_events),
            "temporary_expired": sum(event.get("type") == "temporary_expired" for event in recent_events),
            "permanent_proposed": sum(event.get("type") == "permanent_block" for event in recent_events),
        },
    }
    Path(output_path).write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
