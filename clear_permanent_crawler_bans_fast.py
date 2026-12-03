#!/usr/bin/env python3
"""Fast clear of automatic permanent crawler bans; preserve temporary/manual entries."""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from crawler_control import cf_expression, cf_request, load_env, write_json

BASE = Path("/opt/scripts/crawler-guard")
STATE = BASE / "state"


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def purge(path: Path, removed: set[str]) -> None:
    data = read_json(path, {})
    changed = False
    for key in ("local_candidates", "subnet_candidates", "pattern_alerts", "block_candidates", "slow_candidates"):
        if isinstance(data.get(key), list):
            before = len(data[key])
            data[key] = [item for item in data[key] if item.get("ip") not in removed and item.get("subnet") not in removed]
            changed = changed or len(data[key]) != before
    if changed:
        write_json(path, data)


def clear_managed_cloudflare(config: dict) -> bool:
    keys = ("CF_ZONE_ID", "CF_RULESET_ID", "CF_PERMANENT_BLOCK_RULE_ID", "CF_API_TOKEN_FILE")
    if not all(config.get(key) for key in keys):
        return False
    base = f"/zones/{config['CF_ZONE_ID']}/rulesets/{config['CF_RULESET_ID']}"
    rules = cf_request(config, base).get("rules", [])
    rule = next((item for item in rules if item.get("id") == config["CF_PERMANENT_BLOCK_RULE_ID"]), None)
    if not rule:
        return False
    cf_request(config, base + "/rules/" + rule["id"], "PATCH", {
        "action": "block",
        "description": "Crawler permanent block",
        "enabled": True,
        "expression": cf_expression(set()),
    })
    return True


def main() -> None:
    config_path = Path(sys.argv[1])
    config = load_env(config_path)
    state_path = STATE / "control-state.json"
    state = read_json(state_path, {"records": {}, "events": []})
    records = state.setdefault("records", {})
    removed = {ip for ip, record in records.items() if record.get("permanent")}
    for ip in removed:
        records.pop(ip, None)
    state.setdefault("events", []).append({
        "at": datetime.now(timezone.utc).isoformat(),
        "type": "permanent_bans_cleared",
        "count": len(removed),
        "reason": "operator_requested",
    })
    write_json(state_path, state)

    for name in ("latest.json", "slow-candidates.json"):
        purge(STATE / name, removed)
    monitor_path = STATE / "light-monitor-state.json"
    monitor = read_json(monitor_path, {})
    if isinstance(monitor.get("ips"), dict):
        for ip in removed:
            monitor["ips"].pop(ip, None)
        write_json(monitor_path, monitor)

    cloudflare_cleared = False
    if config.get("POLICY_MODE", config.get("MODE", "dry-run")).lower() == "apply":
        cloudflare_cleared = clear_managed_cloudflare(config)

    pressure = subprocess.run([str(BASE / "pressure_429.py"), str(config_path)], capture_output=True, text=True, timeout=60)
    print(json.dumps({
        "permanent_records_cleared": len(removed),
        "cloudflare_cleared": cloudflare_cleared,
        "pressure_sync_ok": pressure.returncode == 0,
        "temporary_records_remaining": sum(bool(record.get("until")) for record in records.values()),
        "manual_hard_block_list_preserved": True,
    }))


if __name__ == "__main__":
    main()
