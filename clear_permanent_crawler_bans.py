#!/usr/bin/env python3
"""Clear automatic permanent crawler-guard bans while preserving temporary/manual protection."""
from __future__ import annotations

import argparse
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from crawler_control import cf_expression, cf_request, load_env, unban_fail2ban, write_json

BASE = Path("/opt/scripts/crawler-guard")
STATE = BASE / "state"


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def purge_candidates(path: Path, removed: set[str]) -> None:
    value = read_json(path, {})
    changed = False
    for key in ("local_candidates", "subnet_candidates", "pattern_alerts", "block_candidates", "slow_candidates"):
        if isinstance(value.get(key), list):
            before = len(value[key])
            value[key] = [item for item in value[key] if item.get("ip") not in removed and item.get("subnet") not in removed]
            changed = changed or len(value[key]) != before
    if changed:
        write_json(path, value)


def clear_cloudflare(config: dict) -> bool:
    keys = ("CF_ZONE_ID", "CF_RULESET_ID", "CF_PERMANENT_BLOCK_RULE_ID", "CF_API_TOKEN_FILE")
    if not all(config.get(key) for key in keys):
        return False
    base = f"/zones/{config['CF_ZONE_ID']}/rulesets/{config['CF_RULESET_ID']}"
    rules = cf_request(config, base).get("rules", [])
    rule = next((item for item in rules if item.get("id") == config["CF_PERMANENT_BLOCK_RULE_ID"]), None)
    if rule is None:
        return False
    cf_request(config, base + "/rules/" + rule["id"], "PATCH", {
        "action": "block",
        "description": "Crawler permanent block",
        "enabled": True,
        "expression": cf_expression(set()),
    })
    return True


def refresh_dashboard(config_path: Path) -> None:
    summary = STATE / "dashboard-summary.json"
    subprocess.run([str(BASE / "build_dashboard_summary.py"), str(config_path), str(STATE / "policy-last.json"), str(STATE / "control-state.json"), str(summary)], check=False, timeout=30)
    command = [str(BASE / "render_status.py"), str(STATE / "latest.json"), str(STATE / "status.html"), str(summary)]
    if "iris" in str(config_path).lower():
        command.append("iris")
    subprocess.run(command, check=False, timeout=30)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("config")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    config_path = Path(args.config)
    config = load_env(config_path)
    config["_CONFIG_PATH"] = str(config_path)
    state_path = STATE / "control-state.json"
    state = read_json(state_path, {"records": {}, "events": []})
    records = state.setdefault("records", {})
    removed = {ip: record for ip, record in records.items() if record.get("permanent")}

    result = {
        "permanent_records": len(removed),
        "ips": sorted(removed),
        "cloudflare_cleared": False,
        "fail2ban_unbanned": {},
        "pressure_sync_ok": None,
        "dry_run": args.dry_run,
    }
    if args.dry_run or not removed:
        print(json.dumps(result, indent=2))
        return

    for ip in removed:
        records.pop(ip, None)
        result["fail2ban_unbanned"][ip] = unban_fail2ban(ip)

    event = {"at": stamp(), "type": "permanent_bans_cleared", "count": len(removed), "reason": "operator_requested"}
    state.setdefault("events", []).append(event)
    write_json(state_path, state)
    for name in ("latest.json", "slow-candidates.json"):
        purge_candidates(STATE / name, set(removed))
    monitor_path = STATE / "light-monitor-state.json"
    monitor = read_json(monitor_path, {})
    if isinstance(monitor.get("ips"), dict):
        for ip in removed:
            monitor["ips"].pop(ip, None)
        write_json(monitor_path, monitor)

    mode = config.get("POLICY_MODE", config.get("MODE", "dry-run")).lower()
    if mode == "apply":
        result["cloudflare_cleared"] = clear_cloudflare(config)

    pressure = subprocess.run([str(BASE / "pressure_429.py"), str(config_path)], capture_output=True, text=True, timeout=45)
    result["pressure_sync_ok"] = pressure.returncode == 0
    refresh_dashboard(config_path)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
