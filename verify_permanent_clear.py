#!/usr/bin/env python3
"""Report automatic permanent crawler-ban state and managed Cloudflare rule."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from crawler_control import cf_request, load_env

BASE = Path("/opt/scripts/crawler-guard")


def main() -> None:
    config = load_env(Path(sys.argv[1]))
    state = json.loads((BASE / "state/control-state.json").read_text())
    records = state.get("records", {})
    result = {
        "records": len(records),
        "permanent": sum(bool(record.get("permanent")) for record in records.values()),
        "temporary": sum(bool(record.get("until")) for record in records.values()),
    }
    keys = ("CF_ZONE_ID", "CF_RULESET_ID", "CF_PERMANENT_BLOCK_RULE_ID", "CF_API_TOKEN_FILE")
    if all(config.get(key) for key in keys):
        base = f"/zones/{config['CF_ZONE_ID']}/rulesets/{config['CF_RULESET_ID']}"
        rules = cf_request(config, base).get("rules", [])
        rule = next((item for item in rules if item.get("id") == config["CF_PERMANENT_BLOCK_RULE_ID"]), None)
        result["cloudflare_expression"] = rule.get("expression") if rule else "rule_not_found"
    else:
        result["cloudflare_expression"] = "config_not_complete"
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
