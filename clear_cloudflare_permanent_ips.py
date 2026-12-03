#!/usr/bin/env python3
"""Clear managed permanent IP entries while retaining country/ASN rule clauses."""
from __future__ import annotations

import sys
from pathlib import Path

from crawler_control import cf_request, load_env, managed_permanent_expression


def write_config(path: Path, values: dict[str, str]) -> None:
    lines = path.read_text().splitlines()
    seen, output = set(), []
    for line in lines:
        key = line.split("=", 1)[0]
        if key in values:
            output.append(key + "=" + values[key])
            seen.add(key)
        else:
            output.append(line)
    output.extend(key + "=" + value for key, value in values.items() if key not in seen)
    path.write_text("\n".join(output) + "\n")


def main() -> None:
    config_path = Path(sys.argv[1])
    config = load_env(config_path)
    zone = config["CF_ZONE_ID"]
    rulesets = cf_request(config, f"/zones/{zone}/rulesets")
    custom = [item for item in rulesets if item.get("phase") == "http_request_firewall_custom"]
    for ruleset in custom:
        detail = cf_request(config, f"/zones/{zone}/rulesets/{ruleset['id']}")
        for rule in detail.get("rules", []):
            if rule.get("description") != "Crawler permanent block":
                continue
            old = rule.get("expression", "")
            new = managed_permanent_expression(set(), old)
            cf_request(config, f"/zones/{zone}/rulesets/{ruleset['id']}/rules/{rule['id']}", "PATCH", {
                "action": "block",
                "description": "Crawler permanent block",
                "enabled": True,
                "expression": new,
            })
            write_config(config_path, {"CF_RULESET_ID": ruleset["id"], "CF_PERMANENT_BLOCK_RULE_ID": rule["id"]})
            print(f"cleared rule={rule['id']} ruleset={ruleset['id']}")
            print(new)
            return
    raise RuntimeError("Crawler permanent block rule not found")


if __name__ == "__main__":
    main()
