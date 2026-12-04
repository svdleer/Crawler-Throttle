#!/usr/bin/env python3
"""Mirror the crawler-guard permanent block list to every zone of the Cloudflare account.

Source: the "Crawler permanent block" custom rule that crawler_control.py maintains in
CF_ZONE_ID (CF_RULESET_ID / CF_PERMANENT_BLOCK_RULE_ID). Free-plan zones allow only 5
custom rules and the other zones have none left, so the mirror uses account-level IP
Access Rules (mode "block"): one rule per IP, applied to all zones in the account.

Only access rules whose notes equal NOTE are created, changed or deleted; any other
access rule (ASN blocks, manual entries) is never touched.

Config (crawler-guard.env):
  CF_ACCOUNT_BLOCK_SYNC=off|dry-run|apply   default off
  CF_ACCOUNT_ID=<id>                         optional; default: the account that owns CF_ZONE_ID
  CF_ACCOUNT_BLOCK_MAX_ADD=200               per run
  CF_ACCOUNT_BLOCK_MAX_REMOVE=50             per run
Usage: cf_account_block_sync.py CONFIG [--dry-run]
"""
from __future__ import annotations

import ipaddress
import json
import sys
import time
import urllib.parse
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))

NOTE = "crawler-guard permanent block (mirrored to all zones)"
STATE = BASE / "state/cf-account-block.json"


def env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


class Api:
    """Thin Cloudflare client on top of crawler_control's fixed-IP transport."""

    def __init__(self, config: dict[str, str]):
        import crawler_control as cc
        self.cc = cc
        self.config = config
        self.token = Path(config["CF_API_TOKEN_FILE"]).read_text().strip()
        self.ips = [x.strip() for x in config.get("CF_API_IPS", cc.CF_API_IPS_DEFAULT).split(",") if x.strip()]
        self.timeout = int(config.get("CF_API_TIMEOUT", "20"))

    def call(self, path: str, method: str = "GET", body=None) -> dict:
        last = None
        for attempt in range(3):
            try:
                payload = self.cc._cf_open(self.ips[attempt % len(self.ips)], path, method, body, self.token, self.timeout)
            except Exception as error:  # network / TLS: next fixed IP
                last = error
                time.sleep(1 + attempt)
                continue
            if not payload.get("success", False):
                raise RuntimeError(f"{method} {path.split('?')[0]}: {payload.get('errors')}")
            return payload
        raise RuntimeError(f"{method} {path.split('?')[0]}: network error {last}")


def normalise(value: str) -> str:
    """Canonical text form, so '2001:0db8:0:0::1', '2001:db8::1' and '2001:db8::1/128'
    compare equal. Cloudflare may store IPv6 in a different notation than we send."""
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return value
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def target_for(entry: str) -> tuple[str, str] | None:
    """Cloudflare access-rule target for an IP or CIDR, or None if not expressible."""
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None
    if net.num_addresses == 1:
        return ("ip" if net.version == 4 else "ip6"), str(net.network_address)
    allowed = {4: (16, 24), 6: (32, 48, 64)}[net.version]
    return ("ip_range", str(net)) if net.prefixlen in allowed else None


DEFAULT_SHARED_EGRESS = "104.28.0.0/16"   # Cloudflare WARP: one IP is shared by many unrelated users


def residential_filter(config: dict[str, str]):
    """Return reason(entry) -> str|None. Same residential exclusions as the guard's
    firewall hard-block (pressure_429.py), plus shared-egress networks that must not
    be blocked on every site at once. Missing state files simply mean no exclusion."""
    import crawler_control as cc
    from ip_lookup import is_verified_residential
    ranges = cc.load_networks(config.get("RESIDENTIAL_NETWORKS_FILE"))
    patterns = cc.load_owner_patterns(config.get("RESIDENTIAL_OWNER_PATTERNS_FILE"))
    asns = cc.load_residential_asns(config.get("RESIDENTIAL_ASN_LIST"))
    shared = []
    for raw in config.get("CF_ACCOUNT_BLOCK_EXCLUDE_CIDRS", DEFAULT_SHARED_EGRESS).split(","):
        try:
            shared.append(ipaddress.ip_network(raw.strip(), strict=False))
        except ValueError:
            pass
    owners = cc.read_json(BASE / "state/owner-cache.json", {})
    intel = cc.read_json(BASE / "state/ip-intelligence-cache.json", {})

    def reason(entry: str):
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return None
        if any(net.version == s.version and net.subnet_of(s) for s in shared):
            return "shared egress network"
        if ranges and cc.in_networks(str(net.network_address), ranges):
            return "residential/carrier range"
        owner = owners.get(entry, {})
        if cc.is_residential_owner(owner.get("owner"), patterns) or cc.is_residential_asn(owner.get("asn"), asns):
            return "residential owner/ASN"
        if is_verified_residential(intel.get(entry, {})):
            return "verified residential"
        return None
    return reason


def desired_entries(api: Api, config: dict[str, str], trusted, exclude=None) -> tuple[dict[str, tuple[str, str]], list[str]]:
    zone, ruleset, rule_id = config["CF_ZONE_ID"], config["CF_RULESET_ID"], config["CF_PERMANENT_BLOCK_RULE_ID"]
    rules = api.call(f"/zones/{zone}/rulesets/{ruleset}")["result"]["rules"]
    rule = next((r for r in rules if r.get("id") == rule_id), None)
    if rule is None:
        raise RuntimeError(f"permanent block rule {rule_id} not found in zone {zone}")
    wanted, skipped = {}, []
    if not rule.get("enabled", True):
        return wanted, ["source rule disabled: mirror emptied"]
    for entry in api.cc.cf_ips(rule.get("expression", "")):
        if entry in ("192.0.2.1",):          # placeholder used when the list is cleared
            continue
        target = target_for(entry)
        if target is None:
            skipped.append(f"{entry}: not expressible as access rule")
            continue
        if trusted and api.cc.overlaps_plesk_trust(entry, trusted):
            skipped.append(f"{entry}: overlaps Plesk-trusted network")
            continue
        why = exclude(entry) if exclude else None
        if why:
            skipped.append(f"{entry}: {why}")
            continue
        wanted[normalise(target[1])] = target
    return wanted, skipped


def existing_rules(api: Api, account: str) -> dict[str, dict]:
    found, page = {}, 1
    while True:
        query = urllib.parse.urlencode({"notes": NOTE, "per_page": 1000, "page": page})
        payload = api.call(f"/accounts/{account}/firewall/access_rules/rules?{query}")
        for rule in payload.get("result") or []:
            if rule.get("notes") == NOTE:
                found[normalise(rule["configuration"]["value"])] = rule
        info = payload.get("result_info") or {}
        if page >= int(info.get("total_pages") or 1):
            return found
        page += 1


def account_id(api: Api, config: dict[str, str]) -> str:
    if config.get("CF_ACCOUNT_ID"):
        return config["CF_ACCOUNT_ID"]
    zone = api.call(f"/zones/{config['CF_ZONE_ID']}")["result"]
    return zone["account"]["id"]


def sync(config: dict[str, str], dry_run: bool, api: Api | None = None, trusted=None, exclude=None) -> dict:
    mode = "dry-run" if dry_run else config.get("CF_ACCOUNT_BLOCK_SYNC", "off").lower()
    if mode not in ("dry-run", "apply"):
        return {"mode": "off"}
    api = api or Api(config)
    if trusted is None:
        from plesk_trust import include_path, read_include
        trusted = read_include(include_path(config))
    if exclude is None:
        exclude = residential_filter(config)
    account = account_id(api, config)
    wanted, skipped = desired_entries(api, config, trusted, exclude)
    have = existing_rules(api, account)
    to_add = sorted(set(wanted) - set(have))
    to_remove = sorted(set(have) - set(wanted))
    max_add = int(config.get("CF_ACCOUNT_BLOCK_MAX_ADD", "200"))
    max_remove = int(config.get("CF_ACCOUNT_BLOCK_MAX_REMOVE", "50"))
    result = {"mode": mode, "account": account[:6] + "…", "source_entries": len(wanted), "mirrored_before": len(have),
              "to_add": len(to_add), "to_remove": len(to_remove), "skipped": skipped[:20],
              "skipped_count": len(skipped), "added": 0, "removed": 0, "errors": []}
    if mode == "dry-run":
        result["sample_add"], result["sample_remove"] = to_add[:10], to_remove[:10]
        return result
    for value in to_add[:max_add]:
        target, _ = wanted[value]
        try:
            api.call(f"/accounts/{account}/firewall/access_rules/rules", "POST",
                     {"mode": "block", "configuration": {"target": target, "value": value}, "notes": NOTE})
            result["added"] += 1
        except RuntimeError as error:
            if "already exists" in str(error).lower() or "10009" in str(error):
                continue      # an equal rule without our note exists: leave it alone
            result["errors"].append(str(error)[:200])
    for value in to_remove[:max_remove]:
        try:
            api.call(f"/accounts/{account}/firewall/access_rules/rules/{have[value]['id']}", "DELETE")
            result["removed"] += 1
        except RuntimeError as error:
            result["errors"].append(str(error)[:200])
    result["deferred"] = max(0, len(to_add) - max_add) + max(0, len(to_remove) - max_remove)
    return result


def main(argv: list[str]) -> int:
    if not argv:
        raise SystemExit("usage: cf_account_block_sync.py CONFIG [--dry-run]")
    config = env(Path(argv[0]))
    dry_run = "--dry-run" in argv
    started = time.time()
    try:
        result = sync(config, dry_run)
    except Exception as error:   # never break the slow path; nothing removed on errors
        result = {"mode": config.get("CF_ACCOUNT_BLOCK_SYNC", "off"), "error": f"{type(error).__name__}: {error}"}
    result["at"] = started
    result["seconds"] = round(time.time() - started, 2)
    if result.get("mode") != "off" and not dry_run:
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps(result, indent=2) + "\n")
    if dry_run or result.get("added") or result.get("removed") or result.get("error") or result.get("errors"):
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
