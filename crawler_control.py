#!/usr/bin/env python3
"""Low-load crawler enforcement control-plane.

The monitor supplies suspicious-IP nominations.  This controller keeps durable
local policy state, emits auditable transitions, and only contacts external
services when a separately invoked apply mode explicitly permits it.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import re
import secrets
import ipaddress
import json
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
from urllib.error import URLError
from urllib.request import Request, urlopen

from ip_lookup import lookup_public_ip, is_verified_ip_lookup, is_verified_residential, verified_usage_type
from plesk_trust import refresh as refresh_plesk_trust, overlaps as overlaps_plesk_trust

DURATIONS = (300, 3600, 7200)  # Escalation levels: 5 min / 1 hour / 2 hours, then permanent.
PERMANENT_MIN_SECONDS = 18 * 60 * 60
PERMANENT_MAX_SECONDS = 24 * 60 * 60
NIGHT_TZ = ZoneInfo("Europe/Amsterdam")


def night_window(config: dict[str, str]) -> tuple[int, int]:
    """Return local overnight release window hours; default 01:00–05:00."""
    start = int(config.get("PERMANENT_UNBAN_NIGHT_START", "1"))
    end = int(config.get("PERMANENT_UNBAN_NIGHT_END", "5"))
    if not (0 <= start < end <= 24):
        raise ValueError("PERMANENT_UNBAN_NIGHT_START/END must satisfy 0 <= start < end <= 24")
    return start, end


def night_release_slot(ip: str, not_before: datetime, config: dict[str, str]) -> datetime:
    """First deterministic local-night release slot at/after not_before.

    A SHA-256-derived offset spreads a batch of simultaneous permanent blocks
    across the night window, while being stable for a given IP across restarts.
    """
    start, end = night_window(config)
    local = not_before.astimezone(NIGHT_TZ)
    span_seconds = (end - start) * 3600
    offset = int.from_bytes(hashlib.sha256(ip.encode()).digest()[:8], "big") % span_seconds
    candidate = local.replace(hour=start, minute=0, second=0, microsecond=0) + timedelta(seconds=offset)
    if candidate < local:
        candidate += timedelta(days=1)
    return candidate.astimezone(timezone.utc)


def is_night_release_time(value: datetime, config: dict[str, str]) -> bool:
    start, end = night_window(config)
    hour = value.astimezone(NIGHT_TZ).hour
    return start <= hour < end


def load_env(path: Path) -> dict[str, str]:
    data = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            data[key.strip()] = value.strip()
    return data


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def configured_static_blocks(config: dict[str, str]) -> set[str]:
    """Return explicit CIDRs that must remain in the managed Cloudflare rule."""
    blocks: set[str] = set()
    for raw in config.get("CF_STATIC_BLOCK_CIDRS", "").split(","):
        value = raw.strip()
        if not value:
            continue
        try:
            blocks.add(str(ipaddress.ip_network(value, strict=False)))
        except ValueError as exc:
            raise ValueError(f"Invalid CF_STATIC_BLOCK_CIDRS entry: {value}") from exc
    return blocks


def normalise_host(host) -> str:
    """Normalise an exact vhost name without treating subdomains as matches."""
    value = str(host or "").strip().lower().rstrip(".")
    return re.sub(r":\d+$", "", value)


def excluded_hosts(config: dict[str, str]) -> set[str]:
    return {normalise_host(host) for host in config.get("EXCLUDED_HOSTS", "").split(",")
            if normalise_host(host)}


def record_domains(record: dict) -> set[str]:
    values = record.get("domains") or [record.get("domain")]
    if isinstance(values, str):
        values = [values]
    return {host for host in (normalise_host(value) for value in values)
            if host and host != "—"}


def exclusively_excluded(record: dict, hosts: set[str]) -> bool:
    """True only with explicit provenance entirely within excluded vhosts."""
    domains = record_domains(record)
    return bool(hosts and domains and domains <= hosts)


def write_json(path: Path, value) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def write_lines(path: Path, lines: list[str]) -> None:
    """Atomically write a root-managed line list."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text("\n".join(lines).rstrip() + "\n")
    temporary.replace(path)


def containing_cidr(target: str, entries: list[str]) -> str | None:
    """Return a containing CIDR entry; exact host entries are not a conflict."""
    address = ipaddress.ip_address(target)
    for entry in entries:
        if "/" not in entry:
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return entry
    return None


def current_fail2ban_jails() -> list[str]:
    result = subprocess.run(["fail2ban-client", "status"], capture_output=True, text=True)
    for line in result.stdout.splitlines():
        if "Jail list:" in line:
            return [name.strip() for name in line.split(":", 1)[1].split(",") if name.strip()]
    return []


def unban_fail2ban(ip: str) -> list[str]:
    """Remove exact host bans from all active fail2ban jails."""
    removed = []
    for jail in current_fail2ban_jails():
        status = subprocess.run(["fail2ban-client", "get", jail, "banip"], capture_output=True, text=True)
        if ip in status.stdout.split():
            result = subprocess.run(["fail2ban-client", "set", jail, "unbanip", ip], capture_output=True, text=True)
            if result.returncode == 0:
                removed.append(jail)
    return removed


def now() -> datetime:
    return datetime.now(timezone.utc)


def stamp(value: datetime) -> str:
    return value.isoformat()


def parse(value: str) -> datetime:
    return datetime.fromisoformat(value)


def subnet(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    prefix = 24 if address.version == 4 else 64
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


# Cloudflare API is behind anycast; these documented IPs are stable. We dial them
# directly (bypassing DNS) so the block sync never fails during a load spike when
# the local resolver is starved. TLS SNI + cert verification still use the real
# hostname, so this stays secure. Override/extend via CF_API_IPS (comma-separated).
CF_API_HOST = "api.cloudflare.com"
CF_API_IPS_DEFAULT = "104.19.192.29,104.19.192.174,104.19.192.175,104.19.192.176,104.19.192.177"


def _cf_open(ip: str, path: str, method: str, body, token: str, timeout: int):
    """One HTTPS request to the Cloudflare API dialed at a fixed IP, with correct
    SNI/Host/cert validation for CF_API_HOST.

    We create a TCP socket to the fixed IP, then wrap it in TLS with
    server_hostname=CF_API_HOST so SNI and certificate verification use the real
    hostname. DNS is never consulted.
    """
    import socket
    import ssl
    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, 443), timeout=timeout)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=CF_API_HOST)
        conn = http.client.HTTPSConnection(CF_API_HOST, 443, timeout=timeout)
        conn.sock = tls  # reuse our pre-established, correctly-SNI'd TLS socket
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        conn.request(method, "/client/v4" + path,
                     body=json.dumps(body).encode() if body else None, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode()
        conn.close()
        return json.loads(data)
    finally:
        try:
            raw.close()
        except Exception:
            pass


def cf_request(config: dict[str, str], path: str, method: str = "GET", body=None):
    token = Path(config["CF_API_TOKEN_FILE"]).read_text().strip()
    ips = [x.strip() for x in config.get("CF_API_IPS", CF_API_IPS_DEFAULT).split(",") if x.strip()]
    attempts = int(config.get("CF_RETRY_ATTEMPTS", "4"))
    base_delay = float(config.get("CF_RETRY_DELAY_SECONDS", "3"))
    timeout = int(config.get("CF_API_TIMEOUT", "20"))
    last_err = None
    for attempt in range(1, attempts + 1):
        # Rotate through the hardcoded IPs so one dead anycast node doesn't block us.
        ip = ips[(attempt - 1) % len(ips)]
        try:
            payload = _cf_open(ip, path, method, body, token, timeout)
            if not payload.get("success", True):
                raise RuntimeError(payload.get("errors"))
            return payload.get("result")
        except RuntimeError:
            raise  # genuine API error - do not retry
        except Exception as err:  # network/TLS/timeout - retry on next IP
            last_err = err
            if attempt < attempts:
                time.sleep(base_delay * attempt)  # 3s, 6s, 9s ...
    raise RuntimeError(f"Cloudflare request failed after {attempts} attempts (IPs {ips}): {last_err}")


def cf_ips(expression: str) -> set[str]:
    return set(expression.split("{", 1)[1].split("}", 1)[0].split()) if "{" in expression else set()


def clear_host(config: dict[str, str], ip: str, state_path: Path, owners_path: Path,
               latest_path: Path, slow_path: Path, events_path: Path,
               mode: str, add_whitelist: bool) -> dict:
    """Fully remove exact existing enforcement, optionally persist a whitelist.

    A host inside an active subnet block is rejected: treating it as cleared
    would be misleading because the firewall/Cloudflare CIDR rule still matches.
    """
    ip = str(ipaddress.ip_address(ip))
    plesk_trusted_networks, _plesk_include_changed = refresh_plesk_trust(config)
    plesk_trusted_values = {str(network) for network in plesk_trusted_networks}
    script_base = state_path.parent.parent
    whitelist = Path(config.get("DASHBOARD_WHITELIST_FILE", "/etc/crawler-guard/dashboard-whitelist.list"))
    trusted_files = [Path(x) for x in config.get("TRUSTED_LISTS", "").split(":") if x]
    if add_whitelist and whitelist not in trusted_files:
        raise ValueError("DASHBOARD_WHITELIST_FILE must be listed in TRUSTED_LISTS")

    state = read_json(state_path, {"records": {}, "events": []})
    records = state.setdefault("records", {})
    # Do not claim success for a host still covered by a CIDR policy record.
    conflict = containing_cidr(ip, list(records))
    if conflict:
        raise ValueError(f"{ip} is covered by subnet block {conflict}; remove that subnet block first")

    hard_block = Path("/etc/crawler-guard/hard-block.list")
    manual_entries = []
    if hard_block.exists():
        for raw in hard_block.read_text().splitlines():
            text = raw.strip()
            if text and not text.startswith("#"):
                manual_entries.append(text.split()[0])
    conflict = containing_cidr(ip, manual_entries)
    if conflict:
        raise ValueError(f"{ip} is covered by manual subnet block {conflict}; remove that subnet block first")

    # Persistent detector whitelist (the monitor will skip future requests).
    if add_whitelist:
        existing = whitelist.read_text().splitlines() if whitelist.exists() else []
        if ip not in [line.strip().split()[0] for line in existing if line.strip() and not line.lstrip().startswith("#")]:
            existing.append(ip)
            write_lines(whitelist, existing)
            whitelist.chmod(0o640)

    removed_record = records.pop(ip, None) is not None
    state["events"] = [event for event in state.get("events", []) if event.get("ip") != ip]
    event_type = "whitelisted" if add_whitelist else "unblocked"
    event_reason = "dashboard_whitelist" if add_whitelist else "dashboard_delete"
    event = {"at": stamp(now()), "type": event_type, "ip": ip,
             "reason": event_reason}
    state["events"].append(event)
    write_json(state_path, state)

    # Purge stale detector observations/candidates so the fast path cannot
    # re-add this address before the next trusted-list-aware log pass.
    latest = read_json(latest_path, {})
    for key in ("local_candidates", "subnet_candidates", "pattern_alerts", "block_candidates"):
        if isinstance(latest.get(key), list):
            latest[key] = [item for item in latest[key] if item.get("ip") != ip and item.get("subnet") != ip]
    write_json(latest_path, latest)
    slow = read_json(slow_path, {})
    if isinstance(slow.get("slow_candidates"), list):
        slow["slow_candidates"] = [item for item in slow["slow_candidates"] if item.get("ip") != ip]
    write_json(slow_path, slow)
    monitor_path = state_path.parent / "light-monitor-state.json"
    monitor = read_json(monitor_path, {})
    if isinstance(monitor.get("ips"), dict) and ip in monitor["ips"]:
        del monitor["ips"][ip]
        write_json(monitor_path, monitor)
    owners = read_json(owners_path, {})
    if ip in owners:
        del owners[ip]
        write_json(owners_path, owners)

    # Exact manual firewall entry may be removed; CIDR conflicts were rejected.
    if hard_block.exists():
        remaining = [line for line in manual_entries if line != ip]
        if remaining != manual_entries:
            write_lines(hard_block, remaining)

    # Immediate exact ipset removal; the authoritative pressure sync below
    # rebuilds both firewall sets without this host.
    family = "crawlerguard-v6" if ":" in ip else "crawlerguard-v4"
    subprocess.run(["ipset", "del", family, ip], capture_output=True, text=True)
    fail2ban_removed = unban_fail2ban(ip)

    # Remove exact host from Cloudflare's managed permanent rule when configured.
    cloudflare_removed = False
    if mode == "apply" and config.get("IP_BLOCK_MODE", "off") == "apply":
        keys = ("CF_ZONE_ID", "CF_RULESET_ID", "CF_PERMANENT_BLOCK_RULE_ID", "CF_API_TOKEN_FILE")
        if all(config.get(key) for key in keys):
            cf_base = f"/zones/{config['CF_ZONE_ID']}/rulesets/{config['CF_RULESET_ID']}"
            rules = cf_request(config, cf_base).get("rules", [])
            rule = next((item for item in rules if item.get("id") == config["CF_PERMANENT_BLOCK_RULE_ID"]), None)
            if rule:
                members = cf_ips(rule.get("expression", ""))
                if ip in members:
                    members.remove(ip)
                    cf_request(config, cf_base + "/rules/" + rule["id"], "PATCH", {
                        "action": "block", "description": "Crawler permanent block",
                        "enabled": True, "expression": managed_permanent_expression(members, rule.get("expression", ""), plesk_trusted_values)})
                    cloudflare_removed = True

    # Rebuild map/ipsets now, not on the next scheduled pressure sync.
    pressure = subprocess.run([str(script_base / "pressure_429.py"), str(config.get("_CONFIG_PATH", ""))],
                              capture_output=True, text=True, timeout=30)
    with events_path.open("a") as stream:
        stream.write(json.dumps(event) + "\n")
    return {"ip": ip, "whitelisted": add_whitelist, "unblocked": not add_whitelist,
            "local_record_removed": removed_record,
            "fail2ban_jails_unbanned": fail2ban_removed,
            "cloudflare_removed": cloudflare_removed,
            "pressure_sync_ok": pressure.returncode == 0}


def clear_web_fail2ban() -> dict[str, int]:
    """Clear web/crawler jails only; never touch SSH, mail, FTP or panel jails."""
    web_names = {'Apache-404', 'plesk-apache', 'plesk-apache-badbot',
                 'plesk-one-week-ban', 'plesk-wordpress', 'tmpcontrol-crawler', 'recidive'}
    cleared = {}
    for jail in current_fail2ban_jails():
        if jail not in web_names:
            continue
        banned = subprocess.run(["fail2ban-client", "get", jail, "banip"], capture_output=True, text=True).stdout.split()
        count = 0
        for ip in banned:
            if subprocess.run(["fail2ban-client", "set", jail, "unbanip", ip], capture_output=True).returncode == 0:
                count += 1
        if count:
            cleared[jail] = count
    return cleared


def disable_tooling(config: dict[str, str], state_path: Path, events_path: Path) -> dict:
    """Clear crawler-guard dynamic enforcement when tooling is switched off."""
    state = read_json(state_path, {"records": {}, "events": []})
    removed = len(state.get("records", {}))
    event = {"at": stamp(now()), "type": "tooling_disabled", "reason": "dashboard_mode"}
    state["records"] = {}
    state.setdefault("events", []).append(event)
    write_json(state_path, state)

    cloudflare_cleared = False
    keys = ("CF_ZONE_ID", "CF_RULESET_ID", "CF_PERMANENT_BLOCK_RULE_ID", "CF_API_TOKEN_FILE")
    if all(config.get(key) for key in keys):
        cf_base = f"/zones/{config['CF_ZONE_ID']}/rulesets/{config['CF_RULESET_ID']}"
        rules = cf_request(config, cf_base).get("rules", [])
        rule = next((item for item in rules if item.get("id") == config["CF_PERMANENT_BLOCK_RULE_ID"]), None)
        if rule:
            static_blocks = configured_static_blocks(config)
            cf_request(config, cf_base + "/rules/" + rule["id"], "PATCH", {
                "action": "block", "description": "Crawler permanent block",
                "enabled": True,
                "expression": managed_permanent_expression(static_blocks, rule.get("expression", ""))})
            cloudflare_cleared = True

    web_fail2ban_cleared = clear_web_fail2ban()
    # pressure_429 sees TOOLING_ENABLED=off and clears crawlerguard ipsets/map.
    pressure = subprocess.run([str(state_path.parent.parent / "pressure_429.py"), str(config.get("_CONFIG_PATH", ""))],
                              capture_output=True, text=True, timeout=30)
    with events_path.open("a") as stream:
        stream.write(json.dumps(event) + "\n")
    return {"tooling_enabled": False, "removed_records": removed,
            "cloudflare_cleared": cloudflare_cleared,
            "web_fail2ban_cleared": web_fail2ban_cleared,
            "pressure_sync_ok": pressure.returncode == 0}


def fit_cf_expression(addresses: set[str], records: dict, max_chars: int) -> set[str]:
    """Keep Cloudflare expression within its 4096-character rule limit.

    Prioritizes instant/manual/direct scanner reasons, then most recently seen
    records. Omitted direct-domain IPs remain protected by the local firewall.
    """
    def priority(ip: str):
        record = records.get(ip, {})
        reason = str(record.get("reason", ""))
        direct = int("instant_rate_or_404_flood" in reason or "manual_urgent" in reason)
        return (direct, str(record.get("last_seen", "")), ip)
    selected: set[str] = set()
    for ip in sorted(addresses, key=priority, reverse=True):
        candidate = selected | {ip}
        if len(cf_expression(candidate)) > max_chars:
            continue
        selected.add(ip)
    return selected


def managed_permanent_expression(ips: set[str], existing_expression: str,
                                 trusted_exclusions: set[str] | None = None) -> str:
    """Keep country/ASN safeguards while exempting Plesk-trusted addresses."""
    ip_part = cf_expression(ips)
    countries = re.search(r"ip\.src\.country\s+in\s+\{[^}]+\}", existing_expression or "")
    expression = f"({ip_part})"
    if countries:
        expression = f"({expression}) or ({countries.group(0)})"
    asn_exclusions = re.findall(r"not\s+\(?\s*ip\.src\.asnum\s+eq\s+\d+\s*\)?", existing_expression or "")
    if asn_exclusions:
        expression = f"({expression}) and " + " and ".join(asn_exclusions)
    if trusted_exclusions and countries:
        # Direct IP membership is already filtered before this helper is called.
        # A separate exception is required only when a preserved country clause
        # could still match a Plesk-trusted client (as on Iris).
        expression = f"({expression}) and not ({cf_expression(trusted_exclusions)})"
    return expression


def cf_expression(ips: set[str]) -> str:
    def address_key(value: str) -> tuple[int, int, int]:
        # Accept both single IPs and CIDR ranges; sort by version, network int, prefix
        if "/" in value:
            net = ipaddress.ip_network(value, strict=False)
            return net.version, int(net.network_address), net.prefixlen
        address = ipaddress.ip_address(value)
        return address.version, int(address), 128
    return "ip.src in {" + " ".join(sorted(ips, key=address_key)) + "}" if ips else "ip.src eq 192.0.2.1"


def trusted_sources(ip: str, config: dict[str, str]) -> list[str]:
    address = ipaddress.ip_address(ip)
    matches = []
    labels = {
        'office-exceptions.conf': 'office exception',
        'google-special-crawlers.conf': 'Google crawler range',
        'facebook-crawlers.conf': 'Facebook/Meta range',
        'known-good-bots.conf': 'known-good bot range',
    }
    for filename in config.get('TRUSTED_LISTS', '').split(':'):
        path = Path(filename)
        for raw in path.read_text().splitlines():
            try:
                if address in ipaddress.ip_network(raw.split()[0].rstrip(';'), strict=False):
                    matches.append(labels.get(path.name, path.name))
                    break
            except (IndexError, ValueError):
                continue
    return matches


def owner_details(ip: str, cache: dict, lookup_mode: str, current: datetime) -> dict[str, str]:
    cached = cache.get(ip)
    if cached and cached.get("expires"):
        try:
            if parse(cached["expires"]) > current:
                return cached
        except (TypeError, ValueError):
            pass
    if lookup_mode != "rdap":
        return {"owner": "unknown", "country": "—", "asn": "—"}

    # RDAP is opt-in. The normal runner supplies --owner-lookup off.
    try:
        request = Request("https://rdap.org/ip/" + ip, headers={"Accept": "application/rdap+json"})
        with urlopen(request, timeout=10) as response:
            data = json.loads(response.read().decode())
        result = {
            "owner": data.get("name") or data.get("handle") or "unknown",
            "country": data.get("country") or "—",
            "asn": str(data.get("autnum") or data.get("asn") or "—"),
        }
    except Exception:
        result = {"owner": "lookup unavailable", "country": "—", "asn": "—"}
    result["expires"] = stamp(current + timedelta(days=7))
    cache[ip] = result
    return result


def noncloud_google_ranges(config: dict[str, str]):
    ranges = []
    for raw in Path(config['GOOGLE_NONCLOUD_LIST']).read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith('#'):
            try: ranges.append(ipaddress.ip_network(line.split()[0].rstrip(';'), strict=False))
            except ValueError: pass
    return ranges


def in_noncloud_google(ip: str, ranges) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False  # CIDR/subnet keys are never a single Google service IP
    return any(addr in network for network in ranges)


def is_loopback_value(ip: str) -> bool:
    try:
        value = ipaddress.ip_network(ip, strict=False) if '/' in ip else ipaddress.ip_address(ip)
        return value.is_loopback if hasattr(value, 'is_loopback') else False
    except ValueError:
        return False


def load_networks(path_value: str | None) -> list[ipaddress._BaseNetwork]:
    """Load first-token CIDRs from a nginx-style network include file."""
    if not path_value:
        return []
    result = []
    path = Path(path_value)
    if not path.exists():
        return result
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            try:
                result.append(ipaddress.ip_network(line.split()[0].rstrip(";"), strict=False))
            except ValueError:
                pass
    return result


def in_networks(ip: str, networks: list[ipaddress._BaseNetwork]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == network.version and address in network for network in networks)


def load_residential_asns(value: str | None) -> set[str]:
    return {item.strip().upper().removeprefix('AS') for item in (value or '').split(',') if item.strip()}


def is_residential_asn(asn: str | None, asns: set[str]) -> bool:
    value = str(asn or '').upper().removeprefix('AS').strip()
    return bool(value) and value in asns


def load_owner_patterns(path_value: str | None) -> list[str]:
    if not path_value:
        return []
    path = Path(path_value)
    if not path.exists():
        return []
    return [line.strip().lower() for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def is_residential_owner(owner: str | None, patterns: list[str]) -> bool:
    value = str(owner or "").lower()
    return bool(value) and any(pattern in value for pattern in patterns)


def reputation_policy(ip: str, candidate: dict, config: dict[str, str], owner_cache_path: Path) -> dict:
    """Return API reputation and verified usage classification for a local IP.

    The explicit ip-lookup.net residential usage type is a safety signal that
    remains valid even if reputation scoring fields are absent.
    """
    if config.get("REPUTATION_ENFORCEMENT_ENABLED", "on").lower() not in {"on", "true", "1", "apply"}:
        return {"verified": False, "high": False, "medium": False}
    if candidate.get("is_subnet") or candidate.get("sources") != ["local"]:
        return {"verified": False, "high": False, "medium": False}
    try:
        data, _cached = lookup_public_ip(ip, owner_cache_path, owner_cache_path.parent / "ip-intelligence-cache.json")
    except Exception:
        return {"verified": False, "high": False, "medium": False}

    verified = is_verified_ip_lookup(data)
    usage_type = verified_usage_type(data)
    reputation = data.get("reputation") or {}
    try:
        risk = float(reputation.get("risk_score"))
    except (TypeError, ValueError):
        risk = None
    verdict = str(reputation.get("verdict") or "").lower()
    threat = str(reputation.get("threat_level") or "").lower()
    known_abuser = reputation.get("known_abuser") is True
    high_risk = float(config.get("REPUTATION_HIGH_RISK", "75"))
    medium_risk = float(config.get("REPUTATION_MEDIUM_RISK", "50"))
    high = risk is not None and risk >= high_risk and known_abuser and threat in {"high", "critical"}
    medium = risk is not None and not high and (risk >= medium_risk or verdict == "challenge")
    return {
        "verified": verified,
        "usage_type": usage_type or "—",
        "residential": is_verified_residential(data),
        "high": high,
        "medium": medium,
        "risk_score": risk,
        "band": reputation.get("band") or "—",
        "verdict": verdict or "—",
        "threat_level": threat or "—",
        "known_abuser": known_abuser,
        "recommended_action": reputation.get("recommended_action") or "—",
        "evidence": reputation.get("evidence") or [],
        "source": data.get("source") or "unavailable",
        "owner": data.get("owner") or "—",
        "country": data.get("country") or "—",
        "asn": data.get("asn") or "—",
    }


def candidate_map(latest: dict, slow: dict, urgent: str | None,
                  residential_networks: list[ipaddress._BaseNetwork] | None = None,
                  excluded_hosts_set: set[str] | None = None,
                  plesk_trusted_networks: list[ipaddress._BaseNetwork] | None = None) -> dict[str, dict]:
    candidates: dict[str, dict] = {}
    excluded_hosts_set = excluded_hosts_set or set()
    plesk_trusted_networks = plesk_trusted_networks or set()
    # Historical pattern alerts are report-only. They use retained 24-hour data
    # and must never re-nominate an inactive host for enforcement on every run.
    # Only current-window local candidates and explicit manual actions can block.
    for source, entries in (("local", latest.get("local_candidates", [])),):
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("ip"):
                continue
            if exclusively_excluded(entry, excluded_hosts_set):
                continue
            ip = str(entry["ip"]).strip()
            if overlaps_plesk_trust(ip, plesk_trusted_networks):
                continue
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            if is_loopback_value(ip):
                continue
            # Consumer/CGNAT ranges may be shaped by nginx but are never
            # automatically promoted to a crawler firewall/Cloudflare ban.
            if residential_networks and in_networks(ip, residential_networks):
                continue
            candidate = candidates.setdefault(ip, {"ip": ip, "sources": [], "reasons": [], "domains": [], "is_subnet": False, "instant_block": False})
            candidate["sources"].append(source)
            if entry.get("instant_block"):
                candidate["instant_block"] = True
            reason = entry.get("reason") or f"{source}_candidate"
            if reason not in candidate["reasons"]:
                candidate["reasons"].append(reason)
            for dom in (entry.get("domains") or ([entry["domain"]] if entry.get("domain") and entry.get("domain") != "\u2014" else [])):
                if dom and dom not in candidate["domains"]:
                    candidate["domains"].append(dom)
    # Subnet candidates (distributed floods across many IPs in a /24 or /19)
    for entry in latest.get("subnet_candidates", []):
        if not isinstance(entry, dict) or not entry.get("subnet"):
            continue
        if exclusively_excluded(entry, excluded_hosts_set):
            continue
        cidr = str(entry["subnet"]).strip()
        if overlaps_plesk_trust(cidr, plesk_trusted_networks):
            continue
        try:
            subnet_network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        # Do not turn a consumer/carrier aggregate into an automatic policy
        # record. Shared residential egress can contain many unrelated users.
        if residential_networks and any(
            subnet_network.version == network.version and subnet_network.overlaps(network)
            for network in residential_networks
        ):
            continue
        candidate = candidates.setdefault(cidr, {"ip": cidr, "sources": [], "reasons": [], "domains": [], "is_subnet": True, "unique_ips": entry.get("unique_ips")})
        candidate["sources"].append("subnet")
        reason = entry.get("reason") or "distributed_subnet_flood"
        if reason not in candidate["reasons"]:
            candidate["reasons"].append(reason)
        for dom in (entry.get("domains") or ([entry["domain"]] if entry.get("domain") and entry.get("domain") != "\u2014" else [])):
            if dom and dom not in candidate["domains"]:
                candidate["domains"].append(dom)
    if urgent:
        ipaddress.ip_address(urgent)
        candidates[urgent] = {"ip": urgent, "sources": ["manual"], "reasons": ["manual_urgent"]}
    return candidates


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("config")
    parser.add_argument("latest")
    parser.add_argument("slow")
    parser.add_argument("state")
    parser.add_argument("owners")
    parser.add_argument("events")
    parser.add_argument("--dry-run", action="store_true", help="Prevent Cloudflare writes regardless of configuration.")
    parser.add_argument("--owner-lookup", choices=("off", "rdap"), help="Override OWNER_LOOKUP_MODE.")
    parser.add_argument("--urgent")
    parser.add_argument("--remove")
    parser.add_argument("--whitelist")
    parser.add_argument("--disable-tooling", action="store_true")
    args = parser.parse_args()

    config = load_env(Path(args.config))
    config["_CONFIG_PATH"] = str(args.config)
    mode = "dry-run" if args.dry_run else config.get("POLICY_MODE", config.get("MODE", "dry-run")).strip().lower()
    lock_path = Path('/etc/digisteden-crawler-guard/force-apply.lock')
    approval_path = Path('/etc/digisteden-crawler-guard/allow-dry-run.once')
    if lock_path.exists() and mode != "apply":
        if approval_path.exists():
            approval_path.unlink()
        else:
            raise RuntimeError("Apply-only lock is active; dry-run requires explicit one-time confirmation")
    if mode not in {"dry-run", "apply"}:
        raise ValueError("POLICY_MODE must be dry-run or apply")
    lookup_mode = args.owner_lookup or config.get("OWNER_LOOKUP_MODE", "off").strip().lower()
    if lookup_mode not in {"off", "rdap"}:
        raise ValueError("OWNER_LOOKUP_MODE must be off or rdap")

    state_path, owners_path = Path(args.state), Path(args.owners)
    if args.disable_tooling:
        result = disable_tooling(config, state_path, Path(args.events))
        print(json.dumps({"mode": mode, "tooling_enabled": False, "result": result}, indent=2))
        return
    if config.get("TOOLING_ENABLED", "on").lower() != "on":
        print(json.dumps({"mode": mode, "tooling_enabled": False, "active_temporary": [],
                          "permanent": [], "nominations": [], "transitions": []}, indent=2))
        return
    state = read_json(state_path, {"records": {}, "events": []})
    state.setdefault("records", {})
    state.setdefault("events", [])
    cache = read_json(owners_path, {})
    noncloud_ranges = noncloud_google_ranges(config)
    residential_ranges = load_networks(config.get("RESIDENTIAL_NETWORKS_FILE"))
    residential_owner_patterns = load_owner_patterns(config.get("RESIDENTIAL_OWNER_PATTERNS_FILE"))
    residential_asns = load_residential_asns(config.get("RESIDENTIAL_ASN_LIST"))
    host_exclusions = excluded_hosts(config)
    plesk_trusted_networks, _plesk_include_changed = refresh_plesk_trust(config)
    plesk_trusted_values = {str(network) for network in plesk_trusted_networks}
    # Residential candidates are report-only; the legacy duration key is not
    # used for user-facing enforcement.
    current = now()
    cutoff = current - timedelta(hours=24)
    latest = read_json(Path(args.latest), {})
    slow = read_json(Path(args.slow), {})
    if args.whitelist or args.remove:
        target = args.whitelist or args.remove
        add_whitelist = bool(args.whitelist)
        result = clear_host(config, target, state_path, owners_path,
                            Path(args.latest), Path(args.slow), Path(args.events),
                            mode, add_whitelist)
        event_type = "whitelisted" if add_whitelist else "unblocked"
        event_reason = "dashboard_whitelist" if add_whitelist else "dashboard_delete"
        print(json.dumps({"mode": mode, "result": result, "transitions": [
            {"at": stamp(now()), "type": event_type, "ip": result["ip"],
             "reason": event_reason}]}, indent=2))
        return
    candidates = candidate_map(latest, slow, args.urgent, residential_ranges, host_exclusions, plesk_trusted_networks)
    transitions = []
    reputation_attempts = 0
    reputation_attempt_limit = int(config.get("REPUTATION_MAX_LOOKUPS_PER_RUN", "12"))

    for ip, record in list(state["records"].items()):
        if overlaps_plesk_trust(ip, plesk_trusted_networks):
            del state["records"][ip]
            transitions.append({"at": stamp(current), "type": "plesk_trusted_unblocked", "ip": ip,
                                "reason": "plesk_ip_ban_trusted", "domain": record.get("domain", "—")})
            continue
        if exclusively_excluded(record, host_exclusions):
            del state["records"][ip]
            transitions.append({"at": stamp(current), "type": "domain_exclusion_unblocked", "ip": ip,
                                "reason": "excluded_host", "domain": record.get("domain", "—")})
            continue
        if is_loopback_value(ip):
            del state["records"][ip]
            transitions.append({"at": stamp(current), "type": "internal_unblocked", "ip": ip,
                                "reason": "loopback_exclusion"})
            continue
        cached = cache.get(ip, {})
        cached_owner = cached.get("owner", record.get("owner"))
        cached_asn = cached.get("asn", record.get("asn"))
        residential_existing = (in_networks(ip, residential_ranges)
                                or is_residential_owner(cached_owner, residential_owner_patterns)
                                or is_residential_asn(cached_asn, residential_asns))
        if residential_existing:
            del state["records"][ip]
            transitions.append({"at": stamp(current), "type": "residential_unblocked", "ip": ip,
                                "reason": "consumer_network_guard"})
            continue
        record["network_class"] = record.get("network_class", "hosting_or_unknown")
        if in_noncloud_google(ip, noncloud_ranges):
            record["permanent"] = False
            record["permanent_until"] = None
            record["until"] = None
            record["reason"] = "google_services_noncloud_429_only"
            record["crawler_status"] = "Matched google-services-noncloud.conf: 429 only, no IP block"
            continue
        if record.get("permanent"):
            expiry = record.get("permanent_until")
            # Migrate older records (which had arbitrary daytime expiry) to a
            # deterministic, staggered overnight release slot.
            try:
                not_before = max(parse(expiry), current) if expiry else current
            except (TypeError, ValueError):
                not_before = current
            if not expiry or not record.get("night_release_scheduled"):
                if not expiry:
                    duration = PERMANENT_MIN_SECONDS + secrets.randbelow(PERMANENT_MAX_SECONDS - PERMANENT_MIN_SECONDS + 1)
                    not_before = current + timedelta(seconds=duration)
                record["permanent_until"] = stamp(night_release_slot(ip, not_before, config))
                record["night_release_scheduled"] = True
                expiry = record["permanent_until"]
            if parse(expiry) <= current:
                if is_night_release_time(current, config):
                    record.update({"permanent": False, "permanent_until": None, "until": None, "level": 0,
                                   "night_release_scheduled": False})
                    transitions.append({"at": stamp(current), "type": "permanent_expired", "ip": ip})
                else:
                    # A missed timer/restart must never cause a daytime mass release.
                    record["permanent_until"] = stamp(night_release_slot(ip, current, config))
                    record["night_release_scheduled"] = True
            continue
        until = record.get("until")
        if until:
            try:
                if parse(until) <= current:
                    record["until"] = None
                    transitions.append({"at": stamp(current), "type": "temporary_expired", "ip": ip, "level": record.get("level", 0)})
            except (TypeError, ValueError):
                record["until"] = None
        if not record.get("permanent") and not record.get("until"):
            try:
                if parse(record["last_seen"]) < cutoff:
                    del state["records"][ip]
            except (KeyError, TypeError, ValueError):
                del state["records"][ip]

    for ip, candidate in candidates.items():
        is_subnet = candidate.get("is_subnet")
        reputation = {}
        # Per-IP-only classification (Google-services 429-only, owner RDAP, trusted lists)
        # does not apply to aggregated subnet ranges.
        if not is_subnet and in_noncloud_google(ip, noncloud_ranges):
            record = state["records"].setdefault(ip, {"ip": ip, "subnet": subnet(ip), "level": 0, "first_seen": stamp(current), "last_seen": stamp(current)})
            record.update({"last_seen": stamp(current), "reason": "google_services_noncloud_429_only", "crawler_status": "Matched google-services-noncloud.conf: 429 only, no IP block", "permanent": False, "until": None})
            continue
        reason = "; ".join(candidate["reasons"])
        record = state["records"].setdefault(
            ip,
            {"ip": ip, "subnet": (ip if is_subnet else subnet(ip)), "level": 0, "first_seen": stamp(current), "last_seen": stamp(current), "is_subnet": bool(is_subnet)},
        )
        record["last_seen"] = stamp(current)
        record["reason"] = reason
        record["sources"] = candidate["sources"]
        record["is_subnet"] = bool(is_subnet)
        if is_subnet and candidate.get("unique_ips") is not None:
            record["unique_ips"] = candidate.get("unique_ips")
        # Merge any newly-seen domains with previously recorded ones
        merged_domains = list(record.get("domains", []))
        for dom in candidate.get("domains", []):
            if dom and dom not in merged_domains:
                merged_domains.append(dom)
        record["domains"] = merged_domains
        record["domain"] = merged_domains[0] if merged_domains else record.get("domain", "\u2014")
        if is_subnet:
            record['trusted_matches'] = []
            uips = record.get("unique_ips")
            record['crawler_status'] = f"Distributed flood across {uips} IPs in {ip}" if uips else f"Distributed flood across subnet {ip}"
            record.setdefault('owner', '—'); record.setdefault('country', '—'); record.setdefault('asn', '—')
        else:
            record['trusted_matches'] = trusted_sources(ip, config)
            record['crawler_status'] = ('Known trusted range: ' + ', '.join(record['trusted_matches'])) if record['trusted_matches'] else 'Checked: not in Google/Facebook/office/known-good crawler IP lists'
            details = owner_details(ip, cache, lookup_mode, current)
            record.update({key: details.get(key, "—") for key in ("owner", "country", "asn")})

        # Query reputation before residential classification so a fresh API owner
        # or ASN can still activate the existing consumer-network safeguard.
        if not is_subnet and not record.get("trusted_matches") and reputation_attempts < reputation_attempt_limit:
            reputation_attempts += 1
            reputation = reputation_policy(ip, candidate, config, owners_path)
            if reputation.get("verified"):
                record["reputation"] = reputation
                record.update({key: reputation[key] for key in ("owner", "country", "asn")})
        api_residential = bool(reputation.get("residential"))
        residential_owner = (api_residential
                             or in_networks(ip, residential_ranges)
                             or is_residential_owner(record.get("owner"), residential_owner_patterns)
                             or is_residential_asn(record.get("asn"), residential_asns))
        record["network_class"] = "residential" if residential_owner else "hosting_or_unknown"
        if residential_owner:
            # Residential/shared-access traffic is report-only. Do not create a
            # temporary record: that record could be placed in a pressure map or
            # appear as blocked in the dashboard even though the user is normal.
            state["records"].pop(ip, None)
            transitions.append({"at": stamp(current), "type": "residential_ignored", "ip": ip,
                                "reason": ("ip_lookup_usage_type_residential" if api_residential else "consumer_network_report_only"),
                                "domain": record.get("domain", "—")})
            continue

        if reputation:
            if reputation["high"]:
                reason += "; ip_lookup_high_confidence"
                record["reason"] = reason
            elif reputation["medium"]:
                reason += "; ip_lookup_medium_reputation"
                record["reason"] = reason
        instant_block = bool(candidate.get("instant_block") or reputation.get("high"))
        # A behavior spike may become a permanent automatic action only after
        # ip-lookup.net has returned or reused a verified classification. This
        # prevents a first-seen residential address being hard-blocked before
        # its usage type can be checked.
        if candidate.get("instant_block") and not reputation.get("verified"):
            transitions.append({"at": stamp(current), "type": "classification_deferred", "ip": ip,
                                "reason": "ip_lookup_required_before_automatic_permanent", "domain": record.get("domain", "—")})
            continue
        if record.get("permanent") or record.get("until"):
            # Already blocked; but if this is now an instant-block hit, escalate
            # an active temporary straight to permanent.
            if instant_block and not record.get("permanent"):
                duration = PERMANENT_MIN_SECONDS + secrets.randbelow(PERMANENT_MAX_SECONDS - PERMANENT_MIN_SECONDS + 1)
                record["level"] = 4
                record["permanent"] = True
                record["permanent_until"] = stamp(night_release_slot(ip, current + timedelta(seconds=duration), config))
                record["night_release_scheduled"] = True
                record["until"] = None
                transitions.append({"at": stamp(current), "type": "permanent_block", "ip": ip, "level": 4, "reason": reason, "duration_seconds": duration, "permanent_until": record["permanent_until"], "domain": record.get("domain", "\u2014")})
            continue
        if instant_block:
            # Skip the gentle ladder: an instant-block candidate or high-confidence
            # reputation result goes straight to a permanent block.
            duration = PERMANENT_MIN_SECONDS + secrets.randbelow(PERMANENT_MAX_SECONDS - PERMANENT_MIN_SECONDS + 1)
            record["level"] = 4
            record["permanent"] = True
            record["permanent_until"] = stamp(night_release_slot(ip, current + timedelta(seconds=duration), config))
            record["night_release_scheduled"] = True
            record["until"] = None
            transitions.append({"at": stamp(current), "type": "permanent_block", "ip": ip, "level": 4, "reason": reason, "duration_seconds": duration, "permanent_until": record["permanent_until"], "domain": record.get("domain", "\u2014")})
            continue
        # Medium reputation begins the normal temporary ladder at level 2 (one
        # hour) for a new behavior-based candidate. Existing temporary records
        # remain governed by their current expiry and native escalation rules.
        if reputation.get("medium"):
            record["level"] = max(int(record.get("level", 0)), 1)
        record["level"] = min(int(record.get("level", 0)) + 1, 4)
        if record["level"] <= len(DURATIONS):
            duration = DURATIONS[record["level"] - 1]
            record["until"] = stamp(current + timedelta(seconds=duration))
            transitions.append({"at": stamp(current), "type": "temporary_403", "ip": ip, "duration_seconds": duration, "level": record["level"], "reason": reason, "domain": record.get("domain", "\u2014")})
        else:
            if not reputation.get("verified"):
                # Do not turn a repeatedly-seen but unclassified address into
                # an automatic permanent ban while its required API check is
                # unavailable or deferred by the per-run lookup budget.
                record["level"] = len(DURATIONS)
                record["until"] = stamp(current + timedelta(seconds=DURATIONS[-1]))
                transitions.append({"at": stamp(current), "type": "classification_deferred", "ip": ip,
                                    "reason": "ip_lookup_required_before_automatic_permanent", "domain": record.get("domain", "—")})
                continue
            duration = PERMANENT_MIN_SECONDS + secrets.randbelow(PERMANENT_MAX_SECONDS - PERMANENT_MIN_SECONDS + 1)
            record["permanent"] = True
            record["permanent_until"] = stamp(night_release_slot(ip, current + timedelta(seconds=duration), config))
            record["night_release_scheduled"] = True
            record["until"] = None
            transitions.append({"at": stamp(current), "type": "permanent_block", "ip": ip, "level": 4, "reason": reason, "duration_seconds": duration, "permanent_until": record["permanent_until"]})

    # Add a load event to track system load over time
    try:
        latest_data = json.loads(Path(args.latest).read_text())
        load = latest_data.get("load")
        if load is not None:
            load_event = {
                "at": stamp(current),
                "type": "system_load_sample",
                "load": load,
                "load_5": latest_data.get("load_5"),
                "load_15": latest_data.get("load_15"),
                "cpu_count": latest_data.get("cpu_count"),
            }
            transitions.insert(0, load_event)
    except Exception:
        pass

    state["events"] = [event for event in state["events"] if event.get("at") and parse(event["at"]) >= cutoff] + transitions
    write_json(state_path, state)
    write_json(owners_path, cache)

    active = sorted(ip for ip, record in state["records"].items() if record.get("until") and parse(record["until"]) > current)
    permanent = sorted(ip for ip, record in state["records"].items() if record.get("permanent") and record.get("permanent_until") and parse(record["permanent_until"]) > current and not overlaps_plesk_trust(ip, plesk_trusted_networks))
    # The cron runner always passes --dry-run. Apply remains a separate, explicit operation.
    if mode == "apply" and config.get("IP_BLOCK_MODE", "off") == "apply":
        base = f"/zones/{config['CF_ZONE_ID']}/rulesets/{config['CF_RULESET_ID']}"
        rules = cf_request(config, base)["rules"]
        for key, addresses, description in (
            ("CF_PERMANENT_BLOCK_RULE_ID", permanent, "Crawler permanent block"),
        ):
            rule = next(rule for rule in rules if rule["id"] == config[key])
            desired = set(addresses) | configured_static_blocks(config)
            if key == "CF_PERMANENT_BLOCK_RULE_ID":
                desired |= {entry for entry in cf_ips(rule["expression"])
                            if not overlaps_plesk_trust(entry, plesk_trusted_networks)}
                desired = {ip for ip in desired if not in_noncloud_google(ip, noncloud_ranges)
                           and not overlaps_plesk_trust(ip, plesk_trusted_networks)}
            desired = fit_cf_expression(desired, state["records"], int(config.get("CF_RULE_EXPRESSION_MAX_CHARS", "4000")))
            cf_request(config, base + "/rules/" + rule["id"], "PATCH", {"action": "block", "description": description, "enabled": True, "expression": managed_permanent_expression(desired, rule.get("expression", ""), plesk_trusted_values)})

    with Path(args.events).open("a") as stream:
        for event in transitions:
            stream.write(json.dumps(event) + "\n")
    nominations = [record for record in state["records"].values() if not record.get("permanent")]
    print(json.dumps({"mode": mode, "active_temporary": active, "permanent": permanent, "nominations": nominations, "transitions": transitions}, indent=2))


if __name__ == "__main__":
    main()
