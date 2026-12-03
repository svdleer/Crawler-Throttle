#!/usr/bin/env python3
"""Cached IP intelligence lookup for crawler-guard dashboard hover details.

Primary source: ip-lookup.net public API. Its no-key limit is tracked per
requested IP, so each target-IP API response is retained for 24 hours. RDAP and
local WHOIS remain a safe fallback when the API is unavailable.
"""
from __future__ import annotations

import fcntl
import ipaddress
import json
import re
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener, urlopen

OWNER_CACHE_TTL = timedelta(days=30)
INTELLIGENCE_CACHE_TTL = timedelta(days=1)
NEGATIVE_TTL = timedelta(minutes=15)
API_FIELDS = "ip,network,rdap,score,classification,evidence,routing"
PROXY_URL_FILE = Path("/etc/crawler-guard/ip-lookup-proxy.url")
PROXY_RATE_LOCK = Path("/run/lock/crawler-guard-ip-lookup-proxy.lock")
PROXY_MIN_INTERVAL_SECONDS = 5.0


class IpLookupQuotaExceeded(RuntimeError):
    """The anonymous ip-lookup.net allowance is exhausted for this origin."""


def next_utc_reset() -> datetime:
    current = now()
    return (current + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)


def now() -> datetime:
    return datetime.now(timezone.utc)


def parse_time(value: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def _fresh(value: dict) -> bool:
    expiry = parse_time(value.get("expires"))
    return expiry is not None and expiry > now()


def is_verified_ip_lookup(value: dict) -> bool:
    """Return whether a result came from the approved ip-lookup.net API."""
    return value.get("source") == "ip-lookup.net"


def verified_usage_type(value: dict) -> str:
    """Return a normalized API usage type, never inferred from fallback data."""
    if not is_verified_ip_lookup(value):
        return ""
    return str((value.get("classification") or {}).get("usage_type") or "").strip().casefold()


def is_verified_residential(value: dict) -> bool:
    """Only an explicit ip-lookup.net residential classification is trusted."""
    return verified_usage_type(value) == "residential"


def _vcard_value(entity: dict) -> str:
    for item in entity.get("vcardArray", [None, []])[1]:
        if item and item[0] in {"fn", "org"} and len(item) >= 4:
            value = item[3]
            return ", ".join(value) if isinstance(value, list) else str(value)
    return ""


def _rdap_lookup(ip: str) -> dict:
    request = Request(
        "https://rdap.org/ip/" + quote(ip, safe=""),
        headers={"Accept": "application/rdap+json", "User-Agent": "crawler-guard-dashboard"},
    )
    with urlopen(request, timeout=12) as response:
        data = json.loads(response.read().decode())
    entity_owner = next((_vcard_value(entity) for entity in data.get("entities", []) if _vcard_value(entity)), "")
    start, end = data.get("startAddress", ""), data.get("endAddress", "")
    return {
        "owner": data.get("name") or entity_owner or data.get("handle") or "unknown",
        "country": data.get("country") or "—",
        "asn": str(data.get("autnum") or data.get("asn") or "—"),
        "network_range": f"{start} – {end}" if start and end else "—",
        "registry_handle": data.get("handle") or "—",
        "source": "rdap",
    }


def _whois_lookup(ip: str) -> dict:
    response = subprocess.run(["whois", ip], capture_output=True, text=True, timeout=15)
    if response.returncode != 0 or not response.stdout:
        return {}
    fields: dict[str, list[str]] = {}
    for raw in response.stdout.splitlines():
        match = re.match(r"^([A-Za-z0-9_-]+):\s*(.+)$", raw)
        if match:
            fields.setdefault(match.group(1).lower(), []).append(match.group(2).strip())

    def first(*names: str) -> str:
        for name in names:
            if fields.get(name):
                return fields[name][0]
        return ""

    return {
        "owner": first("netname", "org-name", "org", "descr") or "unknown",
        "country": first("country") or "—",
        "asn": first("origin", "aut-num") or "—",
        "network_range": first("inetnum", "inet6num", "netrange", "cidr") or "—",
        "registry_handle": first("nethandle", "nic-hdl", "handle") or "—",
        "source": "whois",
    }


def _proxy_url() -> str | None:
    try:
        value = PROXY_URL_FILE.read_text().strip()
    except FileNotFoundError:
        return None
    if not value.startswith(("http://", "https://")):
        raise RuntimeError("IP lookup proxy URL must start with http:// or https://")
    return value


def _throttle_proxy(state_dir: Path, proxy_url: str | None) -> None:
    """Limit fresh proxy requests across controller and dashboard API processes."""
    if not proxy_url:
        return
    PROXY_RATE_LOCK.parent.mkdir(parents=True, exist_ok=True)
    rate_path = state_dir / "ip-lookup-proxy-rate.json"
    with PROXY_RATE_LOCK.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = read_json(rate_path, {})
        last = float(state.get("last_request", 0.0))
        wait = PROXY_MIN_INTERVAL_SECONDS - (time.time() - last)
        if wait > 0:
            time.sleep(wait)
        write_json(rate_path, {"last_request": time.time(), "minimum_interval_seconds": PROXY_MIN_INTERVAL_SECONDS})


def _api_lookup(ip: str, state_dir: Path) -> dict:
    url = f"https://ip-lookup.net/api/v1/ip/{quote(ip, safe='')}?include=rdap_contacts&fields={API_FIELDS}"
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "crawler-guard-dashboard"})
    proxy_url = _proxy_url()
    _throttle_proxy(state_dir, proxy_url)
    opener = build_opener(ProxyHandler({"http": proxy_url, "https": proxy_url})) if proxy_url else None
    try:
        with (opener.open(request, timeout=20) if opener else urlopen(request, timeout=15)) as response:
            data = json.loads(response.read().decode())
    except HTTPError as error:
        if error.code == 429:
            raise IpLookupQuotaExceeded(error.headers.get("x-ratelimit-reset", "daily at 00:00 UTC")) from error
        raise
    if not data.get("success"):
        raise RuntimeError("ip-lookup.net did not return a successful lookup")

    network = data.get("network") or {}
    allocation = network.get("allocation") or {}
    rdap_network = (data.get("rdap") or {}).get("network") or {}
    classification = data.get("classification") or {}
    score = data.get("score") or {}
    routing = data.get("routing") or {}
    evidence = (data.get("evidence") or {}).get("signals") or []
    evidence_labels = [str(item.get("label")) for item in evidence[:4] if item.get("label")]
    traits = [str(value) for value in classification.get("traits", []) if value]

    return {
        "owner": network.get("org") or network.get("owner") or rdap_network.get("registeredOwner") or rdap_network.get("name") or "unknown",
        "country": allocation.get("country") or classification.get("registry_country") or "—",
        "asn": network.get("asn") or routing.get("origin_asn") or "—",
        "network_range": allocation.get("range") or allocation.get("cidr") or rdap_network.get("allocation", {}).get("range") or "—",
        "registry_handle": rdap_network.get("handle") or "—",
        "source": "ip-lookup.net",
        "reputation": {
            "ip_score": score.get("ip_score"),
            "risk_score": score.get("risk_score"),
            "band": score.get("band") or "—",
            "verdict": score.get("verdict") or "—",
            "recommended_action": score.get("recommended_action") or "—",
            "threat_level": classification.get("threat_level") or "—",
            "known_abuser": classification.get("is_known_abuser"),
            "evidence": evidence_labels,
        },
        "classification": {
            "usage_type": classification.get("usage_type") or "—",
            "proxy": classification.get("is_proxy"),
            "vpn": classification.get("is_vpn"),
            "tor": classification.get("is_tor"),
            "datacenter": classification.get("is_datacenter"),
            "cloud": classification.get("is_cloud"),
            "mobile": classification.get("is_mobile"),
            "traits": traits,
        },
        "routing": {
            "prefix": routing.get("prefix") or "—",
            "rpki_status": routing.get("rpki_status") or "—",
            "confidence": routing.get("confidence") or "—",
        },
    }


def _fallback_lookup(ip: str) -> dict:
    result = {"owner": "unknown", "country": "—", "asn": "—", "network_range": "—", "registry_handle": "—", "source": "unavailable"}
    try:
        result.update(_rdap_lookup(ip))
    except Exception:
        pass
    if result["owner"] in {"", "unknown", "—"} or result["asn"] in {"", "—"} or result["network_range"] == "—":
        try:
            whois = _whois_lookup(ip)
            for key in ("owner", "country", "asn", "network_range", "registry_handle"):
                if result.get(key) in {"", "unknown", "—"} and whois.get(key) not in {"", "unknown", "—"}:
                    result[key] = whois[key]
            if whois:
                result["source"] = "rdap+whois" if result["source"] == "rdap" else "whois"
        except Exception:
            pass
    return result


def lookup_public_ip(ip: str, owner_cache_path: Path, intelligence_cache_path: Path) -> tuple[dict, bool]:
    """Return parsed public intelligence and whether it came from the daily cache."""
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        raise ValueError("Only public IP addresses can be looked up")
    key = str(address)
    intelligence_cache = read_json(intelligence_cache_path, {})
    cached = intelligence_cache.get(key, {})
    if _fresh(cached) and (cached.get("source") == "ip-lookup.net" or cached.get("reputation_status") == "quota_exhausted"):
        return cached, True

    try:
        result = _api_lookup(key, intelligence_cache_path.parent)
        result["expires"] = (now() + INTELLIGENCE_CACHE_TTL).isoformat()
    except IpLookupQuotaExceeded as error:
        result = _fallback_lookup(key)
        result["reputation_status"] = "quota_exhausted"
        result["reputation_reset"] = next_utc_reset().isoformat()
        result["reputation_message"] = f"ip-lookup.net anonymous quota exhausted; {error}"
        result["expires"] = next_utc_reset().isoformat()
    except Exception:
        result = _fallback_lookup(key)
        result["reputation_status"] = "unavailable"
        if result["owner"] in {"", "unknown", "—"}:
            result = {"owner": "lookup unavailable", "country": "—", "asn": "—", "network_range": "—", "registry_handle": "—", "source": "unavailable", "reputation_status": "unavailable"}
            result["expires"] = (now() + NEGATIVE_TTL).isoformat()
        else:
            result["expires"] = (now() + NEGATIVE_TTL).isoformat()
    result["looked_up_at"] = now().isoformat()
    intelligence_cache[key] = result
    write_json(intelligence_cache_path, intelligence_cache)

    owner_cache = read_json(owner_cache_path, {})
    owner_cache[key] = {key_name: result[key_name] for key_name in ("owner", "country", "asn", "expires")}
    write_json(owner_cache_path, owner_cache)
    return result, False
