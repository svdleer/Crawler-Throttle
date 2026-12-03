#!/usr/bin/env python3
"""Slow, cache-backed RDAP enrichment for permanent crawler blocks.

Registry-friendly by design: sequential requests only, default one request every
1.1 seconds, capped batch per run. Successful owner/ASN/country data is copied
into control-state records for the dashboard. Lookup failures get a retry delay
and are never used as evidence of abuse.

Usage: enrich_ban_origins.py <crawler-guard.env>
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen

BASE = Path('/opt/scripts/crawler-guard')
STATE = BASE / 'state/control-state.json'
CACHE = BASE / 'state/owner-cache.json'
ENRICH_STATE = BASE / 'state/origin-enrichment.json'


def env(path: Path) -> dict[str, str]:
    result = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            result[key.strip()] = value.strip()
    return result


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    tmp.replace(path)


def parse_time(value: str | None):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def unresolved(ip: str, cache: dict, retries: dict, now: datetime) -> bool:
    data = cache.get(ip, {})
    owner = str(data.get('owner', '')).lower()
    if owner not in ('', 'unknown', 'lookup unavailable', '—'):
        expiry = parse_time(data.get('expires'))
        return not expiry or expiry <= now
    retry = parse_time(retries.get(ip))
    return not retry or retry <= now


def registry_whois(ip: str) -> dict:
    """Best-effort fallback for RDAP: extract registry netname/org/country/ASN."""
    result = subprocess.run(['whois', ip], capture_output=True, text=True, timeout=15)
    if result.returncode != 0 or not result.stdout:
        return {}
    fields: dict[str, list[str]] = {}
    for raw in result.stdout.splitlines():
        match = re.match(r'^([A-Za-z0-9_-]+):\s*(.+)$', raw)
        if match:
            fields.setdefault(match.group(1).lower(), []).append(match.group(2).strip())
    owner = next(iter(fields.get('netname', []) or fields.get('org-name', []) or fields.get('org', []) or fields.get('descr', [])), '')
    country = next(iter(fields.get('country', [])), '—')
    origin = next(iter(fields.get('origin', []) or fields.get('aut-num', [])), '—')
    return {'owner': owner or 'unknown', 'country': country or '—', 'asn': origin or '—'}


def lookup(ip: str, now: datetime) -> dict:
    """RDAP first, then registry WHOIS when RDAP lacks useful origin details."""
    result = {'owner': 'unknown', 'country': '—', 'asn': '—'}
    try:
        request = Request(
            'https://rdap.org/ip/' + ip,
            headers={'Accept': 'application/rdap+json', 'User-Agent': 'crawler-guard-origin-enricher'},
        )
        with urlopen(request, timeout=12) as response:
            data = json.loads(response.read().decode())
        result.update({
            'owner': data.get('name') or data.get('handle') or 'unknown',
            'country': data.get('country') or '—',
            'asn': str(data.get('autnum') or data.get('asn') or '—'),
        })
    except Exception:
        pass

    # RDAP often lacks an ASN or a useful customer-facing owner string. WHOIS
    # can provide the routed netname/origin ASN from the authoritative registry.
    if result['owner'].lower() in ('', 'unknown', 'lookup unavailable', '—') or result['asn'] in ('', '—'):
        try:
            whois = registry_whois(ip)
            if whois:
                if whois.get('owner') not in ('', 'unknown', '—'):
                    result['owner'] = whois['owner']
                if result['country'] in ('', '—') and whois.get('country'):
                    result['country'] = whois['country']
                if whois.get('asn') not in ('', '—'):
                    result['asn'] = whois['asn']
        except Exception:
            pass

    if result['owner'].lower() in ('', 'unknown', 'lookup unavailable', '—'):
        raise RuntimeError('RDAP and registry WHOIS returned no usable owner')
    result['expires'] = (now + timedelta(days=30)).isoformat()
    return result


def main() -> None:
    config = env(Path(sys.argv[1]) if len(sys.argv) > 1 else Path('/etc/digisteden-crawler-guard/crawler-guard.env'))
    batch = int(config.get('ORIGIN_ENRICH_BATCH', '12'))
    delay = float(config.get('ORIGIN_ENRICH_DELAY_SECONDS', '1.1'))
    retry_seconds = int(config.get('ORIGIN_ENRICH_RETRY_SECONDS', '900'))
    now = datetime.now(timezone.utc)

    state = read_json(STATE, {'records': {}})
    cache = read_json(CACHE, {})
    progress = read_json(ENRICH_STATE, {'retry_after': {}})
    retries = progress.setdefault('retry_after', {})

    candidates = [ip for ip, record in state.get('records', {}).items()
                  if record.get('permanent') and unresolved(ip, cache, retries, now)]
    candidates.sort()
    resolved = failed = 0
    for ip in candidates[:batch]:
        try:
            data = lookup(ip, now)
            cache[ip] = data
            record = state['records'].get(ip)
            if record:
                record.update({key: data[key] for key in ('owner', 'country', 'asn')})
                record['origin_enriched_at'] = now.isoformat()
            retries.pop(ip, None)
            resolved += 1
        except Exception:
            # A temporary registry limit/failure is neutral: retry later and do
            # not change the block classification or infer malicious intent.
            cache[ip] = {'owner': 'lookup unavailable', 'country': '—', 'asn': '—',
                         'expires': (now + timedelta(seconds=retry_seconds)).isoformat()}
            retries[ip] = (now + timedelta(seconds=retry_seconds)).isoformat()
            failed += 1
        time.sleep(delay)

    progress.update({'last_run': now.isoformat(), 'resolved': resolved, 'failed': failed,
                     'remaining_estimate': max(0, len(candidates) - resolved)})
    write_json(CACHE, cache)
    write_json(STATE, state)
    write_json(ENRICH_STATE, progress)
    print(json.dumps({'resolved': resolved, 'failed': failed,
                      'remaining_estimate': progress['remaining_estimate']}))


if __name__ == '__main__':
    main()
