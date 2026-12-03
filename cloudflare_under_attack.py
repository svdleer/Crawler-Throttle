#!/usr/bin/env python3
"""Automatically toggle Cloudflare Under Attack Mode for configured zones.

Policy (with hysteresis):
- Enable `under_attack` only after 5 continuous minutes at/above load 15.
- Keep it enabled while load remains 10 or above.
- Restore the zone's prior security level only after load falls below 10.

The controller stores durable state under crawler-guard/state so a restart cannot
cause a daytime flip/flop. It dials Cloudflare's documented anycast API IPs
without DNS, while retaining SNI and certificate validation for api.cloudflare.com.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE = Path('/opt/scripts/crawler-guard')
STATE = BASE / 'state/cloudflare-under-attack.json'
API_HOST = 'api.cloudflare.com'
API_IPS_DEFAULT = '104.19.192.29,104.19.192.174,104.19.192.175,104.19.192.176,104.19.192.177'


def env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            values[key.strip()] = value.strip()
    return values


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


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def api_request(ip: str, path: str, method: str, payload, token: str, timeout: int):
    """HTTPS request dialed at fixed IP with real Cloudflare SNI/cert validation."""
    context = ssl.create_default_context()
    raw = socket.create_connection((ip, 443), timeout=timeout)
    try:
        tls = context.wrap_socket(raw, server_hostname=API_HOST)
        connection = http.client.HTTPSConnection(API_HOST, 443, timeout=timeout)
        connection.sock = tls
        headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}
        body = json.dumps(payload).encode() if payload is not None else None
        connection.request(method, '/client/v4' + path, body=body, headers=headers)
        response = connection.getresponse()
        data = json.loads(response.read().decode())
        connection.close()
        if not data.get('success', False):
            raise RuntimeError(data.get('errors'))
        return data['result']
    finally:
        try:
            raw.close()
        except Exception:
            pass


def cf_request(config: dict[str, str], path: str, method: str = 'GET', payload=None):
    token = Path(config['CF_API_TOKEN_FILE']).read_text().strip()
    ips = [x.strip() for x in config.get('CF_API_IPS', API_IPS_DEFAULT).split(',') if x.strip()]
    attempts = int(config.get('CF_RETRY_ATTEMPTS', '4'))
    timeout = int(config.get('CF_API_TIMEOUT', '20'))
    last_error = None
    for attempt in range(attempts):
        try:
            return api_request(ips[attempt % len(ips)], path, method, payload, token, timeout)
        except Exception as error:
            last_error = error
    raise RuntimeError(f'Cloudflare request failed after {attempts} attempts: {last_error}')


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def zone_ids(config: dict[str, str]) -> list[str]:
    raw = config.get('CF_UNDER_ATTACK_ZONE_IDS', config.get('CF_ZONE_ID', ''))
    return [zone.strip() for zone in raw.split(',') if zone.strip()]


def main() -> None:
    config_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('/etc/digisteden-crawler-guard/crawler-guard.env')
    config = env(config_path)
    if config.get('CF_UNDER_ATTACK_ENABLED', 'off').lower() not in {'on', 'true', '1', 'apply'}:
        return
    if not config.get('CF_API_TOKEN_FILE'):
        raise RuntimeError('CF_API_TOKEN_FILE is required')

    high = float(config.get('CF_UNDER_ATTACK_LOAD_HIGH', '15'))
    low = float(config.get('CF_UNDER_ATTACK_LOAD_LOW', '10'))
    sustain = int(config.get('CF_UNDER_ATTACK_SUSTAIN_SECONDS', '300'))
    restore_default = config.get('CF_UNDER_ATTACK_RESTORE_LEVEL', 'medium')
    if not low < high:
        raise ValueError('CF_UNDER_ATTACK_LOAD_LOW must be below LOAD_HIGH')

    load = float(Path('/proc/loadavg').read_text().split()[0])
    current = utcnow()
    state = read_json(STATE, {'zones': {}})
    state.setdefault('zones', {})

    for zone in zone_ids(config):
        entry = state['zones'].setdefault(zone, {})
        level = cf_request(config, f'/zones/{zone}/settings/security_level').get('value')
        high_since = parse_time(entry.get('high_since'))
        managed = bool(entry.get('managed_under_attack'))

        if load >= high:
            if high_since is None:
                entry['high_since'] = current.isoformat()
                high_since = current
            if (current - high_since).total_seconds() >= sustain and level != 'under_attack':
                entry['restore_level'] = entry.get('restore_level') or level or restore_default
                cf_request(config, f'/zones/{zone}/settings/security_level', 'PATCH', {'value': 'under_attack'})
                entry['managed_under_attack'] = True
                entry['enabled_at'] = current.isoformat()
                level = 'under_attack'
        else:
            # The high period must be continuous; 10–15 holds a currently active
            # attack mode but does not continue accumulating the five-minute timer.
            entry['high_since'] = None

        if load < low and (managed or level == 'under_attack'):
            restore = entry.get('restore_level') or restore_default
            cf_request(config, f'/zones/{zone}/settings/security_level', 'PATCH', {'value': restore})
            entry['managed_under_attack'] = False
            entry['disabled_at'] = current.isoformat()
            entry['restore_level'] = restore
            level = restore

        entry['last_level'] = level
        entry['last_load'] = load
        entry['checked_at'] = current.isoformat()

    write_json(STATE, state)


if __name__ == '__main__':
    main()
