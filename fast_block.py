#!/usr/bin/env python3
"""Fast-path spike blocker (runs every ~10s).

Detects fresh spikes far quicker than the 30s full pipeline:
  1. Runs light_monitor to refresh latest.json + per-IP state from the log tail.
  2. For a locally-detected instant spike, reuses or queries ip-lookup.net and
     DROPs it at the kernel firewall only after a verified non-residential
     classification. Residential or unverified addresses are deferred to avoid
     a false-positive permanent firewall ban.
  3. Merges manual entries from /etc/crawler-guard/hard-block.list.

This is the direct-domain fast lane. The 30s pipeline (crawler_control) still owns
the escalation ladder, Cloudflare edge blocking, and the dashboard. Trusted IPs are
never candidates (light_monitor filters them), so they are never added here.

Usage: fast_block.py <config.env>
"""
import ipaddress
import json
import subprocess
import sys
from pathlib import Path

from ip_lookup import lookup_public_ip, is_verified_ip_lookup, is_verified_residential
from plesk_trust import refresh as refresh_plesk_trust, overlaps as overlaps_plesk_trust

BASE = Path('/opt/scripts/crawler-guard')
STATE = BASE / 'state'
HARD_BLOCK = Path('/etc/crawler-guard/hard-block.list')
IPSET_V4 = 'crawlerguard-v4'
IPSET_V6 = 'crawlerguard-v6'


def env(path):
    d = {}
    for raw in Path(path).read_text().splitlines():
        s = raw.strip()
        if s and not s.startswith('#') and '=' in s:
            k, v = s.split('=', 1)
            d[k.strip()] = v.strip()
    return d


def normalise_host(host):
    return str(host or '').strip().lower().rstrip('.').split(':', 1)[0]


def excluded_hosts(config):
    return {normalise_host(host) for host in config.get('EXCLUDED_HOSTS', '').split(',')
            if normalise_host(host)}


def exclusively_excluded(record, hosts):
    values = record.get('domains') or [record.get('domain')]
    if isinstance(values, str):
        values = [values]
    domains = {normalise_host(value) for value in values if normalise_host(value) and normalise_host(value) != '—'}
    return bool(hosts and domains and domains <= hosts)


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def read_json(p, default):
    try:
        return json.loads(Path(p).read_text())
    except Exception:
        return default


def read_networks(path_value):
    networks = []
    if not path_value:
        return networks
    path = Path(path_value)
    if not path.exists():
        return networks
    for raw in path.read_text().splitlines():
        s = raw.strip()
        if s and not s.startswith('#'):
            try:
                networks.append(ipaddress.ip_network(s.split()[0].rstrip(';'), strict=False))
            except ValueError:
                pass
    return networks


def in_networks(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == network.version and address in network for network in networks)


def is_loopback_value(ip):
    try:
        value = ipaddress.ip_network(ip, strict=False) if '/' in str(ip) else ipaddress.ip_address(ip)
        return value.is_loopback if hasattr(value, 'is_loopback') else False
    except ValueError:
        return False


def network_overlaps_residential(value, networks):
    try:
        target = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return any(target.version == network.version and (target.subnet_of(network) or network.subnet_of(target)) for network in networks)


def load_residential_asns(value):
    return {item.strip().upper().removeprefix('AS') for item in (value or '').split(',') if item.strip()}


def is_residential_asn(asn, asns):
    value = str(asn or '').upper().removeprefix('AS').strip()
    return bool(value) and value in asns


def load_owner_patterns(path_value):
    if not path_value:
        return []
    path = Path(path_value)
    if not path.exists():
        return []
    return [line.strip().lower() for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def is_residential_owner(owner, patterns):
    value = str(owner or '').lower()
    return bool(value) and any(pattern in value for pattern in patterns)


def api_allows_automatic_hard_block(ip):
    """Require a verified non-residential API result before fast firewall DROP."""
    try:
        data, _cached = lookup_public_ip(
            ip, STATE / 'owner-cache.json', STATE / 'ip-intelligence-cache.json')
    except Exception:
        return False
    return is_verified_ip_lookup(data) and not is_verified_residential(data)


def sync_ipsets(entries):
    """Add entries to the live ipsets (additive fast path; the 30s pressure_429
    run does the full authoritative rebuild incl. removals). Ensures the standing
    iptables DROP rule exists."""
    v4, v6 = [], []
    for e in entries:
        e = str(e).strip()
        if not e:
            continue
        try:
            net = ipaddress.ip_network(e, strict=False)
        except ValueError:
            continue
        (v6 if net.version == 6 else v4).append(str(net))
    for setname, family, members, iptcmd in (
            (IPSET_V4, 'inet', v4, 'iptables'), (IPSET_V6, 'inet6', v6, 'ip6tables')):
        run(['ipset', 'create', setname, 'hash:net', 'family', family,
             'maxelem', '100000', '-exist'])
        for m in members:
            run(['ipset', 'add', setname, m, '-exist'])
        check = run([iptcmd, '-C', 'INPUT', '-m', 'set', '--match-set', setname, 'src',
                     '-j', 'DROP', '-m', 'comment', '--comment', 'crawler-guard block'])
        if check.returncode != 0:
            run([iptcmd, '-A', 'INPUT', '-m', 'set', '--match-set', setname, 'src',
                 '-j', 'DROP', '-m', 'comment', '--comment', 'crawler-guard block'])


def main():
    config_path = sys.argv[1] if len(sys.argv) > 1 else '/etc/digisteden-crawler-guard/crawler-guard.env'
    c = env(config_path)
    if c.get('TOOLING_ENABLED', 'on').lower() != 'on':
        # A disabled tool must have no dynamic firewall enforcement.
        sync_ipsets(set())
        return
    instant_req = int(c.get('INSTANT_REQ_THRESHOLD', '60'))
    instant_404 = int(c.get('INSTANT_404_THRESHOLD', '60'))
    residential_ranges = read_networks(c.get('RESIDENTIAL_NETWORKS_FILE'))
    residential_owner_patterns = load_owner_patterns(c.get('RESIDENTIAL_OWNER_PATTERNS_FILE'))
    residential_asns = load_residential_asns(c.get('RESIDENTIAL_ASN_LIST'))
    owner_cache = read_json(STATE / 'owner-cache.json', {})
    intelligence_cache = read_json(STATE / 'ip-intelligence-cache.json', {})
    host_exclusions = excluded_hosts(c)
    plesk_networks, _plesk_include_changed = refresh_plesk_trust(c)

    # 1. Refresh detection from the log tail.
    latest_tmp = STATE / 'latest.json.fast'
    r = run([str(BASE / 'light_monitor.py'), config_path,
             str(STATE / 'light-monitor-state.json'), str(latest_tmp),
             str(STATE / 'slow-candidates.json')])
    if r.returncode == 0 and latest_tmp.exists():
        latest_tmp.replace(STATE / 'latest.json')
    latest = read_json(STATE / 'latest.json', {})

    block = set()
    # instant-block + rate/404 spikes from the fresh window
    for cand in latest.get('local_candidates', []):
        if exclusively_excluded(cand, host_exclusions):
            continue
        ip = cand.get('ip')
        owner_data = owner_cache.get(ip, {})
        if not ip or overlaps_plesk_trust(ip, plesk_networks) or is_loopback_value(ip) or in_networks(ip, residential_ranges) or is_residential_owner(owner_data.get('owner'), residential_owner_patterns) or is_residential_asn(owner_data.get('asn'), residential_asns):
            continue
        if (cand.get('instant_block')
                or (instant_req and cand.get('requests', 0) >= instant_req)
                or (instant_404 and cand.get('not_found', 0) >= instant_404)):
            # Fresh behavior spikes must complete the cached/fresh ip-lookup
            # check before the fast path can add an automatic firewall DROP.
            if api_allows_automatic_hard_block(ip):
                block.add(ip)
    # distributed subnet floods
    for cand in latest.get('subnet_candidates', []):
        if exclusively_excluded(cand, host_exclusions):
            continue
        if cand.get('subnet') and not overlaps_plesk_trust(cand['subnet'], plesk_networks) and not network_overlaps_residential(cand['subnet'], residential_ranges):
            block.add(cand['subnet'])
    # already-permanent records
    for ip, rec in read_json(STATE / 'control-state.json', {}).get('records', {}).items():
        if exclusively_excluded(rec, host_exclusions):
            continue
        if overlaps_plesk_trust(ip, plesk_networks):
            continue
        if is_verified_residential(intelligence_cache.get(ip, {})):
            continue
        owner_data = owner_cache.get(ip, {})
        owner = owner_data.get('owner', rec.get('owner'))
        asn = owner_data.get('asn', rec.get('asn'))
        if (rec.get('permanent') or rec.get('instant_block')) and not is_loopback_value(ip) and not in_networks(ip, residential_ranges) and not is_residential_owner(owner, residential_owner_patterns) and not is_residential_asn(asn, residential_asns):
            block.add(ip)
    # manual entries
    if HARD_BLOCK.exists():
        for ln in HARD_BLOCK.read_text().splitlines():
            s = ln.strip()
            if s and not s.startswith('#') and not overlaps_plesk_trust(s.split()[0], plesk_networks):
                block.add(s.split()[0])

    # Reconcile even when no candidate remains, so a newly Plesk-trusted IP is
    # removed from the live firewall set on this fast cycle.
    sync_ipsets(block)


if __name__ == '__main__':
    main()
