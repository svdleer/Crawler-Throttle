#!/usr/bin/env python3
"""Generate a normal-Nginx temporary 429 map from real server pressure.

PHP-FPM aware, with two modes selected by config:

  * Single-pool mode (Digistad): watch one PHP service + named pool.
      PRESSURE_PHP_SERVICE=plesk-php84-fpm.service
      PRESSURE_PHP_POOL=digisteden.nl
      pressure = load>PRESSURE_LOAD AND pool_workers>=PRESSURE_POOL_MIN AND idle==0

  * Aggregate mode (Iris): sum active/idle across many PHP services (per-domain
    pools). Set PRESSURE_PHP_POOL empty and list services in PRESSURE_PHP_SERVICES.
      PRESSURE_PHP_SERVICES=plesk-php74-fpm.service,plesk-php80-fpm.service,...
      pressure = load>PRESSURE_LOAD AND total_active>=PRESSURE_ACTIVE_MIN AND total_idle==0

If no PHP services can be read, falls back to a pure load gate (>=PRESSURE_LOAD).

Under pressure, detected crawler IPs from the control-plane state are written to
the nginx pressure-429 map so the pressure429 limit_req zone throttles them.
Config file path is argv[1] (defaults to the digisteden path).
"""
import fcntl, json, re, subprocess, sys, time
from pathlib import Path

from ip_lookup import is_verified_residential
from plesk_trust import refresh as refresh_plesk_trust, overlaps as overlaps_plesk_trust
try:
    from cpu_pressure import at_or_above, cpu_pressure, psi_threshold
except ImportError:  # cpu_pressure.py not deployed on this host yet: PSI rule off
    def cpu_pressure(): return None
    def psi_threshold(_config, _key): return 0.0
    def at_or_above(*_args): return False

BASE = Path('/opt/scripts/crawler-guard')
STATE = BASE / 'state/pressure-429.json'
LOCK = Path('/run/lock/crawler-guard-pressure-429.lock')
OUT = Path('/etc/nginx/pressure-429.map')
# Optional file of manually-maintained hard-block entries (one IP/CIDR per line).
# These are merged into the firewall ipset every sync so they always persist.
HARD_BLOCK = Path('/etc/crawler-guard/hard-block.list')
# ipset names carrying the crawler-guard firewall DROP list (v4/v6). iptables has
# a standing rule: -m set --match-set <name> src -j DROP.
IPSET_V4 = 'crawlerguard-v4'
IPSET_V6 = 'crawlerguard-v6'


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def sync_ipsets(entries):
    """Atomically sync the crawler-guard ipsets to exactly `entries` (IPs+CIDRs).

    Uses a temp set + swap so the live set is never empty mid-update. Splits v4/v6
    by presence of ':'. Silently skips if ipset is unavailable.
    """
    import ipaddress as _ip
    v4, v6 = [], []
    for e in entries:
        e = e.strip()
        if not e:
            continue
        try:
            net = _ip.ip_network(e, strict=False)
        except ValueError:
            continue
        (v6 if net.version == 6 else v4).append(str(net))
    for setname, family, members, iptcmd in (
        (IPSET_V4, 'inet', v4, 'iptables'), (IPSET_V6, 'inet6', v6, 'ip6tables')):
        tmp = setname + '-tmp'
        # ensure the live set exists (created at install; recreate defensively)
        _run(['ipset', 'create', setname, 'hash:net', 'family', family, 'maxelem', '100000', '-exist'])
        _run(['ipset', 'destroy', tmp])
        r = _run(['ipset', 'create', tmp, 'hash:net', 'family', family, 'maxelem', '100000', '-exist'])
        if r.returncode != 0:
            continue
        for m in members:
            _run(['ipset', 'add', tmp, m, '-exist'])
        _run(['ipset', 'swap', tmp, setname])
        _run(['ipset', 'destroy', tmp])
        # Ensure the standing DROP rule exists (idempotent; self-heals after reboot
        # since no external iptables persistence is configured on these hosts).
        check = _run([iptcmd, '-C', 'INPUT', '-m', 'set', '--match-set', setname, 'src',
                      '-j', 'DROP', '-m', 'comment', '--comment', 'crawler-guard block'])
        if check.returncode != 0:
            _run([iptcmd, '-A', 'INPUT', '-m', 'set', '--match-set', setname, 'src',
                  '-j', 'DROP', '-m', 'comment', '--comment', 'crawler-guard block'])


def env(path: Path) -> dict:
    d = {}
    if not path.exists():
        return d
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if line and not line.startswith('#') and '=' in line:
            k, v = line.split('=', 1)
            d[k.strip()] = v.strip()
    return d


def normalise_host(host) -> str:
    return str(host or '').strip().lower().rstrip('.').split(':', 1)[0]


def excluded_hosts(config: dict) -> set[str]:
    return {normalise_host(host) for host in config.get('EXCLUDED_HOSTS', '').split(',')
            if normalise_host(host)}


def exclusively_excluded(record: dict, hosts: set[str]) -> bool:
    values = record.get('domains') or [record.get('domain')]
    if isinstance(values, str):
        values = [values]
    domains = {normalise_host(value) for value in values if normalise_host(value) and normalise_host(value) != '—'}
    return bool(hosts and domains and domains <= hosts)


def read_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def load_networks(path_value: str | None):
    networks = []
    if not path_value:
        return networks
    path = Path(path_value)
    if not path.exists():
        return networks
    import ipaddress
    for raw in path.read_text().splitlines():
        s = raw.strip()
        if s and not s.startswith('#'):
            try:
                networks.append(ipaddress.ip_network(s.split()[0].rstrip(';'), strict=False))
            except ValueError:
                pass
    return networks


def in_networks(ip: str, networks) -> bool:
    import ipaddress
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == network.version and address in network for network in networks)


def is_loopback_value(ip: str) -> bool:
    import ipaddress
    try:
        value = ipaddress.ip_network(ip, strict=False) if '/' in ip else ipaddress.ip_address(ip)
        return value.is_loopback if hasattr(value, 'is_loopback') else False
    except ValueError:
        return False


def load_owner_patterns(path_value: str | None):
    if not path_value:
        return []
    path = Path(path_value)
    if not path.exists():
        return []
    return [line.strip().lower() for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def load_residential_asns(value: str | None):
    return {item.strip().upper().removeprefix('AS') for item in (value or '').split(',') if item.strip()}


def is_residential_asn(asn: str | None, asns) -> bool:
    value = str(asn or '').upper().removeprefix('AS').strip()
    return bool(value) and value in asns


def is_residential_owner(owner: str | None, patterns) -> bool:
    value = str(owner or '').lower()
    return bool(value) and any(pattern in value for pattern in patterns)


def service_status(service: str):
    """Return (active, idle, raw_text) for a PHP-FPM systemd service, best effort."""
    try:
        t = subprocess.check_output(
            ['systemctl', 'status', service, '--no-pager', '-n', '0'],
            text=True, stderr=subprocess.STDOUT)
    except Exception:
        return 0, 0, ''
    m = re.search(r'Processes active:\s*(\d+), idle:\s*(\d+)', t)
    a, i = (int(m.group(1)), int(m.group(2))) if m else (0, 0)
    return a, i, t


def compute_pressure(cfg: dict, load: float, psi_high: bool = False):
    """Return (pressure_bool, metrics_dict).

    The CPU condition is "load above PRESSURE_LOAD" OR psi_high (CPU pressure
    rule, see psi_state()). The PHP pool conditions are unchanged and still
    required, so CPU pressure alone never activates the throttle.
    """
    load_threshold = float(cfg.get('PRESSURE_LOAD', cfg.get('LOAD_THRESHOLD', '10')))
    pool = cfg.get('PRESSURE_PHP_POOL', 'digisteden.nl').strip()

    if pool:
        # Single-pool mode (Digistad).
        service = cfg.get('PRESSURE_PHP_SERVICE', 'plesk-php84-fpm.service').strip()
        pool_min = int(cfg.get('PRESSURE_POOL_MIN', '12'))
        active, idle, raw = service_status(service)
        pool_workers = len(re.findall(r'php-fpm: pool ' + re.escape(pool), raw)) if raw else 0
        cpu_high = load > load_threshold or psi_high
        pressure = cpu_high and pool_workers >= pool_min and idle == 0
        return pressure, {'mode': 'single-pool', 'service': service, 'pool': pool,
                          'active': active, 'idle': idle, 'pool_workers': pool_workers,
                          'trigger': trigger_name(pressure, load > load_threshold, psi_high)}

    # Aggregate mode (Iris): sum across many PHP-FPM services.
    services = [s.strip() for s in cfg.get('PRESSURE_PHP_SERVICES', '').split(',') if s.strip()]
    active_min = int(cfg.get('PRESSURE_ACTIVE_MIN', '20'))
    if not services:
        # No services configured/readable: pure load gate.
        pressure = load >= load_threshold or psi_high
        return pressure, {'mode': 'load-only', 'active': 0, 'idle': 0,
                          'trigger': trigger_name(pressure, load >= load_threshold, psi_high)}
    total_active = total_idle = 0
    read_any = False
    for svc in services:
        a, i, raw = service_status(svc)
        if raw:
            read_any = True
        total_active += a
        total_idle += i
    if not read_any:
        pressure = load >= load_threshold or psi_high
        return pressure, {'mode': 'load-only-fallback', 'active': 0, 'idle': 0,
                          'trigger': trigger_name(pressure, load >= load_threshold, psi_high)}
    pressure = (load > load_threshold or psi_high) and total_active >= active_min and total_idle == 0
    return pressure, {'mode': 'aggregate', 'services': len(services),
                      'active': total_active, 'idle': total_idle,
                      'trigger': trigger_name(pressure, load > load_threshold, psi_high)}


def trigger_name(pressure: bool, load_high: bool, psi_high: bool):
    """Which CPU signal caused an active pressure state (for the state file)."""
    if not pressure:
        return None
    return 'load+psi' if load_high and psi_high else ('psi' if psi_high else 'load')


def psi_state(cfg: dict, previous: dict, now: float):
    """CPU pressure rule with a hold time.

    psi_high becomes True when CPU pressure over the last 10 s reaches
    PRESSURE_PSI_AVG10 percent and stays True for PRESSURE_PSI_HOLD_SECONDS after
    the last reading at or above it, so a short dip does not flip the nginx map
    (and reload nginx) every 30 s. PRESSURE_PSI_AVG10 unset or 0 disables the rule.
    """
    psi = cpu_pressure()
    limit = psi_threshold(cfg, 'PRESSURE_PSI_AVG10')
    hold = int(cfg.get('PRESSURE_PSI_HOLD_SECONDS', '120'))
    until = float(previous.get('psi_high_until') or 0)
    if at_or_above(psi, 'avg10', limit):
        until = now + hold
    psi_high = limit > 0 and now < until
    return psi_high, {'psi_avg10': psi.get('avg10') if psi else None,
                      'psi_avg60': psi.get('avg60') if psi else None,
                      'psi_threshold': limit or None, 'psi_high': psi_high,
                      'psi_high_until': until if psi_high else None}


def main():
    config_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('/etc/digisteden-crawler-guard/crawler-guard.env')
    cfg = env(config_path)
    residential_ranges = load_networks(cfg.get('RESIDENTIAL_NETWORKS_FILE'))
    residential_owner_patterns = load_owner_patterns(cfg.get('RESIDENTIAL_OWNER_PATTERNS_FILE'))
    residential_asns = load_residential_asns(cfg.get('RESIDENTIAL_ASN_LIST'))
    owner_cache = read_json(BASE / 'state/owner-cache.json', {})
    intelligence_cache = read_json(BASE / 'state/ip-intelligence-cache.json', {})
    host_exclusions = excluded_hosts(cfg)
    plesk_networks, _plesk_include_changed = refresh_plesk_trust(cfg)
    with LOCK.open('w') as l:
        fcntl.flock(l, fcntl.LOCK_EX | fcntl.LOCK_NB)
        load = float(Path('/proc/loadavg').read_text().split()[0])
        tooling_enabled = cfg.get('TOOLING_ENABLED', 'on').lower() == 'on'
        psi_high, psi_metrics = psi_state(cfg, read_json(STATE, {}), time.time())
        pressure, metrics = compute_pressure(cfg, load, psi_high)
        metrics.update(psi_metrics)
        if not tooling_enabled:
            pressure = False
            metrics['mode'] = 'tooling_disabled'

        records = {} if not tooling_enabled else json.loads((BASE / 'state/control-state.json').read_text()).get('records', {})
        ips = []
        if pressure:
            for ip, r in records.items():
                if exclusively_excluded(r, host_exclusions):
                    continue
                if overlaps_plesk_trust(ip, plesk_networks):
                    continue
                if is_verified_residential(intelligence_cache.get(ip, {})):
                    continue
                if r.get('permanent'):
                    continue
                if r.get('reason') in ('google_services_noncloud_429_only',):
                    continue
                # Residential candidates remain on their normal clean-user lane;
                # never put them into the pressure 1r/m map. Reclassify from the
                # live owner cache too, so older records cannot bypass this guard.
                owner_data = owner_cache.get(ip, {})
                owner = owner_data.get('owner', r.get('owner'))
                asn = owner_data.get('asn', r.get('asn'))
                if (r.get('network_class') == 'residential'
                        or in_networks(ip, residential_ranges)
                        or is_residential_owner(owner, residential_owner_patterns)
                        or is_residential_asn(asn, residential_asns)):
                    continue
                # nginx `map $binary_remote_addr` matches exact addresses only;
                # skip subnet CIDR records (enforced via Cloudflare, not this map).
                if is_loopback_value(ip) or '/' in ip or r.get('is_subnet'):
                    continue
                ips.append(ip)

        lines = (['# Auto-generated temporary pressure 429 map; normal nginx http context.',
                  'map $binary_remote_addr $pressure_429_ip_match {',
                  '    default 0;']
                 + [f'    {ip} 1;' for ip in sorted(set(ips))]
                 + ['}'])
        new_map = '\n'.join(lines) + '\n'
        # Only rewrite + reload nginx when the map actually changed. Reloading nginx
        # every run (twice a minute) needlessly recycles all workers and adds load.
        map_changed = (not OUT.exists()) or OUT.read_text() != new_map
        if map_changed:
            tmp = OUT.with_suffix('.tmp')
            tmp.write_text(new_map)
            tmp.replace(OUT)

        # Firewall hard-block: permanent blocks, instant-block hits and subnet
        # floods are DROPped at the kernel via ipset (redirect-proof, cheap, works
        # on ALL vhosts incl. non-Cloudflare). crawler-guard maintains the sets;
        # iptables has a standing "-m set --match-set <set> src -j DROP" rule.
        # Manual entries live in HARD_BLOCK (one IP/CIDR per line, "# keep" trailer).
        hard = set()
        for ip, r in records.items():
            if exclusively_excluded(r, host_exclusions):
                continue
            if overlaps_plesk_trust(ip, plesk_networks):
                continue
            if is_verified_residential(intelligence_cache.get(ip, {})):
                continue
            if r.get('reason') in ('google_services_noncloud_429_only',):
                continue
            owner_data = owner_cache.get(ip, {})
            owner = owner_data.get('owner', r.get('owner'))
            asn = owner_data.get('asn', r.get('asn'))
            if (r.get('permanent') or r.get('instant_block') or 'instant_rate_or_404_flood' in str(r.get('reason', ''))) and not is_loopback_value(ip) and not in_networks(ip, residential_ranges) and not is_residential_owner(owner, residential_owner_patterns) and not is_residential_asn(asn, residential_asns):
                hard.add(ip)
        # Manual persistent entries (survive across syncs).
        if HARD_BLOCK.exists():
            for ln in HARD_BLOCK.read_text().splitlines():
                s = ln.strip()
                if s and not s.startswith('#') and not overlaps_plesk_trust(s.split()[0], plesk_networks):
                    hard.add(s.split()[0])
        sync_ipsets(hard)

        STATE.write_text(json.dumps({'load': load, 'pressure': pressure,
                                     'ip_count': len(set(ips)), 'hard_block_count': len(hard),
                                     'map_changed': map_changed, 'at': time.time(), **metrics}))
        # Reload nginx only when the pressure-429 map changed (rare), not every run.
        if map_changed:
            if subprocess.run(['nginx', '-t'], capture_output=True).returncode == 0:
                subprocess.run(['systemctl', 'reload', 'nginx'], check=False)


if __name__ == '__main__':
    main()
