# Firewall ipset blocking (crawler-guard)

crawler-guard enforces its hard blocks (permanent, instant-block, subnet floods)
at the **kernel firewall** via ipset + iptables, instead of nginx 429s. This is
redirect-proof (the old nginx `limit_req` was bypassed by http->https 301s),
costs almost nothing, and works on **all vhosts** including non-Cloudflare domains.

## How it works

- `pressure_429.py` (runs every ~30s via systemd timer) reads the control-plane
  state and syncs two ipsets to match every blocked IP/CIDR:
  - `crawlerguard-v4` (hash:net, IPv4)
  - `crawlerguard-v6` (hash:net, IPv6)
- It uses an atomic temp-set + `ipset swap` so the live set never flickers.
- It also self-heals the standing iptables DROP rule each run (idempotent `-C`
  then `-A`), so the rule survives reboots without external persistence — the
  same self-healing model the ipdeny/countryblocker framework uses on these hosts.
- Manual, always-on entries: put one IP or CIDR per line in
  `/etc/crawler-guard/hard-block.list` (merged into the set every sync).
- Trusted IPs are never added (they aren't block records to begin with).

## One-time setup (per server)

```sh
# create the sets (hash:net supports both single IPs and CIDRs)
ipset create crawlerguard-v4 hash:net family inet  maxelem 100000 -exist
ipset create crawlerguard-v6 hash:net family inet6 maxelem 100000 -exist

# standing DROP rules (pressure_429.py also ensures these each run)
iptables  -A INPUT -m set --match-set crawlerguard-v4 src -j DROP \
  -m comment --comment "crawler-guard block"
ip6tables -A INPUT -m set --match-set crawlerguard-v6 src -j DROP \
  -m comment --comment "crawler-guard block"

mkdir -p /etc/crawler-guard
: > /etc/crawler-guard/hard-block.list   # optional manual entries
```

Rule placement: append (`-A`) so it lands **after** the established-connection
ACCEPT and the trusted/office ACCEPT rules, matching the country-block DROPs.

## Inspect / operate

```sh
ipset list crawlerguard-v4 | head            # entries + count
iptables -L INPUT -n -v | grep crawlerguard  # DROP rule + packet counter
ipset test crawlerguard-v4 <ip>              # is an IP blocked?
```

To manually block a range immediately, add it to
`/etc/crawler-guard/hard-block.list` (it's picked up on the next sync), or for an
instant manual drop: `ipset add crawlerguard-v4 <ip-or-cidr>`.

## Layers (for reference)

- **Firewall ipset DROP** — hard blocks (permanent / instant / subnet floods). Kernel-level.
- **nginx rate-limit zones** — throttle (429/delay) legit-but-heavy crawlers
  (badbots, betterbots, normal) and scanner paths (`scanners_clean_v1`). Not hard drops.
- **Cloudflare block rule** — for the CF-proxied domain(s) only (digisteden.nl / trainthetrainers.nl).
- **fail2ban Apache-404 jail** — independent 404-flood banning at iptables (also present).
