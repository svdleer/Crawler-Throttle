# Crawler-guard: rule → action

Short overview of the current behavior on Digistad and Iris.

## 1. Check first

| Rule / event | Action |
|---|---|
| Source is `127.0.0.0/8` or `::1/128` | Ignore. Never block. |
| IP is in a trusted list | Do not count it as a crawler candidate. |
| Path starts with an `EXCLUDED_PREFIXES` path | Do not count it in crawler detection. |
| IP is residential/carrier according to range, owner, or ASN | **Report-only**. No crawler record, pressure 429, firewall block, or Cloudflare block. |

Residential traffic still receives the normal mobile/carrier Nginx lane: about `600 requests/minute` with delayed bursts. This is not a full trust bypass.

## 2. Traffic → action

| Signal | Threshold / rule | Action |
|---|---:|---|
| Many requests from one IP | `15 requests` and `5 unique URLs` in `60 seconds` | Candidate. Temporary ladder: `5 minutes` → `1 hour` → `2 hours`. Only then permanent. |
| Many requests from one IP | `60 requests` in 60 seconds | **Instant block**: skip the ladder; create a permanent crawler record and possibly add a firewall ipset entry. Residential remains report-only. |
| Many 404 responses from one IP | `60 HTTP 404s` in 60 seconds | **Instant block**: intended for scanners. Residential remains report-only. |
| Many IPs within one subnet | IPv4 `/24`: `60 requests / 4 IPs` | Subnet candidate. Do not automatically block if the subnet overlaps a residential range. |
| Many IPs within one subnet | IPv4 `/19`: `120 requests / 6 IPs` | Subnet candidate. Same residential rule. |
| Many IPs within one subnet | IPv4 `/16`: `300 requests / 10 IPs` | Subnet candidate. Same residential rule. |
| Many IPs within an IPv6 network | `/48`: `60 requests / 4 IPs`; `/32`: `300 / 10` | Subnet candidate. Residential overlap is skipped. |
| Slow periodic pattern | At least `4` intervals of `55–70 seconds` and at least `3` URLs | Dashboard alert only. No automatic block. |
| Broad/aggressive burst | At least `40` retained requests and `15` unique URLs | Pattern alert only. No automatic block. |

## 3. Temporary and permanent actions

| Event / status | Action |
|---|---|
| `temporary_403` | Temporary policy status. An actual Nginx 429 is generated only through the pressure map when server pressure is active. |
| `temporary_expired` | Remove the temporary status; the IP may be assessed again. |
| `permanent_block` | Permanent crawler record. Minimum approximately `18–24 hours`; release only during the Europe/Amsterdam night window `01:00–05:00`. |
| `permanent_expired` | Release the permanent record. |
| `residential_ignored` | Residential traffic detected; do not block. |
| `residential_unblocked` | Remove existing residential enforcement. |
| `unblocked` / dashboard **Delete** | Remove the current block. The IP may be detected again later. |
| `whitelisted` / dashboard **Whitelist** | Remove the current block and add the IP to the whitelist. Future detection is skipped. |
| `internal_unblocked` | Remove an internal/loopback record. |
| `tooling_disabled` | Crawler tooling off; crawler records and dynamic enforcement are cleared. |

## 4. Which protection is used?

| Condition | Protection / action |
|---|---|
| Normal, non-verified traffic | Nginx `normal_clean_v2`: about `100 requests/minute`. |
| Mobile UA or known carrier-CGNAT range | Nginx `mobile_clean_v1`: about `600 requests/minute` with delayed bursts. |
| Better-bot UA | One shared server bucket: load `<5` → `30r/s`; load `5–<15` → `10r/s`; load `>=15` → `2r/s`. |
| Scanner path | Nginx about `1 request/minute`, `burst=2`, `nodelay`. |
| Bad-bot UA | Separate stricter bad-bot zone, about `1 request/minute`, `burst=5`, `nodelay`. |
| PHP-FPM/server pressure | Non-permanent, non-residential IPs enter the pressure map: about `1 request/minute`. Residential IPs are skipped. |
| Permanent/instant/subnet abuse | Kernel firewall through `crawlerguard-v4` / `crawlerguard-v6` ipsets and iptables DROP. |
| Cloudflare dynamic burst | Digistad: `10 requests / 10 seconds / IP+colo`, mitigation `10 seconds`. Iris: `50 / 10 seconds`. |
| Load remains high | Under Attack: load `>=15` for `5 minutes` → on; hold between `10–15`; below `10` → off/restore. |

## 5. Recovery actions during server pressure

| Signal | Condition | Action |
|---|---|---|
| PHP-FPM saturated | Load `>10`, pool `>=15` workers, `idle=0`, `3` consecutive samples | Restart `plesk-php84-fpm.service`. Cooldown: `180 seconds`. |
| Long-running allowed SELECT | Allowed user/database, SQL starts with `SELECT`, query `>=30 seconds` | Kill the query always, even without overload. In dry-run, log `WOULD_KILL` only. |
| Long-running SELECT during overload | Load `>10`, MariaDB CPU `>70%`, `3` samples, query `>=60 seconds` | Kill the query when mode is `apply`. |

## 6. Lookup tables: what is used where?

| Lookup / file | Used by | Meaning |
|---|---|---|
| `TRUSTED_LISTS` | `light_monitor.py`, `crawler_control.py`, active Nginx config | Office, Google, Facebook/Meta, and known-good bot ranges. These sources are not treated as normal crawler candidates. |
| `/etc/crawler-guard/internal-exceptions.conf` | Python guards / trusted configuration | `127.0.0.0/8` and `::1/128`. Never block internal sources. |
| `/etc/nginx/carrier-cgnat.conf` | Nginx `geo $carrier_cgnat`; residential safety in Python | KPN, DELTA/Caiway, Vodafone, and Ziggo/shared-access ranges. Higher rate lane, not full trust. |
| `/etc/crawler-guard/residential-owner-patterns.conf` | `crawler_control.py`, `fast_block.py`, `pressure_429.py` | Owner text such as KPN, Ziggo, Vodafone, Odido, DELTA, Caiway, Telenet, and Proximus. Match = residential report-only. |
| `RESIDENTIAL_ASN_LIST` | `crawler_control.py`, `fast_block.py`, `pressure_429.py` | Consumer ASNs: `AS1136`, `AS33915`, `AS50266`, `AS15435`. |
| `owner-cache.json` | `crawler_control.py`, `fast_block.py`, `pressure_429.py` | Cached RDAP/WHOIS owner, ASN, and country information. |
| `GOOGLE_NONCLOUD_LIST` | `crawler_control.py` | Non-cloud Google ranges. Action: at most 429, no IP block. |
| `/etc/crawler-guard/hard-block.list` | `fast_block.py`, `pressure_429.py` | Manual IPs/CIDRs. Added permanently to the firewall ipset. |
| `/etc/nginx/office-exceptions.conf` | Nginx trusted geo | Office/administration IPs; no normal Nginx rate limit. |
| `/etc/nginx/google-special-crawlers.conf` | Nginx trusted geo and Python trusted lists | Google ranges treated as known good. |
| `/etc/nginx/facebook-crawlers.conf` | Nginx trusted geo and Python trusted lists | Meta/Facebook ranges. |
| `/etc/nginx/known-good-bots.conf` | Nginx trusted geo and Python trusted lists | Other known-good bot ranges. |
| `/etc/nginx/pressure-429.map` | Nginx | Generated exact-IP list for temporary pressure 429s. |
| `/etc/nginx/betterbot-rate-state.conf` | Nginx | Generated choice: low, normal, or high better-bot rate. |
| `better-bot UA map` | Nginx | Ahrefs, Amazonbot, Applebot, DotBot, and ExaSearchBot. Semrush remains in bad-bot. |
| Cloudflare ruleset/rule IDs | `crawler_control.py`, Cloudflare scripts | Cloudflare permanent block, rate-limit, and Under Attack actions. |
| Active Fail2ban jails | `crawler_control.py` for Delete/Whitelist | Unban an exact IP from web/crawler jails. SSH/mail/FTP/panel jails are not cleared. |

## 7. Important difference

- **Detection** means: the IP appears in `latest.json` or the dashboard.
- **Candidate** means: the IP is allowed to proceed to the policy controller.
- **Temporary policy** does not automatically mean an immediate 429.
- **Firewall DROP** is a hard block.
- **Nginx/Cloudflare rate limiting** is a delay or 429.
- **Residential** is report-only and should not receive a crawler record or automatic block.

## Code sources

- Detection: `light_monitor.py`
- Fast firewall path: `fast_block.py`
- Policy/escalation: `crawler_control.py`
- Pressure map and ipsets: `pressure_429.py`
- Better bots: `nginx-betterbot-aggregate.conf`, `betterbot_rate.py`
- Scanner paths: `nginx-scanner-block.conf`
- Mobile/carrier lane: `nginx-mobile-cgnat-rate-limit.conf`
- Dashboard labels: `build_dashboard_summary.py`, `render_status.py`

## 8. ip-lookup.net reputation

Reputation is used only **after** an IP already qualifies as a normal local crawler candidate. Trusted IPs, Google, loopback, residential/mobile/carrier IPs, and subnet candidates are never automatically escalated by reputation.

| Reputation result | Action |
|---|---|
| Risk `< 50` and no `challenge` verdict | Normal ladder: 5 min → 1 hour → 2 hours. |
| Risk `>= 50` or verdict `challenge` | A new candidate starts at level 2: 1 hour. |
| Risk `>= 75` + `known_abuser=true` + threat `high`/`critical` | Immediate permanent block, only when the IP is already a behavior-based local crawler candidate. |
| Proxy/VPN/Tor/datacenter alone | Information only; never enough by itself to block. |

ip-lookup.net results are cached per IP for 24 hours. Reputation is additional evidence, not a replacement for existing behavior detection.
A controller run performs at most 12 fresh reputation lookups; each target-IP result stays cached for 24 hours.

An ip-lookup.net provider-approved proxy may be used. Its URL is stored only in `/etc/crawler-guard/ip-lookup-proxy.url` with `0600` permissions and never in this repository. Fresh proxy lookups are paced at least 5 seconds apart per server and cached per target IP for 24 hours.