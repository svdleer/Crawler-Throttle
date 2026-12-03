# Crawler-guard: regel → actie

Korte uitleg van de huidige werking op Digistad en Iris.

## 1. Eerst controleren

| Regel / gebeurtenis | Actie |
|---|---|
| Bron is `127.0.0.0/8` of `::1/128` | Negeren. Nooit blokkeren. |
| IP staat in een trusted-list | Niet als crawler-kandidaat tellen. |
| Pad begint met een `EXCLUDED_PREFIXES`-pad | Niet meetellen in de crawler-detectie. |
| IP is residential/carrier volgens range, owner of ASN | **Report-only**. Geen crawler-record, geen pressure-429, geen firewall-block, geen Cloudflare-block. |

Residential verkeer krijgt in Nginx wel de normale mobiele/carrier-lane. Dat is ongeveer `600 requests/minuut`, met vertraagde burst. Dit is geen volledige trust-bypass.

## 2. Verkeer → actie

| Signaal | Drempel / regel | Actie |
|---|---:|---|
| Veel requests vanaf één IP | `15 requests` én `5 unieke URL's` in `60 seconden` | Kandidaat. Tijdelijke ladder: `5 minuten` → `1 uur` → `2 uur`. Daarna pas permanent. |
| Veel requests vanaf één IP | `60 requests` in 60 seconden | **Instant block**: ladder overslaan; permanent crawler-record en mogelijk firewall-ipset. Residential blijft report-only. |
| Veel 404's vanaf één IP | `60 HTTP 404's` in 60 seconden | **Instant block**: bedoeld voor scanners. Residential blijft report-only. |
| Veel IP's binnen één subnet | IPv4 `/24`: `60 requests / 4 IP's` | Subnet-kandidaat. Niet automatisch blokkeren als het subnet residential overlap heeft. |
| Veel IP's binnen één subnet | IPv4 `/19`: `120 requests / 6 IP's` | Subnet-kandidaat. Zelfde residential-regel. |
| Veel IP's binnen één subnet | IPv4 `/16`: `300 requests / 10 IP's` | Subnet-kandidaat. Zelfde residential-regel. |
| Veel IP's binnen IPv6-netwerk | `/48`: `60 requests / 4 IP's`; `/32`: `300 / 10` | Subnet-kandidaat. Residential overlap wordt overgeslagen. |
| Langzaam periodiek patroon | Minstens `4` intervallen van `55–70 seconden` en minstens `3` URL's | Alleen melding in dashboard. Geen automatische blockactie. |
| Brede/agressieve burst | Minstens `40` bewaarde requests en `15` unieke URL's | Alleen patroonmelding. Geen automatische blockactie. |

## 3. Tijdelijke en permanente acties

| Event / status | Actie |
|---|---|
| `temporary_403` | Tijdelijke policy-status. De feitelijke Nginx-429 komt alleen via de pressure-map als serverdruk actief is. |
| `temporary_expired` | Tijdelijke status verwijderen; IP mag opnieuw worden beoordeeld. |
| `permanent_block` | Permanent crawler-record. Minimum ongeveer `18–24 uur`; vrijgave alleen in de nachtelijke Europe/Amsterdam-window `01:00–05:00`. |
| `permanent_expired` | Permanent record vrijgeven. |
| `residential_ignored` | Residential verkeer gezien; niets blokkeren. |
| `residential_unblocked` | Bestaande residential enforcement verwijderen. |
| `unblocked` / dashboard **Delete** | Huidige block verwijderen. IP kan later opnieuw kandidaat worden. |
| `whitelisted` / dashboard **Whitelist** | Huidige block verwijderen én IP in de whitelist zetten. Toekomstige detectie wordt overgeslagen. |
| `internal_unblocked` | Loopback/internal record verwijderen. |
| `tooling_disabled` | Crawler-tooling uit; crawler-records en dynamische enforcement worden gewist. |

## 4. Welke bescherming wordt gebruikt?

| Voorwaarde | Bescherming / actie |
|---|---|
| Normale, niet-verified traffic | Nginx `normal_clean_v2`: ongeveer `100 requests/minuut`. |
| Mobiele UA of bekende carrier-CGNAT-range | Nginx `mobile_clean_v1`: ongeveer `600 requests/minuut`, delayed burst. |
| Better-bot UA | Eén gedeelde server-bucket: load `<5` → `30r/s`; load `5–<15` → `10r/s`; load `>=15` → `2r/s`. |
| Scanner-pad | Nginx ongeveer `1r/minuut`, `burst=2`, `nodelay`. |
| Bad-bot UA | Aparte strengere bad-bot-zone, ongeveer `1r/minuut`, `burst=5`, `nodelay`. |
| PHP-FPM/serverdruk | Niet-permanente niet-residential IP's naar pressure-map: ongeveer `1r/minuut`. Residential wordt hier overgeslagen. |
| Permanent/instant/subnet-abuse | Kernel firewall via `crawlerguard-v4` / `crawlerguard-v6` ipset en iptables DROP. |
| Cloudflare dynamic burst | Digistad: `10 requests / 10 seconden / IP+colo`, mitigation `10 seconden`. Iris: `50 / 10 seconden`. |
| Load blijft hoog | Under Attack: load `>=15` gedurende `5 minuten` → aan; tussen `10–15` vasthouden; onder `10` → uit/herstellen. |

## 5. Herstelacties bij serverdruk

| Signaal | Voorwaarde | Actie |
|---|---|---|
| PHP-FPM verzadigd | Load `>10`, pool `>=15` workers, `idle=0`, `3` opeenvolgende samples | `plesk-php84-fpm.service` herstarten. Cooldown: `180 seconden`. |
| Langlopende toegestane SELECT | Toegestane user/database, SQL begint met `SELECT`, query `>=30 seconden` | Query killen; altijd, ook zonder overload. In dry-run alleen `WOULD_KILL`. |
| Langlopende SELECT bij overload | Load `>10`, MariaDB CPU `>70%`, `3` samples, query `>=60 seconden` | Query killen als mode `apply` is. |

## 6. Lookup-tabellen: welke wordt waar gebruikt?

| Lookup / bestand | Gebruikt door | Betekenis |
|---|---|---|
| `TRUSTED_LISTS` | `light_monitor.py`, `crawler_control.py`, actieve Nginx-config | Kantoor, Google, Facebook/Meta en bekende goede bots. Deze bronnen worden niet als normale crawler-kandidaat behandeld. |
| `/etc/crawler-guard/internal-exceptions.conf` | Python guards / trusted configuratie | `127.0.0.0/8` en `::1/128`. Interne bronnen nooit blokkeren. |
| `/etc/nginx/carrier-cgnat.conf` | Nginx `geo $carrier_cgnat`; ook residential safety in Python | KPN, DELTA/Caiway, Vodafone en Ziggo/shared-access ranges. Hogere rate-lane, geen volledige trust. |
| `/etc/crawler-guard/residential-owner-patterns.conf` | `crawler_control.py`, `fast_block.py`, `pressure_429.py` | Owner-tekst zoals KPN, Ziggo, Vodafone, Odido, DELTA, Caiway, Telenet, Proximus enzovoort. Match = residential report-only. |
| `RESIDENTIAL_ASN_LIST` | `crawler_control.py`, `fast_block.py`, `pressure_429.py` | Consumer-ASN's: `AS1136`, `AS33915`, `AS50266`, `AS15435`. |
| `owner-cache.json` | `crawler_control.py`, `fast_block.py`, `pressure_429.py` | Gecachte RDAP/WHOIS owner-, ASN- en landinformatie. |
| `GOOGLE_NONCLOUD_LIST` | `crawler_control.py` | Non-cloud Google-ranges. Actie: hooguit 429, geen IP-block. |
| `/etc/crawler-guard/hard-block.list` | `fast_block.py`, `pressure_429.py` | Handmatige IP's/CIDR's. Worden blijvend in de firewall-ipset gezet. |
| `/etc/nginx/office-exceptions.conf` | Nginx trusted geo | Kantoor-/beheer-IP's; geen normale Nginx rate-limit. |
| `/etc/nginx/google-special-crawlers.conf` | Nginx trusted geo en Python trusted lists | Google-ranges die als bekend goed worden behandeld. |
| `/etc/nginx/facebook-crawlers.conf` | Nginx trusted geo en Python trusted lists | Meta/Facebook-ranges. |
| `/etc/nginx/known-good-bots.conf` | Nginx trusted geo en Python trusted lists | Overige bekende goede bot-ranges. |
| `/etc/nginx/pressure-429.map` | Nginx | Gegenereerde exacte IP-lijst voor tijdelijke pressure-429's. |
| `/etc/nginx/betterbot-rate-state.conf` | Nginx | Gegenereerde keuze: low, normal of high better-bot-rate. |
| `better-bot UA-map` | Nginx | Ahrefs, Amazonbot, Applebot, DotBot en ExaSearchBot. Semrush blijft in bad-bot. |
| Cloudflare ruleset/rule IDs | `crawler_control.py`, Cloudflare scripts | Cloudflare permanent block, rate-limit en Under Attack acties. |
| Fail2ban actieve jails | `crawler_control.py` bij Delete/Whitelist | Exact IP unbannen uit web/crawler-jails. SSH/mail/FTP/panel-jails worden niet gewist. |

## 7. Belangrijk verschil

- **Detectie** betekent: het IP komt in `latest.json` of het dashboard.
- **Kandidaat** betekent: het IP mag door naar de policy-controller.
- **Tijdelijke policy** betekent niet automatisch dat er direct een 429 komt.
- **Firewall DROP** is een harde blokkade.
- **Nginx/Cloudflare rate-limit** is een tijdelijke vertraging of 429.
- **Residential** is report-only en hoort geen crawler-record of automatische blockactie te krijgen.

## Bronnen in de code

- Detectie: `light_monitor.py`
- Snelle firewall-route: `fast_block.py`
- Policy/escalatie: `crawler_control.py`
- Pressure-map en ipsets: `pressure_429.py`
- Better-bots: `nginx-betterbot-aggregate.conf`, `betterbot_rate.py`
- Scanner-paden: `nginx-scanner-block.conf`
- Mobiele/carrier-lane: `nginx-mobile-cgnat-rate-limit.conf`
- Dashboardteksten: `build_dashboard_summary.py`, `render_status.py`

## 8. Reputation van ip-lookup.net

Reputatie wordt alleen gebruikt **nadat** een IP al een normale lokale crawler-kandidaat is. Trusted IP's, Google, loopback, residential/mobile/carrier-IP's en subnet-kandidaten worden hierdoor nooit automatisch zwaarder behandeld.

| Reputatie | Actie |
|---|---|
| Risk `< 50` en geen `challenge` verdict | Gewone ladder: 5 min → 1 uur → 2 uur. |
| Risk `>= 50` of verdict `challenge` | Nieuwe kandidaat start op level 2: 1 uur. |
| Risk `>= 75` + `known_abuser=true` + threat `high`/`critical` | Direct permanent, maar alleen als het IP al gedragmatig een lokale crawler-kandidaat is. |
| Alleen proxy/VPN/Tor/datacenter | Alleen informatie; geen block op basis hiervan alleen. |

De ip-lookup.net-resultaten worden per IP 24 uur gecachet. De API reputatie is dus een extra bewijslijn, geen vervanging voor de bestaande gedragsdetectie.
Per controller-run worden maximaal 12 nieuwe reputatie-lookups gedaan; resultaten blijven 24 uur per IP gecachet.

Voor ip-lookup.net kan een door de provider goedgekeurde proxy worden gebruikt. De proxy-URL staat alleen in `/etc/crawler-guard/ip-lookup-proxy.url` met rechten `0600`; hij staat niet in deze repository. Nieuwe proxy-lookups worden per server minimaal 5 seconden uit elkaar gehouden en per IP 24 uur gecachet.