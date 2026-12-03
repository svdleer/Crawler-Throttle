# Digisteden traffic analysis

**Sample:** the current `digisteden.nl:443` entries in Apache's combined log, one hour ending 25 Sep 2026 23:33 CEST.

## Overview

- Requests: **18,816**
- Unique client IPs: **8,644**
- Average rate: **5.21 requests/second**
- Responses: **15,842 200**, **1,467 301**, **1,392 404**, **83 503**, **17 302**, **12 201**, **3 500**
- Peak total minute: **431 requests/minute**, about **7.2 requests/second**

The traffic is highly distributed. No single IP explains the total load.

## Heaviest individual IPs

| IP | Requests | Peak / 60s | Peak q/s | URLs | Owner / classification |
|---|---:|---:|---:|---:|---|
| 216.244.66.247 | 223 | 13 | 0.22 | 222 | WOW-IPV4-NET3, DotBot UA |
| 216.244.66.240 | 206 | 13 | 0.22 | 206 | WOW-IPV4-NET3, DotBot UA |
| 31.206.157.161 | 140 | 70 | 1.17 | 17 | TR-VFNET, 72 redirects + 68 404 |
| 31.171.246.102 | 125 | 13 | 0.22 | 125 | Googlebot UA, owner unresolved |
| 195.47.193.1 | 120 | 35 | 0.58 | 105 | AIIDATAPRO-NET, Bulgaria |
| 34.159.28.166 | 89 | 89 | 1.48 | 46 | Google Cloud, bursty 301/404/500 |
| 34.124.197.141 | 88 | 88 | 1.47 | 45 | Google Cloud, bursty 301/404/500 |
| 93.123.109.53 | 83 | 83 | 1.38 | 83 | TECHOFF_SRV_LIMITED, redirects |
| 80.57.114.70 | 58 | 48 | 0.80 | 31 | Digisteden-Apps UA; likely application/partner traffic |
| 87.106.100.228 | 60 | 6 | 0.10 | 6 | IONOS; SimplePie RSS reader |

Peak q/s is calculated as `peak requests in a sliding 60-second window / 60`.

## Crawler families

| Family | Requests | Unique IPs | Meaning |
|---|---:|---:|---|
| Ahrefs | **3,799** | **2,090** | Largest aggregate crawler source; highly distributed |
| Googlebot | 935 | 67 | Search crawler; mixed verified/unverified source visibility |
| Bingbot | 697 | 80 | Search crawler |
| Semrush | 661 | 40 | SEO crawler |
| Applebot | 549 | 494 | Apple crawler, highly distributed |
| DotBot | 462 | 4 | Concentrated SEO crawler; two IPs are the heaviest individual IPs |
| Amazonbot | 311 | 215 | Amazon crawler |
| ExaSearchBot | 291 | 235 | Search/AI crawler |
| Baiduspider | 268 | 155 | Search crawler |
| OpenAI/GPT/OAI Search | 181 | 46 | AI/search crawler |

Known crawler-family requests overlap neither as a single exclusive category nor as a single source IP; totals should not be summed as unique requests when doing accounting.

## Conclusions

1. **The main volume is distributed crawler traffic.** Ahrefs alone generated roughly 20% of the one-hour sample, but through 2,090 IPs. Per-IP limits cannot control that aggregate effectively.
2. **The current strict Ahrefs rule is per IP.** It is now classified as a bad bot, but rotating IPs mostly make only 1–3 requests each, so most requests still return 200. A shared User-Agent/Cloudflare rule or provider-supported Ahrefs verification is needed if Ahrefs must be slowed as an aggregate.
3. **The sharpest individual bursts are not Ahrefs.** The strongest one-minute bursts were IPs from cloud/hosting networks or suspicious access networks, with 70–89 requests/minute and 301/404-heavy response mixes.
4. **There is legitimate crawler traffic.** Googlebot, Bingbot, Applebot, Amazonbot, RSS readers, and `Digisteden-Apps` appear in the data. These should not be treated like exploit scanners solely by User-Agent.
5. **404/redirect-heavy IPs are stronger abuse candidates than ordinary 200-only crawlers.** Examples include `31.206.157.161`, `34.159.28.166`, `34.124.197.141`, and `93.123.109.53`.
6. **The total peak is substantial but not dominated by one IP:** 431 requests/minute, about 7.2 requests/sec, at the busiest observed minute. Application cost depends more on endpoint/database work than raw request count.

## Recommended next decisions

- Keep per-IP instant blocking for high rate/404 floods.
- Keep residential/mobile networks temporary-only.
- Treat Ahrefs as a separate aggregate policy: shared UA rate shaping or a Cloudflare User-Agent rule, not per-IP blocking alone.
- Add endpoint cost to the next report so `/nieuws`, `/rss`, Livewire, image conversions, and other dynamic routes can be compared by PHP/database impact.
