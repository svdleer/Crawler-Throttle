# Technical advice: canaries and crawler prevention for Digistad

## Purpose

This document describes how Digistad can identify automated crawlers, preserve evidence and apply controlled enforcement. It is intended for crawlers that follow internal indexes, rotate User-Agent strings and collect large amounts of HTML or image content.

The design uses three layers:

1. **selective canaries** for unknown or suspicious clients;
2. **behavior analysis** of requests that follow;
3. **controlled enforcement** through crawler-guard, Nginx, the origin firewall and Cloudflare.

A canary is a defensive detection mechanism. It must not contain an exploit, malware, malformed content or an endless redirect loop.

## Trusted crawlers must not receive canaries

Known and approved crawlers must be excluded before the canary logic runs. They must not receive a canary and can never be blocked because of a canary hit.

Do not rely on the User-Agent alone. User-Agents are easy to forge. Use, in order of trust:

1. Cloudflare verified-bot classification;
2. official source-IP lists for Google, Bing, Meta and other explicitly approved services;
3. existing office, Plesk, internal and known-good lists;
4. reverse DNS plus forward DNS validation where appropriate;
5. an explicit application or partner allowlist.

The existing Digistad lists are the starting point:

```text
/etc/nginx/google-special-crawlers.conf
/etc/nginx/facebook-crawlers.conf
/etc/nginx/known-good-bots.conf
/etc/nginx/office-exceptions.conf
/etc/nginx/plesk-trusted-ips.conf
/etc/crawler-guard/internal-exceptions.conf
```

A trusted or verified crawler follows this path:

```text
trusted/verified client
  -> no canary in HTML or image lists
  -> no canary event
  -> no canary score
  -> no canary-based block
```

If an allowlisted crawler requests an old canary URL directly, record it as `allowlisted_canary_request`, but never turn that event into an automatic block.

## What is a canary?

A canary is a unique, harmless URL that does not appear in normal navigation, the sitemap or RSS. Only a non-trusted client receives it. A crawler that parses HTML and automatically fetches every link or image can then be identified.

Example:

```text
/__canary/7f3c9e1f2a4b/image.webp
```

The token must:

- be cryptographically random;
- expire quickly, for example after 15–60 minutes;
- be bindable to a host, page or short-lived session;
- be single-use where practical;
- contain no real photographer or third-party copyrighted content.

Do not place canaries in:

- `robots.txt`;
- a sitemap;
- RSS feeds;
- normal public navigation;
- common stylesheets or JavaScript bundles.

Otherwise every crawler and search engine receives the same signal and the canary loses its value.

## Canary response

Handle the canary before PHP, Laravel, WordPress and MariaDB. Use a static file or a fixed `204 No Content` response.

Recommended headers:

```http
Cache-Control: no-store, private
X-Robots-Tag: noindex, nofollow, noarchive
X-Content-Type-Options: nosniff
```

Do not create unlimited dynamic URLs or redirects. The canary must be cheap, bounded and easy to remove.

A canary hit proves only that a client requested that URL. It does not prove who controlled the client, that an image was copied, or that the client is the same party that sent a legal claim.

## How a canary leads to enforcement

A canary hit is a signal, not an immediate permanent ban. Combine it with other evidence in a short rolling window.

A strong suspicious pattern is:

```text
non-trusted client
+ canary hit
+ at least 5 image or image-conversion requests in 10 minutes
+ at least 3 different User-Agents
+ at least 2 clearly obsolete or mutually inconsistent browser profiles
+ internal index, RSS or sitemap traversal
+ no valid session or browser cookie where the canary requires one
```

Example scoring:

| Signal | Score |
|---|---:|
| Canary hit by a non-allowlisted client | +8 |
| Second canary hit during token validity | +4 |
| At least three User-Agents in ten minutes | +3 |
| At least five image requests in ten minutes | +2 |
| No referer or only artificial internal referers | +1 |
| Direct sitemap/RSS/index traversal | +2 |
| Verified or allowlisted client | **always excluded** |
| Residential/shared-access classification | **no permanent block** |

Suggested actions:

| Score | Action |
|---:|---|
| 0–5 | Report only |
| 6–9 | Image rate limit, for example `1r/m` or `429` |
| 10–13 | Managed Challenge on the HTML/session request |
| 14+ | Temporary IP block, for example one hour |
| Repeated pattern | Permanent ipset and Cloudflare block |

Start in report-only mode and review false positives for 24–72 hours before enabling automatic actions for new patterns.

## Crawler-guard API integration

The current crawler-guard control API already handles protected local actions. The canary endpoint described below is a required extension; it must not be exposed publicly.

Proposed endpoint:

```text
POST http://127.0.0.1:9187/canary-event
```

The canary handler or Nginx-side detector sends a JSON event such as:

```json
{
  "event_id": "sha256:3a9...",
  "at": "2026-11-16T12:00:00+01:00",
  "type": "canary_hit",
  "allowlist_status": "not_allowlisted",
  "ip": "104.250.53.23",
  "host": "www.sliedrecht.net",
  "path": "/__canary/7f3c9e1f2a4b/image.webp",
  "referer": "https://www.sliedrecht.net/straten",
  "user_agent": "...",
  "token_id": "7f3c9e1f2a4b"
}
```

The API must perform these steps:

1. Verify that the request comes from loopback or an approved management path.
2. Verify an HMAC or equivalent local authentication header.
3. Validate the IP, host, token and timestamp.
4. Recheck the trusted and verified-crawler allowlists.
5. Reject expired, reused or unknown tokens.
6. Deduplicate on `event_id`.
7. Store the event in:

   ```text
   /var/lib/crawler-guard/state/canary-events.ndjson
   ```

8. Combine it with recent crawler observations.
9. Calculate the policy score.
10. Return a decision without accepting arbitrary firewall commands from the request.

Example response:

```json
{
  "accepted": true,
  "event_id": "sha256:3a9...",
  "allowlist_status": "not_allowlisted",
  "score": 12,
  "decision": "challenge",
  "action_id": "canary-action-20261116-000123"
}
```

Allowed decisions should be fixed and explicit:

```text
report
throttle
challenge
block
```

The API must not accept a request such as `block=1` or an arbitrary CIDR from the public request body. The controller owns policy; the event endpoint only submits evidence.

The event path must be idempotent. A repeated canary hit must not create duplicate Cloudflare rules, duplicate ipset entries or unbounded state growth.

## Nginx layer

The canary route must be handled before PHP. The image protection must:

- recognize image extensions and image-conversion paths;
- skip trusted and verified clients;
- use a separate rate-limit zone;
- avoid blocking ordinary browser requests;
- return `403` or `429` after the policy threshold;
- never create redirect loops;
- never rely on one User-Agent string alone.

A `deny` rule is an enforcement layer, not a behavior detector. Crawler-guard must remain the policy source that feeds ipset, Nginx maps and Cloudflare actions.

## Cloudflare layer

Cloudflare can challenge suspicious HTML or session requests at the edge. Challenging a direct image request is less reliable because the browser expects an image but receives an HTML challenge.

Use this flow:

```text
suspicious HTML/session request
  -> Managed Challenge
  -> clearance cookie after a successful browser challenge
  -> allow image requests

direct suspicious image request
  -> 403 or 429
```

Permanent Cloudflare enforcement is zone-specific. The current production setup has twelve active zones. The broad AS137280 block uses one ASN IP Access Rule per zone, so future prefixes announced by AS137280 are also covered when the request passes through Cloudflare.

## Do not use

Do not use:

- endless redirect loops;
- unlimited dynamic URL generation;
- malformed or malicious image files;
- JavaScript exploits, canvas tricks or browser attacks;
- callbacks to unknown external servers;
- a public API that lets a crawler trigger firewall actions;
- permanent blocking based only on a User-Agent;
- automatic blocking of verified or allowlisted crawlers;
- a broad ASN block without an explicit policy decision.

These techniques can consume your own resources, affect legitimate visitors and weaken the evidentiary value of the investigation.

## Privacy and evidence

Document:

- why canaries are used;
- why known crawlers are excluded;
- which data is stored;
- how long events are retained;
- who can access the reports;
- when IP and User-Agent data are deleted.

A canary hit, referer and ASN are technical indicators. They do not independently prove that a party copied an image, used it commercially or is legally liable.

## Implementation order

1. Centralize and test the allowlist decision with Google, Bing, Meta, office and partner traffic.
2. Add the canary in report-only mode for non-allowlisted clients.
3. Measure canary hits, referers, User-Agents and behavior for 24–72 hours.
4. Check false positives from search engines, social platforms, security scanners and link checkers.
5. Add only suspicious image clients to the temporary image-block path.
6. Promote repeated patterns to ipset and Cloudflare.
7. Retain UTC time, local time, host, URL, referer, User-Agent, ASN, allowlist status, score and action.
8. Test rollback in the local firewall, Nginx and every affected Cloudflare zone.

## Current AS137280 block

The chosen scope is the complete AS137280. The current RIPEstat snapshot from 16 November 2026 contains 21 prefixes: 18 IPv4 prefixes and 3 IPv6 prefixes.

The block is applied as follows:

- the prefixes are in `/etc/crawler-guard/hard-block.list`;
- the prefixes are loaded into `crawlerguard-v4` and `crawlerguard-v6`;
- iptables/ip6tables drop matching traffic at kernel level;
- Nginx has a global `deny` include for the same snapshot;
- all twelve active Cloudflare zones have a permanent IP Access Rule for `AS137280`;
- the Cloudflare ASN rule also blocks future prefixes announced by AS137280 while the request passes through Cloudflare.

The local firewall and Nginx use the current prefix snapshot and do not automatically follow future BGP changes. The Cloudflare ASN rule does. A controlled RIPEstat synchronization is required if the local layers must track future announcements automatically.
