# Laravel implementation: selective canaries and crawler-guard

This document explains how to integrate the canary system into a Laravel application without giving trusted crawlers a canary and without sending the canary request through PHP.

## Architecture

```text
Laravel response
  -> trusted/verified decision
  -> canary token generated only for untrusted clients
  -> HTML contains a hidden canary image
  -> Nginx serves /__canary/... before PHP
  -> Nginx writes a dedicated canary access log
  -> detector validates token and submits a signed event
  -> crawler-guard /canary-event
  -> score and report
  -> throttle, challenge or block according to policy
```

The crawler-guard control API now includes the local `/canary-event` endpoint. It is bound to `127.0.0.1` and requires the HMAC secret before it accepts events. Without `CANARY_API_SECRET_FILE`, the endpoint remains unusable. It does not expose the endpoint publicly and does not create firewall blocks while `CANARY_ENFORCEMENT_MODE=report` is active.

## Trusted-client decision

The application must not decide that a client is trusted from the User-Agent alone. The trusted decision should be set by Nginx or Cloudflare and passed to Laravel in a header that Nginx overwrites. A client must never be able to submit that header itself.

Conceptually:

```nginx
# Nginx owns this value. Incoming client copies are overwritten.
proxy_set_header X-Crawler-Guard-Verified $crawler_guard_verified;
```

`$crawler_guard_verified` should be `1` only for verified or explicitly allowlisted sources. The application then excludes those requests from canary injection.

## Laravel service

The example files in this directory contain a starting point:

```text
laravel-canary-example.php
laravel-canary-middleware-example.php
```

Move the service into the Laravel application, for example:

```text
app/Services/CanaryService.php
app/Http/Middleware/AddCanaryToUntrustedPages.php
```

Store the secret outside source control:

```dotenv
CRAWLER_GUARD_CANARY_SECRET=use-a-random-32-byte-secret
```

Expose it through `config/services.php`:

```php
'crawler_guard' => [
    'canary_secret' => env('CRAWLER_GUARD_CANARY_SECRET'),
],
```

Generate a token containing only:

- a random token id;
- the host;
- a page identifier or route path;
- an expiration timestamp.

Sign the encoded payload with HMAC-SHA256. Do not put personal data, filenames or image metadata in the token.

## Middleware placement

Register the middleware after the response has been created but before it is returned. Only inject a canary when all conditions hold:

```text
client is not trusted or verified
response status is 200
Content-Type is text/html
request is not authenticated
request is not an API, admin, checkout or account route
response is not already a canary or challenge page
```

A canary should be a tiny, hidden image with an accessible empty `alt` attribute. It should not be used to track ordinary visitors. The middleware should be disabled for known integrations and for any route where a hidden request would be inappropriate.

## Nginx canary location

The application generates the URL, but Nginx serves it:

```nginx
location ^~ /__canary/ {
    access_log /var/log/nginx/crawler-canary.log canary_combined;
    default_type image/webp;
    add_header Cache-Control "no-store, private" always;
    add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
    add_header X-Content-Type-Options "nosniff" always;
    return 204;
}
```

Define a dedicated log format that records the token, client IP, host, referer and User-Agent. The log must use the real client IP after the existing trusted Cloudflare real-IP configuration has run.

Do not add this location to the sitemap or robots file. Do not use an unlimited wildcard route or an application fallback.

## Detector and event submission

A small detector can tail `/var/log/nginx/crawler-canary.log`, validate the token and send an event to crawler-guard. The detector should:

1. parse the access line;
2. verify that the token was issued by Laravel and has not expired;
3. recheck the trusted/verified allowlists;
4. calculate recent request metrics for the IP;
5. sign the JSON body with HMAC-SHA256;
6. send the request to `127.0.0.1:9187/canary-event`;
7. retry safely using the same `event_id`.

The event endpoint is report-only unless an explicit enforcement mode is configured. It must not accept an arbitrary `block` command from Laravel or from the canary URL.

## Signed API call from Laravel or a detector

The body is signed exactly as sent. The signature input is:

```text
<unix-timestamp>.<raw-json-body>
```

The headers are:

```http
X-Crawler-Guard-Timestamp: 1794826800
X-Crawler-Guard-Signature: sha256=<hex-hmac>
Content-Type: application/json
```

PHP example:

```php
$body = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
$timestamp = (string) time();
$signature = hash_hmac(
    'sha256',
    $timestamp . '.' . $body,
    config('services.crawler_guard.canary_secret')
);

$response = Http::withHeaders([
    'X-Crawler-Guard-Timestamp' => $timestamp,
    'X-Crawler-Guard-Signature' => 'sha256=' . $signature,
    'Content-Type' => 'application/json',
])->withBody($body, 'application/json')
  ->post('http://127.0.0.1:9187/canary-event');
```

The API rejects:

- missing or invalid signatures;
- timestamps older than five minutes;
- expired or unknown tokens;
- duplicate event IDs;
- non-global or malformed IPs;
- paths outside `/__canary/`;
- allowlist statuses outside the known values.

## crawler-guard configuration

Add to the server configuration after installing a shared secret file:

```text
CANARY_API_SECRET_FILE=/etc/digisteden-crawler-guard/canary-api.secret
CANARY_ENFORCEMENT_MODE=report
CANARY_CHALLENGE_SCORE=10
CANARY_BLOCK_SCORE=14
```

The secret file must be root-owned and contain at least 32 random bytes. The component that submits events needs access to the same secret, but the secret must never be committed to Git or included in a public Laravel artifact.

`CANARY_ENFORCEMENT_MODE=report` is the safe initial setting. It records and scores events without creating a firewall block. Move to an explicit enforcement setting only after reviewing false positives.

## Known crawlers and canaries

The trusted decision must happen before Laravel injects the image:

```text
verified/allowlisted client
  -> no canary
  -> no canary request
  -> no canary event
  -> no canary-based block
```

If a trusted crawler somehow requests an old token, the detector records `allowlisted_canary_request` for evidence and ignores it for enforcement.

## Plesk and Laravel on Digistad

On Digistad, Laravel runs as a Plesk subscription behind the existing Nginx/Apache/PHP-FPM stack. The canary integration is therefore split between the application and the vhost configuration.

### 1. Laravel application

Install the example service and middleware in the Laravel project:

```text
app/Services/CanaryService.php
app/Http/Middleware/AddCanaryToUntrustedPages.php
```

Register the middleware only for public HTML routes. Do not add it to API, admin, login, checkout, account, Livewire or internal application routes.

The middleware must check the server-owned verification flag before adding a canary:

```php
if ($request->server('HTTP_X_CRAWLER_GUARD_VERIFIED') === '1') {
    return $response; // known or verified crawler: no canary
}
```

The header is useful only when Nginx overwrites it. Laravel must never trust a header that a client can set directly.

### 2. Plesk/Nginx configuration

Do not edit generated Plesk vhost files directly. Add the configuration through the Plesk subscription's **Additional nginx directives** or through a reviewed Plesk custom template. The generated vhost file can be replaced during a Plesk rebuild.

The global Nginx `http{}` context needs a dedicated log format:

```nginx
log_format crawler_canary '$host $remote_addr [$time_iso8601] '
                          '"$request" $status '
                          '"$http_referer" "$http_user_agent"';
```

The Laravel subscription needs this location in its Nginx server context:

```nginx
location ^~ /__canary/ {
    access_log /var/log/nginx/crawler-canary.log crawler_canary;
    default_type image/webp;
    add_header Cache-Control "no-store, private" always;
    add_header X-Robots-Tag "noindex, nofollow, noarchive" always;
    add_header X-Content-Type-Options "nosniff" always;
    return 204;
}
```

Validate and reload after the Plesk configuration has been rendered:

```sh
sudo nginx -t && sudo systemctl reload nginx
```

If every Digistad Laravel subscription should use canaries, add the location through the shared Plesk template rather than copying it manually to each generated vhost.

### 3. Excluding known crawlers

Digistad already maintains trusted IP includes for Google, Meta, office, Plesk and known-good sources. Use those same lists in Nginx and Laravel. Do not create a second, conflicting allowlist in the Laravel code.

At the Nginx layer, overwrite the verification header using the existing trusted maps. Conceptually:

```nginx
map "$limited:$better_bot_verified" $crawler_guard_verified {
    default 0;
    "0:0" 1;
    "0:1" 1;
}

proxy_set_header X-Crawler-Guard-Verified $crawler_guard_verified;
```

The exact directive belongs in the active Plesk proxy/server context and must be checked against the rendered Digistad configuration. `$limited=0` must only represent the existing trusted sources; do not add every User-Agent containing `bot` to that map.

Cloudflare-verified bots are not automatically visible to Laravel. If they must be excluded at the application layer, add a Cloudflare Transform Rule or equivalent trusted origin header that Nginx overwrites and validates. Never accept a client-supplied `X-Crawler-Guard-Verified: 1` value.

A known crawler that requests a canary URL directly is still logged, but the detector marks it `allowlisted_canary_request` and never scores or blocks it.

### 4. Secret placement on Plesk

Use one logical secret in two protected locations:

- a root-readable file for crawler-guard;
- the Laravel subscription's protected `.env` or Plesk environment configuration.

Generate the secret once and transfer it securely to both sides. Do not commit it to the Laravel repository or expose it through a public route.

Crawler-guard configuration:

```text
CANARY_API_SECRET_FILE=/etc/digisteden-crawler-guard/canary-api.secret
CANARY_ENFORCEMENT_MODE=report
```

The Laravel detector signs the exact JSON body and sends it to `127.0.0.1:9187/canary-event`. The canary image request itself is served by Nginx, not Laravel.

### 5. Detector process

A small root-managed detector should follow `/var/log/nginx/crawler-canary.log`. It validates issued tokens, checks the trusted lists again and submits a signed event. Run it as a systemd service with a lock and restart policy. It must not execute a shell command from a log line.

This separation keeps the expensive work out of PHP:

```text
Laravel: issue token and inject HTML
Nginx: serve canary and write log
Detector: validate and enrich event
Crawler-guard API: store, score and decide
Firewall/Cloudflare: enforce only after policy approval
```

## Rollout

1. Deploy the service and middleware disabled.
2. Add the Nginx canary location and validate `nginx -t`.
3. Configure the shared HMAC secret on Laravel, the detector and crawler-guard.
4. Enable canary injection only for non-trusted HTML requests.
5. Run `CANARY_ENFORCEMENT_MODE=report` for 24–72 hours.
6. Review canary events by host, IP, ASN, User-Agent and referer.
7. Enable throttling for high-confidence image crawlers.
8. Enable challenge or temporary blocking only after review.
9. Promote repeated, verified behavior to the existing ipset and Cloudflare enforcement path.

The canary system is evidence collection and behavior classification. It does not by itself establish that a visitor copied an image or committed a copyright violation.
