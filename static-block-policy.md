# Static crawler block policy

## Scope

The explicit policy block is `212.58.112.0/20`, which covers `212.58.112.0` through `212.58.127.255`.

The repository contains the range in `hard-block.list`. On a production crawler-guard host, install that file as:

```sh
sudo install -d -m 0750 -o root -g root /etc/crawler-guard
sudo install -m 0640 -o root -g root hard-block.list /etc/crawler-guard/hard-block.list
sudo /opt/scripts/crawler-guard/pressure_429.py /etc/digisteden-crawler-guard/crawler-guard.env
```

The pressure sync adds the range to `crawlerguard-v4`, which is dropped by the standing iptables rule. This applies to every origin vhost on that server, including sites that do not use Cloudflare. It does not stop traffic that is already terminated by a Cloudflare proxy before it reaches the origin.

## Cloudflare

Cloudflare enforcement is zone-specific. The range must be present in the dedicated managed permanent-block rule for every proxied zone that should reject it. Configure the range in the active environment:

```text
CF_STATIC_BLOCK_CIDRS=212.58.112.0/20
IP_BLOCK_MODE=apply
POLICY_MODE=apply
CF_PERMANENT_BLOCK_RULE_ID=<dedicated-block-rule-id>
```

Use a root-owned `0600` API token with Zone Rulesets Edit permission. Run the controller once after reviewing the dry-run output. The controller preserves the range when crawler tooling is disabled, so a tooling shutdown does not accidentally remove this explicit block.

The current workspace configuration contains one `CF_ZONE_ID`, `CF_RULESET_ID`, and `CF_PERMANENT_BLOCK_RULE_ID`. Therefore this change can synchronize the configured zone only. Additional Cloudflare zones require their own ruleset and rule IDs and must be configured and verified separately.

## Image-only crawler protection

Install `nginx-image-crawler-throttle.conf` in the global Nginx `http{}` context and add its `limit_req` line in the existing enforcement section. It keeps `/images/` excluded from general behavioural detection so normal page loads do not become crawler candidates, while applying a separate `10r/m` lane to untrusted bot-like User-Agents requesting image assets. Validate before reload:

```sh
sudo nginx -t && sudo systemctl reload nginx
```

This is deliberately a throttle rather than an automatic permanent ban because User-Agent strings can be forged and real clients can request many images. The CIDR block remains the hard action for the reported source range.

## Rollback

Remove the CIDR line from `/etc/crawler-guard/hard-block.list`, remove `212.58.112.0/20` from `CF_STATIC_BLOCK_CIDRS`, run the pressure sync, and remove the image fragment only after `nginx -t` succeeds. Do not remove unrelated entries from the managed Cloudflare rule.
