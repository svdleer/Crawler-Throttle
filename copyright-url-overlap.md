# Copyright URL overlap analysis

`analyze_copyright_url_overlap.py` is a read-only access-log report for Digistad. It finds which source IPs requested the same paths on `digisteden.nl` during a selected time window.

The report includes:

- shared URL paths and the IPs that requested each path;
- request counts, first/last timestamps, status codes and User-Agents;
- per-IP counts of unique URLs and shared URLs;
- IP pairs that requested the same URLs;
- image-path classification for common image extensions, `/images/` and image conversion paths;
- an optional CSV suitable for filtering or attaching to an investigation.

The script never blocks an IP, changes crawler-guard state, calls Cloudflare, reloads Nginx or queries an external service. It is evidence collection only. A shared URL proves only that multiple IPs requested the same path. It does not prove that an image was copied, that a requester is the claimant, or that a copyright violation occurred.

## Live Digistad usage

The active Digisteden Apache logs are stored under `/home/httpd/vhosts/digisteden.nl/logs/*`. `access_ssl_log` is IP-first, so the script uses `digisteden.nl` as the default host for that vhost log. Other files in the directory are safely ignored when they are not access-log lines.

The default run analyzes all selected log files, without a 24-hour limit:

```sh
sudo /opt/scripts/crawler-guard/analyze_copyright_url_overlap.py \
  --log '/home/httpd/vhosts/digisteden.nl/logs/*' \
  --host digisteden.nl \
  --default-host digisteden.nl \
  --min-shared-ips 2 \
  --output /var/lib/crawler-guard/reports/copyright-url-overlap.json \
  --csv-output /var/lib/crawler-guard/reports/copyright-url-overlap.csv
```

For an image-focused report:

```sh
sudo /opt/scripts/crawler-guard/analyze_copyright_url_overlap.py \
  --log '/home/httpd/vhosts/digisteden.nl/logs/*' \
  --host digisteden.nl \
  --default-host digisteden.nl \
  --images-only \
  --min-shared-ips 2 \
  --output /var/lib/crawler-guard/reports/copyright-image-overlap.json \
  --csv-output /var/lib/crawler-guard/reports/copyright-image-overlap.csv
```

Use `--since` and `--until` when a notice contains a specific alleged access period. Alternatively, use `--hours 24` for a bounded recent report. Query strings are removed by default so tracking parameters do not split one content URL into many rows. Add `--include-query` when query parameters identify separate resources.

The script does not create a systemd timer. Run it for the time range relevant to a notice, or add a reviewed local timer later if a rolling evidence archive is required.
## Analyze specific URLs

Use `--target-url` once per URL to isolate the requested paths. The filter compares the URL path, which also works when the source log is an IP-first per-vhost log without a hostname field. Target URLs are included in `target_url_rows` even when only one IP requested them.

```sh
sudo /opt/scripts/crawler-guard/analyze_copyright_url_overlap.py \
  --log '/home/httpd/vhosts/digisteden.nl/logs/*' \
  --host digisteden.nl \
  --default-host digisteden.nl \
  --target-url 'https://www.sliedrecht.net/nieuws/815/2019-02-13-4238-documentscan-tegen-misbruik-in-gebruik-in-gemeentewinkel' \
  --target-url 'https://www.sliedrecht.net/nieuws/86714/hulp-bij-invullen-belastingaangifte-2022' \
  --target-url 'https://www.sliedrecht.net/nieuws/25140/sliedrecht-sport-host-premiere-teamnl-beach-tour' \
  --min-shared-ips 2 \
  --output /var/lib/crawler-guard/reports/sliedrecht-copyright-urls.json \
  --csv-output /var/lib/crawler-guard/reports/sliedrecht-copyright-urls.csv
```

The JSON contains the IPs, timestamps, status codes and User-Agents for each target path. `summary.target_urls_found` shows how many of the three paths were present in the selected logs, and `summary.target_urls_with_multiple_ips` shows how many were requested by at least two IPs.
## ASN grouping for rotating IPs

Add `--enrich-asn` to group the result IPs by origin ASN. The script first queries RDAP and falls back to RIPEstat prefix data when RDAP does not return an ASN. The lookups are report-only and do not change crawler-guard state. Use `--asn-cache` to avoid repeating lookups:

```sh
sudo /opt/scripts/crawler-guard/analyze_copyright_url_overlap.py \
  --log '/home/httpd/vhosts/digisteden.nl/logs/*' \
  --host digisteden.nl \
  --default-host digisteden.nl \
  --target-url 'https://www.sliedrecht.net/nieuws/815/2019-02-13-4238-documentscan-tegen-misbruik-in-gebruik-in-gemeentewinkel' \
  --target-url 'https://www.sliedrecht.net/nieuws/86714/hulp-bij-invullen-belastingaangifte-2022' \
  --target-url 'https://www.sliedrecht.net/nieuws/25140/sliedrecht-sport-host-premiere-teamnl-beach-tour' \
  --enrich-asn \
  --asn-cache /var/lib/crawler-guard/reports/sliedrecht-asn-cache.json \
  --output /var/lib/crawler-guard/reports/sliedrecht-copyright-urls.json
```

ASN grouping is evidence of shared network ownership or routing, not proof that all IPs belong to one operator. Consumer networks, cloud providers, proxies and shared hosting can contain unrelated users.
