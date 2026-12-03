#!/usr/bin/env python3
"""Read-only report of IPs that request the same Digisteden URLs.

This script does not block, rate-limit, query Cloudflare, or modify crawler-guard
policy state. It is intended to document URL/IP overlap for copyright disputes.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import ipaddress
import json
import re
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from itertools import combinations
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
IMAGE_PATTERN = re.compile(r"(?:/images?/|/storage/.*/conversions/|\.(?:avif|bmp|gif|heic|ico|jpe?g|png|svg|webp))(?:$|[?/#])", re.IGNORECASE)
HOST_FIRST_PATTERN = re.compile(
    r'^(?P<host>\S+)\s+(?P<ip>\S+)\s+-\s+-\s+\[(?P<timestamp>[^]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)
IP_FIRST_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+-\s+-\s+\[(?P<timestamp>[^]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)


def normalise_host(value: str) -> str:
    return value.strip().lower().rstrip(".").rsplit(":", 1)[0]


def parse_boundary(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def open_log(path: Path):
    if path.name.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("rt", encoding="utf-8", errors="replace")


def expand_logs(values: list[str]) -> list[Path]:
    paths: set[Path] = set()
    for value in values:
        path = Path(value)
        if any(char in value for char in "*?["):
            matches = Path().glob(value) if not path.is_absolute() else path.parent.glob(path.name)
            for candidate in matches:
                if candidate.is_file() and candidate.name.startswith(("access", "proxy_access", "other_vhosts_access")):
                    paths.add(candidate)
        elif path.is_file():
            paths.add(path)
    return sorted(paths, key=lambda item: (item.stat().st_mtime, str(item)))


def parse_line(line: str, default_host: str | None):
    match = HOST_FIRST_PATTERN.match(line) or IP_FIRST_PATTERN.match(line)
    if not match:
        return None
    data = match.groupdict()
    host = normalise_host(data.get("host") or default_host or "")
    if not host:
        return None
    try:
        address = str(ipaddress.ip_address(data["ip"].strip("[]")))
        timestamp = datetime.strptime(data["timestamp"], TIMESTAMP_FORMAT).astimezone(timezone.utc)
        status = int(data["status"])
    except (ValueError, TypeError):
        return None
    request_parts = data["request"].split()
    if len(request_parts) < 2:
        return None
    method, target = request_parts[0].upper(), request_parts[1]
    parsed_target = urlsplit(target)
    path = parsed_target.path or "/"
    if parsed_target.query:
        path += "?" + parsed_target.query
    return {
        "host": host,
        "ip": address,
        "timestamp": timestamp,
        "method": method,
        "target": path,
        "status": status,
        "user_agent": data.get("user_agent") or "",
    }


def asset_path(path: str) -> bool:
    return bool(IMAGE_PATTERN.search(path))


def normalise_target(value: str, include_query: bool) -> tuple[str, str]:
    parsed = urlsplit(value)
    host = normalise_host(parsed.netloc)
    path = parsed.path or "/"
    if include_query and parsed.query:
        path += "?" + parsed.query
    return host, path


def compact_counter(counter: Counter, limit: int = 10) -> list[dict]:
    return [{"value": key, "count": value} for key, value in counter.most_common(limit)]


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def lookup_asn(ip: str, timeout: float) -> dict:
    """Look up the origin ASN without changing crawler-guard state."""
    result = {"asn": "unknown", "owner": "unknown", "source": "unavailable"}
    try:
        request = urllib.request.Request(
            "https://rdap.org/ip/" + urllib.parse.quote(ip, safe=""),
            headers={"Accept": "application/rdap+json", "User-Agent": "copyright-url-overlap-report"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.load(response)
        result["asn"] = str(data.get("autnum") or data.get("asn") or "unknown")
        result["owner"] = data.get("name") or data.get("handle") or "unknown"
        result["source"] = "rdap"
    except Exception:
        pass
    if result["asn"] == "unknown":
        try:
            query = urllib.parse.urlencode({"resource": ip})
            request = urllib.request.Request(
                "https://stat.ripe.net/data/prefix-overview/data.json?" + query,
                headers={"Accept": "application/json", "User-Agent": "copyright-url-overlap-report"},
            )
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.load(response).get("data", {})
            asns = data.get("asns") or []
            if asns:
                origin = asns[0]
                if isinstance(origin, dict):
                    asn_value = origin.get("asn") or origin.get("origin") or origin.get("number")
                    holder = origin.get("holder") or origin.get("name")
                else:
                    asn_value, holder = origin, None
                if asn_value:
                    result["asn"] = "AS" + str(asn_value).removeprefix("AS")
                    if holder:
                        result["owner"] = holder
                    result["source"] = "ripe-stat"
        except Exception:
            pass
    return result


def enrich_asn(report: dict, cache_path: Path | None, timeout: float) -> None:
    cache = read_json(cache_path) if cache_path else {}
    rows = report.get("ip_overlap", [])
    groups: dict[str, dict] = {}
    lookup_results = {}
    for row in rows:
        ip = row["ip"]
        cached = cache.get(ip)
        if cached and not re.fullmatch(r"AS\d+", str(cached.get("asn", ""))):
            cached = None
        info = cached or lookup_asn(ip, timeout)
        lookup_results[ip] = info
        asn = info.get("asn") or "unknown"
        group = groups.setdefault(asn, {
            "asn": asn, "owners": Counter(), "source_counts": Counter(),
            "ips": [], "requests": 0, "unique_url_observations": 0,
            "shared_url_observations": 0,
        })
        group["ips"].append(ip)
        group["requests"] += row["requests"]
        group["unique_url_observations"] += row["unique_urls"]
        group["shared_url_observations"] += row["shared_url_count"]
        group["owners"][info.get("owner") or "unknown"] += 1
        group["source_counts"][info.get("source") or "unknown"] += 1
    asn_rows = []
    for group in groups.values():
        asn_rows.append({
            "asn": group["asn"],
            "owners": compact_counter(group["owners"], 5),
            "lookup_sources": dict(group["source_counts"]),
            "unique_ips": len(group["ips"]),
            "ips": sorted(group["ips"]),
            "requests": group["requests"],
            "unique_url_observations": group["unique_url_observations"],
            "shared_url_observations": group["shared_url_observations"],
        })
    asn_rows.sort(key=lambda row: (row["unique_ips"], row["requests"], row["asn"]), reverse=True)
    report["asn_overlap"] = asn_rows
    report["asn_lookup"] = lookup_results
    if cache_path:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(lookup_results, indent=2, sort_keys=True) + "\n")


def build_report(args: argparse.Namespace) -> tuple[dict, list[dict]]:
    now = datetime.now(timezone.utc)
    since = parse_boundary(args.since) if args.since else (now - timedelta(hours=args.hours) if args.hours is not None else None)
    until = parse_boundary(args.until) if args.until else None
    hosts = None if args.all_hosts else {normalise_host(value) for value in args.host}
    source_ips = {str(value).strip() for value in args.source_ip if str(value).strip()}
    target_paths = {normalise_target(value, args.include_query)[1] for value in args.target_url}
    logs = expand_logs(args.log)

    url_ips: dict[str, Counter] = defaultdict(Counter)
    ip_urls: dict[str, Counter] = defaultdict(Counter)
    url_ip_meta: dict[str, dict[str, dict]] = defaultdict(lambda: defaultdict(lambda: {
        "first_seen": None, "last_seen": None, "statuses": Counter(), "user_agents": Counter(),
    }))
    url_meta: dict[str, dict] = defaultdict(lambda: {
        "first_seen": None, "last_seen": None, "requests": 0,
        "statuses": Counter(), "methods": Counter(), "image_asset": False,
    })
    ip_meta: dict[str, dict] = defaultdict(lambda: {
        "first_seen": None, "last_seen": None, "requests": 0,
        "statuses": Counter(), "user_agents": Counter(), "hosts": Counter(),
    })
    counters = Counter()

    for log_path in logs:
        with open_log(log_path) as stream:
            for line in stream:
                counters["lines"] += 1
                event = parse_line(line, args.default_host)
                if event is None:
                    counters["unparsed"] += 1
                    continue
                if hosts is not None and event["host"] not in hosts:
                    counters["other_host"] += 1
                    continue
                if source_ips and event["ip"] not in source_ips:
                    counters["other_source_ip"] += 1
                    continue
                if (since and event["timestamp"] < since) or (until and event["timestamp"] > until):
                    counters["outside_window"] += 1
                    continue
                if event["method"] not in {"GET", "HEAD"}:
                    counters["non_read_method"] += 1
                    continue
                if not args.include_query:
                    event["target"] = event["target"].split("?", 1)[0]
                if target_paths and event["target"] not in target_paths:
                    counters["target_miss"] += 1
                    continue
                if args.images_only and not asset_path(event["target"]):
                    counters["non_image"] += 1
                    continue
                counters["matched"] += 1
                url = ("https://" + event["host"] + event["target"]) if args.all_hosts else event["target"]
                ip = event["ip"]
                timestamp = event["timestamp"]
                url_ips[url][ip] += 1
                ip_urls[ip][url] += 1
                url_record = url_meta[url]
                ip_record = ip_meta[ip]
                for record in (url_record, ip_record):
                    record["first_seen"] = min(record["first_seen"], timestamp) if record["first_seen"] else timestamp
                    record["last_seen"] = max(record["last_seen"], timestamp) if record["last_seen"] else timestamp
                    record["requests"] += 1
                url_record["statuses"][event["status"]] += 1
                url_record["methods"][event["method"]] += 1
                url_record["image_asset"] |= asset_path(url)
                pair_record = url_ip_meta[url][ip]
                pair_record["first_seen"] = min(pair_record["first_seen"], timestamp) if pair_record["first_seen"] else timestamp
                pair_record["last_seen"] = max(pair_record["last_seen"], timestamp) if pair_record["last_seen"] else timestamp
                pair_record["statuses"][event["status"]] += 1
                pair_record["user_agents"][event["user_agent"] or "(missing)"] += 1
                ip_record["statuses"][event["status"]] += 1
                ip_record["user_agents"][event["user_agent"] or "(missing)"] += 1
                ip_record["hosts"][event["host"]] += 1

    shared_urls = [url for url, ips in url_ips.items() if len(ips) >= args.min_shared_ips]
    shared_urls.sort(key=lambda url: (len(url_ips[url]), sum(url_ips[url].values()), url), reverse=True)

    shared_url_rows = []
    report_urls = list(shared_urls[:args.max_shared_urls])
    report_urls.extend(url for url in sorted(target_paths) if url in url_ips and url not in report_urls)
    for url in report_urls:
        record = url_meta[url]
        visitors = []
        for ip, requests in url_ips[url].most_common():
            meta = url_ip_meta[url][ip]
            visitors.append({
                "ip": ip,
                "requests": requests,
                "first_seen": iso(meta["first_seen"]),
                "last_seen": iso(meta["last_seen"]),
                "statuses": dict(meta["statuses"]),
                "user_agents": compact_counter(meta["user_agents"], args.max_user_agents),
            })
        shared_url_rows.append({
            "url": url,
            "image_asset": record["image_asset"],
            "unique_ips": len(url_ips[url]),
            "total_requests": sum(url_ips[url].values()),
            "first_seen": iso(record["first_seen"]),
            "last_seen": iso(record["last_seen"]),
            "statuses": dict(record["statuses"]),
            "visitors": visitors,
        })

    ip_rows = []
    for ip, urls in ip_urls.items():
        shared = [url for url in urls if len(url_ips[url]) >= args.min_shared_ips]
        meta = ip_meta[ip]
        ip_rows.append({
            "ip": ip,
            "requests": meta["requests"],
            "unique_urls": len(urls),
            "shared_url_count": len(shared),
            "shared_url_ratio": round(len(shared) / len(urls), 4) if urls else 0,
            "first_seen": iso(meta["first_seen"]),
            "last_seen": iso(meta["last_seen"]),
            "statuses": dict(meta["statuses"]),
            "user_agents": compact_counter(meta["user_agents"], args.max_user_agents),
            "top_shared_urls": sorted(shared, key=lambda url: (urls[url], url), reverse=True)[:args.max_example_urls],
        })
    ip_rows.sort(key=lambda row: (row["shared_url_count"], row["requests"], row["ip"]), reverse=True)

    source_ip_urls = []
    for ip in sorted(source_ips):
        for url, requests in ip_urls.get(ip, {}).most_common():
            meta = url_ip_meta[url][ip]
            source_ip_urls.append({
                "ip": ip,
                "url": url,
                "requests": requests,
                "first_seen": iso(meta["first_seen"]),
                "last_seen": iso(meta["last_seen"]),
                "statuses": dict(meta["statuses"]),
                "user_agents": compact_counter(meta["user_agents"], args.max_user_agents),
            })

    pair_urls: dict[tuple[str, str], set[str]] = defaultdict(set)
    for url in shared_urls:
        ips = sorted(url_ips[url])
        if len(ips) <= args.max_pair_fanout:
            for pair in combinations(ips, 2):
                pair_urls[pair].add(url)
    pair_rows = [
        {"ip_a": pair[0], "ip_b": pair[1], "shared_url_count": len(urls),
         "example_urls": sorted(urls)[:args.max_example_urls]}
        for pair, urls in pair_urls.items()
    ]
    pair_rows.sort(key=lambda row: (row["shared_url_count"], row["ip_a"], row["ip_b"]), reverse=True)
    pair_rows_total = len(pair_rows)
    pair_rows = pair_rows[:args.max_pair_rows]

    report = {
        "generated_at": now.isoformat(),
        "analysis_window": {"since": iso(since), "until": iso(until)},
        "target_hosts": sorted(hosts),
        "source_logs": [str(path) for path in logs],
        "filters": {
            "methods": ["GET", "HEAD"],
            "include_query": args.include_query,
            "images_only": args.images_only,
            "min_shared_ips": args.min_shared_ips,
            "target_urls": sorted(args.target_url),
            "source_ips": sorted(source_ips),
            "all_hosts": args.all_hosts,
        },
        "summary": {
            "matched_requests": counters["matched"],
            "unique_ips": len(ip_urls),
            "unique_urls": len(url_ips),
            "shared_url_count": len(shared_urls),
            "target_url_count": len(target_paths),
            "target_urls_found": len(target_paths & set(url_ips)),
            "target_urls_with_multiple_ips": sum(len(url_ips[url]) >= args.min_shared_ips for url in target_paths if url in url_ips),
            "source_ip_count": len(source_ips),
            "source_ip_request_count": sum(row["requests"] for row in source_ip_urls),
            "source_ip_url_count": len(source_ip_urls),
            "shared_url_rows_returned": len(shared_url_rows),
            "ip_pair_rows": len(pair_rows),
            "ip_pair_rows_total": pair_rows_total,
            "parser_counters": dict(counters),
        },
        "shared_urls": shared_url_rows,
        "target_url_rows": [row for row in shared_url_rows if row["url"] in target_paths],
        "source_ip_urls": source_ip_urls,
        "ip_overlap": ip_rows,
        "ip_pairs": pair_rows,
        "interpretation": [
            "A shared URL means that multiple source IPs requested the same normalized path during the selected window.",
            "This is traffic evidence only and does not establish who downloaded, copied, or owns an image.",
            "Use the timestamps, status codes, User-Agents, and original logs together when challenging a copyright claim.",
        ],
    }
    csv_rows = []
    for row in shared_url_rows:
        for visitor in row["visitors"]:
            csv_rows.append({
                "url": row["url"], "image_asset": row["image_asset"],
                "unique_ips": row["unique_ips"], "total_requests": row["total_requests"],
                "ip": visitor["ip"], "requests_from_ip": visitor["requests"],
                "first_seen": visitor["first_seen"], "last_seen": visitor["last_seen"],
                "user_agents": " | ".join(item["value"] for item in visitor["user_agents"]),
            })
    return report, csv_rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", action="append", default=None, help="Log file or glob; repeat for multiple files.")
    parser.add_argument("--host", action="append", default=None, help="Exact host to analyze; repeat for aliases.")
    parser.add_argument("--default-host", help="Host to use when parsing an IP-first combined log.")
    parser.add_argument("--hours", type=float, default=None, help="Optional look-back window; omitted means all selected log files.")
    parser.add_argument("--since", help="UTC/ISO start time, e.g. 2026-11-01T00:00:00+01:00.")
    parser.add_argument("--until", help="UTC/ISO end time; defaults to now.")
    parser.add_argument("--include-query", action="store_true", help="Keep query strings when grouping URLs.")
    parser.add_argument("--images-only", action="store_true", help="Report only image and image-conversion paths.")
    parser.add_argument("--target-url", action="append", default=None, help="Analyze only this URL path; repeat for multiple URLs. Query strings are optional.")
    parser.add_argument("--source-ip", action="append", default=None, help="Restrict the report to this source IP; repeat for multiple IPs.")
    parser.add_argument("--all-hosts", action="store_true", help="Keep all parsed hosts instead of applying --host filters; URLs include the hostname.")
    parser.add_argument("--min-shared-ips", type=int, default=2, help="Minimum distinct IPs required for a shared URL.")
    parser.add_argument("--max-shared-urls", type=int, default=500, help="Maximum shared URL rows in JSON.")
    parser.add_argument("--max-example-urls", type=int, default=10, help="Maximum example URLs per IP or IP pair.")
    parser.add_argument("--max-user-agents", type=int, default=5, help="Maximum User-Agent values per result.")
    parser.add_argument("--max-pair-fanout", type=int, default=100, help="Skip quadratic IP-pair expansion for URLs with more visitors.")
    parser.add_argument("--max-pair-rows", type=int, default=10000, help="Maximum IP-pair rows retained in JSON; the total is still reported.")
    parser.add_argument("--enrich-asn", action="store_true", help="Group result IPs by ASN using RDAP and RIPEstat lookups.")
    parser.add_argument("--asn-cache", type=Path, help="Optional JSON cache for ASN results; only used with --enrich-asn.")
    parser.add_argument("--asn-timeout", type=float, default=10, help="Timeout per ASN lookup in seconds.")
    parser.add_argument("--output", type=Path, required=True, help="JSON report path.")
    parser.add_argument("--csv-output", type=Path, help="Optional flat CSV report of shared URL visitors.")
    args = parser.parse_args()
    if args.log is None:
        args.log = ["/home/httpd/vhosts/digisteden.nl/logs/*"]
    if args.host is None:
        args.host = ["digisteden.nl"]
    if args.target_url is None:
        args.target_url = []
    if args.source_ip is None:
        args.source_ip = []
    if args.default_host is None:
        args.default_host = args.host[0]
    if args.hours is not None and args.hours < 0:
        parser.error("--hours must be non-negative")
    if args.min_shared_ips < 2:
        parser.error("--min-shared-ips must be at least 2")
    report, csv_rows = build_report(args)
    if args.enrich_asn:
        enrich_asn(report, args.asn_cache, args.asn_timeout)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
    if args.csv_output:
        args.csv_output.parent.mkdir(parents=True, exist_ok=True)
        with args.csv_output.open("w", newline="", encoding="utf-8") as stream:
            fields = ["url", "image_asset", "unique_ips", "total_requests", "ip", "requests_from_ip", "first_seen", "last_seen", "user_agents"]
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(csv_rows)
    print(json.dumps(report["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
