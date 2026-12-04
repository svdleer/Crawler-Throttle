#!/usr/bin/env python3
"""Report-only detector for ID-enumerating scrapers behind residential proxies.

Reads the tail of a Plesk/Apache access log and scores each client IP on
combined behaviour. No single feature is treated as proof. The output is a
candidate list; it never blocks or challenges anything by itself.

Features (per IP, inside the window):
  F1  volume          >= MIN_REQ requests
  F2  id sweep        >= 80% of content requests hit a distinct /<section>/<id>/ path
  F3  no assets       < 3% of requests are CSS/JS/images/fonts
  F4  fixed identity  exactly one User-Agent and at most 4 distinct referers
  F5  referer pattern >= 90% of content requests carry a site-root referer, none without
  F6  sequential ids  >= 60% of consecutive content ids go up (informational, +1)

Flag when F1 and F2 hold and at least 3 of F3-F6 hold.

Exclusions: declared bots, trusted networks file, known-good bot networks file.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import ipaddress
import json
import os
import re
import sys
import tempfile

LOG_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d+) (\S+) "([^"]*)" "([^"]*)"')
CONTENT_RE = re.compile(r"^/(nieuws|agenda|ondernemend|columns|adressen|vacatures)/(\d+)(?:/|$)")
ASSET_RE = re.compile(r"\.(css|js|png|jpe?g|gif|svg|webp|woff2?|ico|map)(\?|$)|^/(img|images|storage|build|assets|livewire|__api__)")
ROOT_REF_RE = re.compile(r"^https?://[^/]+/?$")
BOT_WORDS = ("bot", "spider", "crawl", "semrush", "ahrefs", "meta-external", "bytespider",
             "gpt", "claude", "amazon", "slurp", "facebookexternalhit", "monitor", "lead")
NET_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?|[0-9a-fA-F:]{3,}(?:/\d{1,3})?)")


def load_networks(path: str | None) -> list:
    nets = []
    if not path or not os.path.exists(path):
        return nets
    for line in open(path, errors="ignore"):
        line = line.split("#", 1)[0]
        for tok in NET_RE.findall(line):
            try:
                nets.append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                pass
    return nets


def in_nets(ip: str, nets: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets if n.version == addr.version)


def tail_lines(path: str, max_bytes: int):
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        if size > max_bytes:
            fh.seek(size - max_bytes)
            fh.readline()
        for raw in fh:
            yield raw.decode("utf-8", "ignore")


def analyse(args) -> dict:
    now = dt.datetime.now(dt.timezone.utc)
    since = now - dt.timedelta(minutes=args.minutes)
    trusted = load_networks(args.trusted_file)
    for extra in args.exclude_file or []:
        trusted += load_networks(extra)

    per = collections.defaultdict(lambda: {
        "req": 0, "assets": 0, "content": [], "uas": set(), "refs": collections.Counter(),
        "root_ref": 0, "no_ref": 0, "first": None, "last": None, "status": collections.Counter(),
    })
    scanned = 0
    for line in tail_lines(args.log, args.max_bytes):
        m = LOG_RE.match(line)
        if not m:
            continue
        ip, ts, method, path, status, _size, ref, ua = m.groups()
        try:
            when = dt.datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        if when < since:
            continue
        scanned += 1
        d = per[ip]
        d["req"] += 1
        d["status"][status] += 1
        d["uas"].add(ua)
        d["first"] = d["first"] or when
        d["last"] = when
        if ASSET_RE.search(path):
            d["assets"] += 1
        mm = CONTENT_RE.match(path.split("?", 1)[0])
        if mm and method == "GET":
            d["content"].append((mm.group(1), int(mm.group(2))))
            d["refs"][ref[:60]] += 1
            if ref == "-":
                d["no_ref"] += 1
            elif ROOT_REF_RE.match(ref):
                d["root_ref"] += 1

    candidates = []
    for ip, d in per.items():
        if d["req"] < args.min_req or not d["content"]:
            continue
        if any(any(w in ua.lower() for w in BOT_WORDS) for ua in d["uas"]):
            continue
        if in_nets(ip, trusted):
            continue
        n_content = len(d["content"])
        distinct = len(set(d["content"]))
        ids = [i for _s, i in d["content"]]
        asc = sum(1 for a, b in zip(ids, ids[1:]) if b > a) / max(1, len(ids) - 1)
        f = {
            "F2_id_sweep": distinct / n_content >= 0.8 and distinct >= args.min_distinct,
            "F3_no_assets": d["assets"] / d["req"] < 0.03,
            "F4_fixed_identity": len(d["uas"]) == 1 and len(d["refs"]) <= 4,
            "F5_referer_pattern": d["root_ref"] / n_content >= 0.9 and d["no_ref"] == 0,
            "F6_sequential": asc >= 0.6,
        }
        if not f["F2_id_sweep"]:
            continue
        hits = sum(1 for k in ("F3_no_assets", "F4_fixed_identity", "F5_referer_pattern", "F6_sequential") if f[k])
        if hits < 3:
            continue
        candidates.append({
            "ip": ip, "requests": d["req"], "content_requests": n_content, "distinct_content": distinct,
            "asset_share": round(d["assets"] / d["req"], 4), "ascending_share": round(asc, 2),
            "root_referer_share": round(d["root_ref"] / n_content, 2), "user_agents": len(d["uas"]),
            "ua": next(iter(d["uas"]))[:120], "features": f, "score": hits + 2,
            "first": d["first"].isoformat(), "last": d["last"].isoformat(),
            "status": dict(d["status"].most_common(4)),
        })
    candidates.sort(key=lambda c: -c["requests"])
    return {
        "generated_at": now.isoformat(), "mode": "report", "log": args.log, "window_minutes": args.minutes,
        "min_req": args.min_req, "min_distinct": args.min_distinct,
        "lines_in_window": scanned, "ips_seen": len(per), "candidate_count": len(candidates),
        "candidate_requests": sum(c["requests"] for c in candidates), "candidates": candidates,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", default="/home/httpd/vhosts/digisteden.nl/logs/access_ssl_log")
    ap.add_argument("--minutes", type=int, default=60)
    ap.add_argument("--min-req", type=int, default=50)
    ap.add_argument("--min-distinct", type=int, default=40,
                    help="distinct article/agenda IDs needed for the ID-sweep feature (F2)")
    ap.add_argument("--max-bytes", type=int, default=120_000_000)
    ap.add_argument("--trusted-file", default="/etc/nginx/plesk-trusted-ips.conf")
    ap.add_argument("--exclude-file", action="append")
    ap.add_argument("--output", help="write JSON report atomically to this path")
    ap.add_argument("--events", help="append one NDJSON line per candidate to this path")
    args = ap.parse_args()

    report = analyse(args)
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(args.output) or ".", prefix=".scraper-")
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.chmod(tmp, 0o640)
        os.replace(tmp, args.output)
    if args.events:
        with open(args.events, "a") as fh:
            for c in report["candidates"]:
                fh.write(json.dumps({"at": report["generated_at"], "type": "scraper_candidate",
                                     "mode": "report", "ip": c["ip"], "score": c["score"],
                                     "requests": c["requests"]}) + "\n")
    summary = {k: report[k] for k in ("window_minutes", "lines_in_window", "ips_seen", "candidate_count", "candidate_requests")}
    print(json.dumps(summary))
    for c in report["candidates"][:15]:
        print("%5d req  %-40s distinct=%d assets=%.1f%% asc=%.0f%% rootref=%.0f%% score=%d" % (
            c["requests"], c["ip"], c["distinct_content"], 100 * c["asset_share"],
            100 * c["ascending_share"], 100 * c["root_referer_share"], c["score"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
