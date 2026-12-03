#!/usr/bin/env python3
"""Render a verified Meta CIDR flag include for the Facebook Nginx throttle."""
from __future__ import annotations

import ipaddress
import subprocess
from pathlib import Path

SOURCE = Path("/etc/nginx/facebook-crawlers.conf")
OUTPUT = Path("/etc/nginx/facebook-crawler-verified.conf")


def networks() -> list[ipaddress._BaseNetwork]:
    values: set[ipaddress._BaseNetwork] = set()
    for raw in SOURCE.read_text().splitlines():
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        try:
            values.add(ipaddress.ip_network(text.split()[0].rstrip(";"), strict=False))
        except ValueError:
            continue
    return sorted(values, key=lambda value: (value.version, int(value.network_address), value.prefixlen))


def render(values: list[ipaddress._BaseNetwork]) -> str:
    lines = [
        "# Generated from /etc/nginx/facebook-crawlers.conf; do not edit.",
        "# Only Meta-ASN source ranges receive value 1 in $facebook_verified_ip.",
    ]
    lines.extend(f"{value} 1;" for value in values)
    return "\n".join(lines) + "\n"


def main() -> int:
    content = render(networks())
    old = OUTPUT.read_text() if OUTPUT.exists() else None
    if old == content:
        return 0
    temporary = OUTPUT.with_suffix(OUTPUT.suffix + ".tmp")
    temporary.write_text(content)
    temporary.replace(OUTPUT)
    if subprocess.run(["nginx", "-t"], capture_output=True, text=True).returncode == 0:
        subprocess.run(["systemctl", "reload", "nginx"], check=False)
        return 0
    if old is None:
        OUTPUT.unlink(missing_ok=True)
    else:
        OUTPUT.write_text(old)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
