#!/usr/bin/env python3
"""Read Plesk IP-banning trusted addresses for crawler-guard enforcement.

Plesk's ``ip_ban --trusted`` list is authoritative.  The same entries are
rendered as an Nginx ``geo`` include so trusted administrators are also outside
Nginx crawler rate-limit keys.
"""
from __future__ import annotations

import ipaddress
import subprocess
from pathlib import Path

PLESK_COMMAND = ("plesk", "bin", "ip_ban", "--trusted")
DEFAULT_NGINX_INCLUDE = Path("/etc/nginx/plesk-trusted-ips.conf")


def enabled(config: dict[str, str]) -> bool:
    return config.get("PLESK_TRUSTED_IPS_ENABLED", "on").lower() in {"on", "true", "1", "yes"}


def include_path(config: dict[str, str]) -> Path:
    return Path(config.get("PLESK_TRUSTED_IPS_FILE", str(DEFAULT_NGINX_INCLUDE)))


def parse_trusted(text: str) -> list[ipaddress._BaseNetwork]:
    """Parse Plesk's header plus one address/CIDR per following line."""
    networks: list[ipaddress._BaseNetwork] = []
    for raw in text.splitlines():
        token = raw.strip().split(maxsplit=1)[0] if raw.strip() else ""
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return networks


def read_include(path: Path) -> list[ipaddress._BaseNetwork]:
    try:
        return parse_trusted(path.read_text())
    except FileNotFoundError:
        return []


def render_include(networks: list[ipaddress._BaseNetwork]) -> str:
    lines = [
        "# Generated from `plesk bin ip_ban --trusted`; do not edit.",
        "# Plesk-trusted clients are outside the Nginx crawler rate-limit keys.",
    ]
    lines.extend(f"{network} 0;" for network in sorted(networks, key=lambda value: (value.version, int(value.network_address), value.prefixlen)))
    return "\n".join(lines) + "\n"


def refresh(config: dict[str, str]) -> tuple[list[ipaddress._BaseNetwork], bool]:
    """Return the current Plesk trusted networks and whether its include changed.

    If Plesk is temporarily unavailable, retain the last successfully rendered
    include rather than replacing it with an empty allowlist.
    """
    if not enabled(config):
        return [], False
    path = include_path(config)
    try:
        result = subprocess.run(PLESK_COMMAND, capture_output=True, text=True, timeout=15, check=True)
        networks = parse_trusted(result.stdout)
    except (OSError, subprocess.SubprocessError):
        return read_include(path), False

    content = render_include(networks)
    try:
        changed = path.read_text() != content
    except FileNotFoundError:
        changed = True
    if changed:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(content)
        temporary.replace(path)
        # The include is part of Nginx's trusted-client geo. Reload only when
        # Plesk's source list changed, after retaining the prior live config if
        # validation fails.
        if subprocess.run(["nginx", "-t"], capture_output=True, text=True).returncode == 0:
            subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, text=True)
    return networks, changed


def overlaps(value: str, networks: list[ipaddress._BaseNetwork]) -> bool:
    """Match an IP exactly or reject a CIDR that would include trusted clients."""
    try:
        target = ipaddress.ip_network(value, strict=False) if "/" in str(value) else ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(target, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return any(target.version == network.version and target in network for network in networks)
    return any(target.version == network.version and target.overlaps(network) for network in networks)
