#!/usr/bin/env python3
"""Office-only loopback control API for crawler-guard dashboards."""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import time
import subprocess
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ip_lookup import lookup_public_ip

BASE = Path("/opt/scripts/crawler-guard")
STATE = BASE / "state"
LOCK = Path("/run/lock/crawler-guard-control.lock")
LOOKUP_LOCK = Path("/run/lock/crawler-guard-origin-lookup.lock")
MAX_BODY_BYTES = 4096
CANARY_EVENTS = STATE / "canary-events.ndjson"
CANARY_SEEN = STATE / "canary-event-ids.json"
CANARY_LOCK = Path("/run/lock/crawler-guard-canary.lock")
CANARY_REPLAY_SECONDS = 300


def config_path() -> Path:
    for candidate in (
        Path("/etc/iris-crawler-guard/crawler-guard.env"),
        Path("/etc/digisteden-crawler-guard/crawler-guard.env"),
    ):
        if candidate.exists():
            return candidate
    return Path("/etc/digisteden-crawler-guard/crawler-guard.env")


CONFIG = config_path()


def write_config(values: dict[str, str]) -> None:
    lines = CONFIG.read_text().splitlines()
    seen, output = set(), []
    for line in lines:
        key = line.split("=", 1)[0]
        if key in values:
            output.append(key + "=" + values[key])
            seen.add(key)
        else:
            output.append(line)
    output.extend(key + "=" + value for key, value in values.items() if key not in seen)
    CONFIG.write_text("\n".join(output) + "\n")


def refresh() -> None:
    subprocess.run([str(BASE / "build_dashboard_summary.py"), str(CONFIG), str(STATE / "policy-last.json"), str(STATE / "control-state.json"), str(STATE / "dashboard-summary.json")], check=True, timeout=30)
    server = "iris" if "iris" in str(CONFIG).lower() else ""
    command = [str(BASE / "render_status.py"), str(STATE / "latest.json"), str(STATE / "status.html"), str(STATE / "dashboard-summary.json")]
    if server:
        command.append(server)
    subprocess.run(command, check=True, timeout=30)
    (STATE / "status.html").chmod(0o644)


def run_policy(flag: str, ip: str):
    with LOCK.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        command = [str(BASE / "crawler_control.py"), str(CONFIG), str(STATE / "latest.json"), str(STATE / "slow-candidates.json"), str(STATE / "control-state.json"), str(STATE / "owner-cache.json"), str(STATE / "events.ndjson"), flag, ip]
        output = subprocess.run(command, check=True, capture_output=True, text=True, timeout=60).stdout
        refresh()
        return json.loads(output)


def lookup_ip(value: str) -> dict:
    address = ipaddress.ip_address(str(value).strip())
    if not address.is_global:
        raise ValueError("Only public IP addresses can be looked up")
    with LOOKUP_LOCK.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        result, cached = lookup_public_ip(str(address), STATE / "owner-cache.json", STATE / "ip-intelligence-cache.json")
    return {"ip": str(address), "cached": cached, **result}


def set_nginx_tooling(enabled: bool) -> None:
    state = Path("/etc/nginx/crawler-guard-tooling-state.conf")
    state.write_text("default " + ("1" if enabled else "0") + ";\n")
    test = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
    if test.returncode:
        raise RuntimeError(test.stderr or test.stdout)
    subprocess.run(["systemctl", "reload", "nginx"], check=True, timeout=30)


def run_disable():
    with LOCK.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        command = [str(BASE / "crawler_control.py"), str(CONFIG), str(STATE / "latest.json"), str(STATE / "slow-candidates.json"), str(STATE / "control-state.json"), str(STATE / "owner-cache.json"), str(STATE / "events.ndjson"), "--disable-tooling"]
        output = subprocess.run(command, check=True, capture_output=True, text=True, timeout=60).stdout
        refresh()
        return json.loads(output)


def set_mode(data: dict):
    tooling = str(data.get("tooling", "on"))
    dry = bool(data.get("dry_run", False))
    if tooling not in {"on", "off"}:
        raise ValueError("invalid tooling state")
    if tooling == "off":
        dry = True
    write_config({"TOOLING_ENABLED": tooling, "MODE": "dry-run" if dry else "apply", "POLICY_MODE": "dry-run" if dry else "apply"})
    set_nginx_tooling(tooling == "on")
    force_lock = CONFIG.parent / "force-apply.lock"
    if tooling == "off":
        force_lock.unlink(missing_ok=True)
        return {"tooling": tooling, "dry_run": dry, "apply_lock": False, "enforcement_cleared": run_disable()}
    if dry:
        force_lock.unlink(missing_ok=True)
    else:
        force_lock.touch(mode=0o600, exist_ok=True)
    refresh()
    return {"tooling": tooling, "dry_run": dry, "apply_lock": force_lock.exists()}


def config_values() -> dict[str, str]:
    values = {}
    try:
        for raw in CONFIG.read_text().splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    except FileNotFoundError:
        pass
    return values


EVENTS_TAIL_DEFAULT = 150   # the dashboard shows the newest 150 events
EVENTS_TAIL_MAX = 2000


def tail_lines(path: Path, count: int, block: int = 65536) -> bytes:
    """Return the last `count` complete lines of a file, reading backwards from
    the end, so the cost does not grow with the size of the file."""
    with path.open("rb") as handle:
        handle.seek(0, 2)
        end = handle.tell()
        data = b""
        position = end
        while position > 0 and data.count(b"\n") <= count:
            step = min(block, position)
            position -= step
            handle.seek(position)
            data = handle.read(step) + data
    lines = data.splitlines(keepends=True)
    if position > 0 and lines:
        lines = lines[1:]  # first line may be cut off mid-way
    return b"".join(lines[-count:])


_LOAD_THRESHOLDS: tuple[float, float, float] = (0.0, 5.0, 10.0)  # (read_at, green_max, amber_max)


def load_thresholds() -> tuple[float, float]:
    """Same thresholds as build_dashboard_summary.py; config re-read at most once a minute."""
    global _LOAD_THRESHOLDS
    if time.time() - _LOAD_THRESHOLDS[0] > 60:
        values = config_values()
        try:
            green, amber = float(values.get("LOAD_GREEN_MAX", 5)), float(values.get("LOAD_AMBER_MAX", 10))
        except ValueError:
            green, amber = 5.0, 10.0
        _LOAD_THRESHOLDS = (time.time(), green, amber)
    return _LOAD_THRESHOLDS[1], _LOAD_THRESHOLDS[2]


def live_load() -> dict:
    """Current load average plus CPU pressure (PSI). Only reads /proc."""
    parts = Path("/proc/loadavg").read_text().split()
    load_1, load_5, load_15 = float(parts[0]), float(parts[1]), float(parts[2])
    cpu_count = os.cpu_count() or 1
    green_max, amber_max = load_thresholds()
    result = {
        "at": time.time(),
        "load_1": load_1, "load_5": load_5, "load_15": load_15,
        "cpu_count": cpu_count,
        "load_per_core": round(load_1 / cpu_count, 2),
        "load_level": "green" if load_1 < green_max else ("amber" if load_1 <= amber_max else "red"),
        "cpu_pressure_avg10": None, "cpu_pressure_avg60": None,
    }
    try:
        for line in Path("/proc/pressure/cpu").read_text().splitlines():
            if line.startswith("some "):
                fields = dict(item.split("=", 1) for item in line.split()[1:])
                result["cpu_pressure_avg10"] = float(fields["avg10"])
                result["cpu_pressure_avg60"] = float(fields["avg60"])
    except (OSError, KeyError, ValueError):
        pass
    return result


def canary_secret() -> bytes:
    path_value = config_values().get("CANARY_API_SECRET_FILE", "").strip()
    if not path_value:
        raise RuntimeError("CANARY_API_SECRET_FILE is not configured")
    path = Path(path_value)
    secret = path.read_bytes().strip()
    if len(secret) < 32:
        raise RuntimeError("canary API secret must contain at least 32 bytes")
    return secret


def verify_canary_signature(headers, raw: bytes) -> None:
    timestamp = headers.get("X-Crawler-Guard-Timestamp", "")
    signature = headers.get("X-Crawler-Guard-Signature", "")
    try:
        timestamp_int = int(timestamp)
    except ValueError as error:
        raise PermissionError("invalid canary timestamp") from error
    if abs(time.time() - timestamp_int) > CANARY_REPLAY_SECONDS:
        raise PermissionError("expired canary signature")
    if not signature.startswith("sha256="):
        raise PermissionError("invalid canary signature format")
    message = timestamp.encode() + b"." + raw
    expected = "sha256=" + hmac.new(canary_secret(), message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise PermissionError("invalid canary signature")


def canary_score(data: dict) -> tuple[int, str]:
    if data.get("allowlist_status") in {"allowlisted", "verified"}:
        return 0, "allowlisted"
    score = 8
    if int(data.get("repeat_hits", 0)) >= 2:
        score += 4
    if int(data.get("unique_user_agents", 0)) >= 3:
        score += 3
    if int(data.get("image_requests", 0)) >= 5:
        score += 2
    if bool(data.get("index_traversal")):
        score += 2
    if not data.get("referer"):
        score += 1
    config = config_values()
    block_score = int(config.get("CANARY_BLOCK_SCORE", "14"))
    challenge_score = int(config.get("CANARY_CHALLENGE_SCORE", "10"))
    mode = config.get("CANARY_ENFORCEMENT_MODE", "report").strip().lower()
    if score >= block_score and mode == "block":
        decision = "block_proposal"
    elif score >= challenge_score:
        decision = "challenge_proposal"
    else:
        decision = "report"
    return score, decision


def record_canary_event(data: dict) -> dict:
    required = ("event_id", "token_id", "ip", "host", "path")
    missing = [key for key in required if not str(data.get(key, "")).strip()]
    if missing:
        raise ValueError("missing canary fields: " + ", ".join(missing))
    event_id = str(data["event_id"]).strip()
    token_id = str(data["token_id"]).strip()
    host = str(data["host"]).strip().lower().rstrip(".")
    path = str(data["path"]).strip()
    try:
        address = ipaddress.ip_address(str(data["ip"]).strip())
    except ValueError as error:
        raise ValueError("invalid canary IP") from error
    if not address.is_global:
        raise ValueError("canary IP must be global")
    if len(event_id) > 128 or len(token_id) > 128 or len(host) > 253 or len(path) > 2048:
        raise ValueError("canary field is too long")
    if not path.startswith("/__canary/"):
        raise ValueError("canary path is outside the reserved namespace")
    status = str(data.get("allowlist_status", "not_allowlisted")).strip().lower()
    if status not in {"not_allowlisted", "allowlisted", "verified"}:
        raise ValueError("invalid allowlist status")
    score, decision = canary_score({**data, "allowlist_status": status})
    now = time.time()
    with CANARY_LOCK.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            seen = json.loads(CANARY_SEEN.read_text()) if CANARY_SEEN.exists() else {}
        except json.JSONDecodeError:
            seen = {}
        seen = {key: value for key, value in seen.items() if now - float(value) <= 86400}
        duplicate = event_id in seen
        if not duplicate:
            seen[event_id] = now
            CANARY_EVENTS.parent.mkdir(parents=True, exist_ok=True)
            event = {
                "received_at": time.time(),
                "type": "canary_hit",
                "event_id": event_id,
                "token_id": token_id,
                "ip": str(address),
                "host": host,
                "path": path,
                "referer": str(data.get("referer", ""))[:2048],
                "user_agent": str(data.get("user_agent", ""))[:1024],
                "allowlist_status": status,
                "score": score,
                "decision": decision,
                "signals": {
                    "repeat_hits": int(data.get("repeat_hits", 0)),
                    "unique_user_agents": int(data.get("unique_user_agents", 0)),
                    "image_requests": int(data.get("image_requests", 0)),
                    "index_traversal": bool(data.get("index_traversal")),
                },
            }
            with CANARY_EVENTS.open("a") as stream:
                stream.write(json.dumps(event, ensure_ascii=False) + "\\n")
        CANARY_SEEN.write_text(json.dumps(seen, sort_keys=True) + "\\n")
    return {"event_id": event_id, "duplicate": duplicate, "score": score, "decision": decision, "enforcement_mode": config_values().get("CANARY_ENFORCEMENT_MODE", "report")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status: HTTPStatus, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def request_data(self) -> tuple[bytes, dict]:
        raw_length = self.headers.get("Content-Length", "")
        try:
            length = int(raw_length)
        except ValueError as error:
            raise ValueError("invalid request length") from error
        if length < 1 or length > MAX_BODY_BYTES:
            raise ValueError("request body must be between 1 and 4096 bytes")
        raw = self.rfile.read(length)
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("request body must be a JSON object")
        return raw, data

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self.reply(HTTPStatus.OK, {"ok": True})
        elif path == "/events-tail":
            try:
                query = dict(item.split("=", 1) for item in self.path.split("?", 1)[1].split("&") if "=" in item) if "?" in self.path else {}
                limit = max(1, min(int(query.get("limit", EVENTS_TAIL_DEFAULT)), EVENTS_TAIL_MAX))
            except ValueError:
                limit = EVENTS_TAIL_DEFAULT
            try:
                body = tail_lines(STATE / "events.ndjson", limit)
            except OSError as error:
                self.reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(error)})
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/load":
            try:
                self.reply(HTTPStatus.OK, {"ok": True, **live_load()})
            except (OSError, ValueError) as error:
                self.reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(error)})
        else:
            self.reply(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self):
        try:
            raw, data = self.request_data()
            if self.path == "/mode":
                result = set_mode(data)
            elif self.path == "/lookup":
                result = lookup_ip(data.get("ip", ""))
            elif self.path == "/canary-event":
                verify_canary_signature(self.headers, raw)
                result = record_canary_event(data)
            elif self.path in ("/urgent", "/remove", "/whitelist"):
                ip = str(data["ip"]).strip()
                ipaddress.ip_address(ip)
                flags = {"/urgent": "--urgent", "/remove": "--remove", "/whitelist": "--whitelist"}
                result = run_policy(flags[self.path], ip)
            else:
                raise ValueError("not found")
            self.reply(HTTPStatus.OK, {"ok": True, "result": result})
        except PermissionError as error:
            self.reply(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": str(error)})
        except ValueError as error:
            self.reply(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(error)})
        except Exception as error:
            self.reply(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(error)})


ThreadingHTTPServer(("127.0.0.1", 9187), Handler).serve_forever()
