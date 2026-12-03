#!/usr/bin/env python3
"""Keep events.ndjson small: move events older than EVENTS_RETENTION_DAYS (default 7)
into a gzipped archive file and keep the rest.

Writers (crawler_control.py, php_fpm_recovery.py) append to the file at any time
and are not blocked. To avoid losing their lines:
  1. read the file and write the events to keep into a temp file,
  2. copy any bytes appended meanwhile into the temp file,
  3. atomically rename the temp file over events.ndjson,
  4. after a short pause, copy anything a writer still appended to the old file
     (it had it open during the rename) onto the end of the new file.
Lines that cannot be parsed or have no timestamp are kept, never dropped.

Usage: prune_events.py [config.env] [--dry-run]
"""
from __future__ import annotations

import gzip
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path("/opt/scripts/crawler-guard")
DEFAULT_CONFIGS = (
    Path("/etc/digisteden-crawler-guard/crawler-guard.env"),
    Path("/etc/iris-crawler-guard/crawler-guard.env"),
)


def env(path: Path | None) -> dict[str, str]:
    values: dict[str, str] = {}
    if path and path.exists():
        for raw in path.read_text().splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
    return values


def is_old(line: bytes, cutoff: datetime) -> bool:
    try:
        stamp = json.loads(line).get("at")
        when = datetime.fromisoformat(stamp)
    except (ValueError, TypeError, AttributeError):
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when < cutoff


def copy_range(src: Path, start: int, dst, chunk: int = 1 << 20) -> int:
    """Append bytes [start, end-of-file) of src to the open file dst; return new offset."""
    with src.open("rb") as handle:
        handle.seek(start)
        while True:
            data = handle.read(chunk)
            if not data:
                return handle.tell()
            dst.write(data)


def prune(events: Path, archive_dir: Path, days: int, dry_run: bool = False,
          settle_seconds: float = 2.0, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    if not events.exists():
        return {"status": "missing", "file": str(events)}
    size0 = events.stat().st_size
    with events.open("rb") as handle:
        data = handle.read(size0)
    lines = data.splitlines(keepends=True)
    if lines and not lines[-1].endswith(b"\n"):
        # A writer was mid-line at size0: leave that tail for the catch-up copy.
        size0 -= len(lines[-1])
        lines = lines[:-1]
    old = [line for line in lines if is_old(line, cutoff)]
    keep = [line for line in lines if not is_old(line, cutoff)]
    result = {"status": "dry-run" if dry_run else "pruned", "cutoff": cutoff.isoformat(),
              "lines_before": len(lines), "archived": len(old), "kept": len(keep),
              "bytes_before": events.stat().st_size}
    if dry_run or not old:
        if not old:
            result["status"] = "nothing-to-archive"
        return result

    archive_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
    archive = archive_dir / f"events-until-{cutoff:%Y%m%d}-{now:%H%M%S}.ndjson.gz"
    with gzip.open(archive, "wb") as out:
        out.writelines(old)
    os.chmod(archive, 0o640)

    stat = events.stat()
    tmp = events.with_name(f".{events.name}.prune-{os.getpid()}")
    with tmp.open("wb") as out:
        out.writelines(keep)
        offset = size0
        for _ in range(5):  # catch up with lines appended while we worked
            offset = copy_range(events, offset, out)
            out.flush()
            if events.stat().st_size == offset:
                break
        os.fchmod(out.fileno(), stat.st_mode & 0o7777)
        os.fchown(out.fileno(), stat.st_uid, stat.st_gid)
        os.fsync(out.fileno())
    old_handle = events.open("rb")          # keep the old inode reachable
    os.replace(tmp, events)
    time.sleep(settle_seconds)               # let a writer holding the old file finish
    old_handle.seek(0, os.SEEK_END)
    late_end = old_handle.tell()
    late = b""
    if late_end > offset:
        old_handle.seek(offset)
        late = old_handle.read(late_end - offset)
    old_handle.close()
    if late:
        with events.open("ab") as out:
            out.write(late)
    result.update({"archive": str(archive), "late_bytes_recovered": len(late),
                   "bytes_after": events.stat().st_size})
    return result


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    dry_run = "--dry-run" in argv
    config_path = Path(args[0]) if args else next((p for p in DEFAULT_CONFIGS if p.exists()), None)
    config = env(config_path)
    try:
        days = int(config.get("EVENTS_RETENTION_DAYS", "7"))
    except ValueError:
        days = 7
    if days < 2:
        print(f"prune_events: EVENTS_RETENTION_DAYS={days} is below the 24 h the dashboard needs; using 2",
              file=sys.stderr)
        days = 2
    events = Path(config.get("EVENTS_FILE", str(BASE / "state/events.ndjson")))
    archive_dir = Path(config.get("EVENTS_ARCHIVE_DIR", str(BASE / "state/archive")))
    result = prune(events, archive_dir, days, dry_run=dry_run)
    result["retention_days"] = days
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
