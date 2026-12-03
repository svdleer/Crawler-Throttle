#!/usr/bin/env python3
"""Refresh load data in latest.json (called before dashboard build)."""
import json
import sys
from pathlib import Path

try:
    latest_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/opt/scripts/crawler-guard/state/latest.json")
    
    if not latest_path.exists():
        sys.exit(0)
    
    # Read current state
    data = json.loads(latest_path.read_text())
    
    # Update load from /proc/loadavg
    try:
        parts = Path('/proc/loadavg').read_text().split()
        data['load'] = float(parts[0])
        data['load_5'] = float(parts[1])
        data['load_15'] = float(parts[2])
    except (ValueError, FileNotFoundError):
        pass
    
    # Atomic write
    tmp = latest_path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False))
    tmp.chmod(0o640)
    tmp.replace(latest_path)
    
except Exception as e:
    print(f"Warning: could not refresh load in latest.json: {e}", file=sys.stderr)
    sys.exit(0)
