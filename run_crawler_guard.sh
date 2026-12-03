#!/bin/sh
set -eu

BASE=/opt/scripts/crawler-guard
CONFIG=/etc/digisteden-crawler-guard/crawler-guard.env
STATE=$BASE/state
LOCK=/run/lock/digisteden-crawler-guard.lock

# Never allow overlapping cron runs to race on state and Cloudflare updates.
exec 9>"$LOCK"
flock -n 9 || exit 0

if [ -f /etc/digisteden-crawler-guard/force-apply.lock ]; then
    mode=$(grep '^MODE=' "$CONFIG" | tail -1 | cut -d= -f2)
    policy=$(grep '^POLICY_MODE=' "$CONFIG" | tail -1 | cut -d= -f2)
    if [ "$mode" != "apply" ] || [ "$policy" != "apply" ]; then
        echo "Apply-only lock rejects MODE=$mode POLICY_MODE=$policy" >&2
        exit 1
    fi
fi

umask 027
mkdir -p "$STATE"
JSON_TMP=$(mktemp "$STATE/latest.json.XXXXXX")
POLICY_TMP=$(mktemp "$STATE/policy-last.json.XXXXXX")
SUMMARY_TMP=$(mktemp "$STATE/dashboard-summary.json.XXXXXX")
HTML_TMP=$(mktemp "$STATE/status.html.XXXXXX")
trap 'rm -f "$JSON_TMP" "$POLICY_TMP" "$SUMMARY_TMP" "$HTML_TMP"' EXIT

# Update load data first (before light_monitor runs)
"$BASE/update_load.py" "$STATE/latest.json"
LOAD_DATA=$(cat "$STATE/latest.json")

if "$BASE/light_monitor.py" "$CONFIG" "$STATE/light-monitor-state.json" "$JSON_TMP" "$STATE/slow-candidates.json"; then
    # Merge: preserve load data from update_load.py, add IP traffic from light_monitor
    python3 << 'MERGE_EOF'
import json, sys
from pathlib import Path

state_dir = Path(sys.argv[1])
load_file = state_dir / 'latest.json'
monitor_file = Path(sys.argv[2])

try:
    load_data = json.loads(load_file.read_text())
except:
    load_data = {}

try:
    monitor_data = json.loads(monitor_file.read_text())
    load_data.update(monitor_data)
except:
    pass

load_file.write_text(json.dumps(load_data))
MERGE_EOF
    python3 -c "
import json, sys
from pathlib import Path

state_dir = Path('$STATE')
load_file = state_dir / 'latest.json'
monitor_file = Path('$JSON_TMP')

try:
    load_data = json.loads(load_file.read_text())
except:
    load_data = {}

try:
    monitor_data = json.loads(monitor_file.read_text())
    load_data.update(monitor_data)
except:
    pass

load_file.write_text(json.dumps(load_data))
"

    # Control-plane release: the scheduled path is explicitly local dry-run.
    # Any later apply run must be a separate, reviewed manual operation.
    "$BASE/crawler_control.py" "$CONFIG" "$STATE/latest.json" "$STATE/slow-candidates.json" \
        "$STATE/control-state.json" "$STATE/owner-cache.json" "$STATE/events.ndjson" \
        > "$POLICY_TMP"
    mv "$POLICY_TMP" "$STATE/policy-last.json"

    "$BASE/build_dashboard_summary.py" "$CONFIG" "$STATE/policy-last.json" \
        "$STATE/control-state.json" "$SUMMARY_TMP"
    mv "$SUMMARY_TMP" "$STATE/dashboard-summary.json"
    chmod 0644 "$STATE/events.ndjson" "$STATE/dashboard-summary.json"

    "$BASE/render_status.py" "$STATE/latest.json" "$HTML_TMP" "$STATE/dashboard-summary.json"
    mv "$HTML_TMP" "$STATE/status.html"
    chmod 0644 "$STATE/status.html"
else
    exit 1
fi
