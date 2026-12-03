#!/bin/sh
# Slow path (every 30s): escalation ladder + Cloudflare edge block + dashboard.
# It does NOT run light_monitor -- the fast path (fast_block.py, every 10s) owns
# reading the log and refreshing latest.json. This consumes that latest.json.
#
# Placeholders to substitute per host on install:
#   __CONFIG__    e.g. /etc/digisteden-crawler-guard/crawler-guard.env
#   __LOCKNAME__  e.g. digisteden-crawler-guard.lock
#   __FORCELOCK__ e.g. /etc/digisteden-crawler-guard/force-apply.lock
#   __SERVER__    render_status server arg: "" for digisteden, "iris" for iris
set -eu
BASE=/opt/scripts/crawler-guard
CONFIG=__CONFIG__
STATE=$BASE/state
LOCK=/run/lock/__LOCKNAME__
exec 9>"$LOCK"
flock -n 9 || exit 0
if [ -f __FORCELOCK__ ]; then
    mode=$(grep '^MODE=' "$CONFIG" | tail -1 | cut -d= -f2)
    policy=$(grep '^POLICY_MODE=' "$CONFIG" | tail -1 | cut -d= -f2)
    if [ "$mode" != "apply" ] || [ "$policy" != "apply" ]; then
        echo "Apply-only lock rejects MODE=$mode POLICY_MODE=$policy" >&2
        exit 1
    fi
fi
umask 027
mkdir -p "$STATE"
[ -f "$STATE/latest.json" ] || exit 0   # nothing to act on yet
POLICY_TMP=$(mktemp "$STATE/policy-last.json.XXXXXX")
SUMMARY_TMP=$(mktemp "$STATE/dashboard-summary.json.XXXXXX")
HTML_TMP=$(mktemp "$STATE/status.html.XXXXXX")
trap 'rm -f "$POLICY_TMP" "$SUMMARY_TMP" "$HTML_TMP"' EXIT
"$BASE/crawler_control.py" "$CONFIG" "$STATE/latest.json" "$STATE/slow-candidates.json" \
    "$STATE/control-state.json" "$STATE/owner-cache.json" "$STATE/events.ndjson" \
    > "$POLICY_TMP"
mv "$POLICY_TMP" "$STATE/policy-last.json"
"$BASE/build_dashboard_summary.py" "$CONFIG" "$STATE/policy-last.json" \
    "$STATE/control-state.json" "$SUMMARY_TMP"
mv "$SUMMARY_TMP" "$STATE/dashboard-summary.json"
chmod 0644 "$STATE/events.ndjson" "$STATE/dashboard-summary.json"
"$BASE/render_status.py" "$STATE/latest.json" "$HTML_TMP" "$STATE/dashboard-summary.json" __SERVER__
mv "$HTML_TMP" "$STATE/status.html"
chmod 0644 "$STATE/status.html"
