#!/usr/bin/env bash
set -euo pipefail

install -m 0644 /tmp/digisteden-schedule-dordrecht.service /etc/systemd/system/digisteden-schedule-dordrecht.service
install -m 0644 /tmp/digisteden-schedule-dov.service /etc/systemd/system/digisteden-schedule-dov.service
install -m 0644 /tmp/digisteden-schedule-altena.service /etc/systemd/system/digisteden-schedule-altena.service
install -m 0644 /tmp/digisteden-schedule-airegio.service /etc/systemd/system/digisteden-schedule-airegio.service
install -m 0644 /tmp/digisteden-schedule-vandaagenmorgen.service /etc/systemd/system/digisteden-schedule-vandaagenmorgen.service

stamp=$(date +%Y%m%d%H%M%S)
for user in dordrecht dov altena airegio.nl vandaagenmorgen; do
    crontab -l -u "$user" > "/root/crontab-${user//./_}.bak.${stamp}" 2>/dev/null || true
    crontab -l -u "$user" 2>/dev/null \
      | sed -E '/schedule:run/ { /^[[:space:]]*#/! s/^/# DISABLED_BY_SYSTEMD /; }' \
      | crontab -u "$user" -
done

systemctl daemon-reload
for service in \
    digisteden-schedule-dordrecht.service \
    digisteden-schedule-dov.service \
    digisteden-schedule-altena.service \
    digisteden-schedule-airegio.service \
    digisteden-schedule-vandaagenmorgen.service; do
    systemctl enable --now "$service"
done

systemctl --no-pager --full status \
    digisteden-schedule-dordrecht.service \
    digisteden-schedule-dov.service \
    digisteden-schedule-altena.service \
    digisteden-schedule-airegio.service \
    digisteden-schedule-vandaagenmorgen.service | sed -n '1,100p'
