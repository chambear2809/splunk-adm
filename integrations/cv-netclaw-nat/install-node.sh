#!/bin/sh
set -eu
install -d -m 0750 -o root -g 65532 /usr/local/libexec/atlas-netclaw-nat /var/log/atlas-netclaw-nat
install -d -m 0700 -o 65532 -g 65532 /var/lib/atlas-netclaw-nat-shipper
install -m 0750 run-node-collector.py /usr/local/libexec/atlas-netclaw-nat/run-node-collector.py
install -m 0644 atlas-netclaw-nat.service /etc/systemd/system/atlas-netclaw-nat.service
install -m 0644 atlas-netclaw-nat.logrotate /etc/logrotate.d/atlas-netclaw-nat
systemctl daemon-reload
systemctl enable atlas-netclaw-nat.service
systemctl restart atlas-netclaw-nat.service
