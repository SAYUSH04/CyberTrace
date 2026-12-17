#!/bin/bash
# Start the logger, then the SSH server in the foreground (keeps the container running).
mkdir -p /run/sshd /var/spool/rsyslog
touch /var/log/auth.log && chmod 644 /var/log/auth.log
rsyslogd
python3 /lab/sensor.py &   # Day 15: endpoint sensor
exec /usr/sbin/sshd -D
