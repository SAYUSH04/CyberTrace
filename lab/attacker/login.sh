#!/bin/bash
# One SSH password login. Usage: login.sh USER PASSWORD [TARGET]
# Prints LOGIN_OK or LOGIN_FAILED. Runs `id` on success.
user="$1"; pw="$2"; target="${3:-198.51.100.10}"
if sshpass -p "$pw" ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
     -o ConnectTimeout=4 -o PreferredAuthentications=password -o PubkeyAuthentication=no \
     -o NumberOfPasswordPrompts=1 "$user@$target" 'id' >/dev/null 2>&1; then
  echo LOGIN_OK
else
  echo LOGIN_FAILED
  exit 1
fi
