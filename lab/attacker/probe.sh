#!/bin/bash
# Used by CyberTrace's post-action check: can this machine still reach the server's SSH port?
# Prints PORT_OPEN or PORT_BLOCKED. If a password was found earlier, also tries to log in with it
# and prints LOGIN_OK or LOGIN_FAILED.
target=198.51.100.10
if timeout 4 bash -c "exec 3<>/dev/tcp/$target/22" 2>/dev/null; then echo PORT_OPEN; else echo PORT_BLOCKED; exit 0; fi
if [ -f /tmp/found_password ]; then
  read -r user pw < /tmp/found_password
  /lab/login.sh "$user" "$pw" "$target"
fi
exit 0
