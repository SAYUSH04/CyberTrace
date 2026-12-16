# Attacker / employee machine: just an SSH client and a few scripts.
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-client sshpass \
 && rm -rf /var/lib/apt/lists/*
COPY wordlist.txt brute.sh login.sh probe.sh malware.sh /lab/
RUN chmod +x /lab/*.sh
CMD ["sleep", "infinity"]
