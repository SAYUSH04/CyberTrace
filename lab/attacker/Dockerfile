# Attacker / employee machine: just an SSH client and a few scripts.
FROM ubuntu:24.04
# Retry the package index: Ubuntu mirrors are sometimes mid-sync ("File has unexpected size").
RUN for i in 1 2 3 4; do apt-get -o Acquire::Retries=3 update && break; echo "apt update failed, retrying"; sleep 15; done \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-client sshpass \
 && rm -rf /var/lib/apt/lists/*
COPY wordlist.txt brute.sh login.sh probe.sh malware.sh /lab/
RUN chmod +x /lab/*.sh
CMD ["sleep", "infinity"]
