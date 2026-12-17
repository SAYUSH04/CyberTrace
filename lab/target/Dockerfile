# The server being attacked: OpenSSH + rsyslog (writes /var/log/auth.log) + iptables,
# plus a tiny endpoint sensor (writes /var/log/lab-sensor.log: new programs and new files).
FROM ubuntu:24.04
# Retry the package index: Ubuntu mirrors are sometimes mid-sync ("File has unexpected size").
RUN for i in 1 2 3 4; do apt-get -o Acquire::Retries=3 update && break; echo "apt update failed, retrying"; sleep 15; done \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server rsyslog iptables procps passwd python3 \
 && rm -rf /var/lib/apt/lists/*
# Lab accounts. alice has a weak password on purpose (it is in the attacker's word list).
# These exist only inside this container. Never reuse them anywhere.
RUN useradd -m -s /bin/bash alice && echo 'alice:sunshine1' | chpasswd \
 && useradd -m -s /bin/bash bob && echo 'bob:Lab-Only-7f3k9Q' | chpasswd
COPY rsyslog.conf /etc/rsyslog.conf
COPY sshd_lab.conf /etc/ssh/sshd_config.d/lab.conf
COPY start.sh /start.sh
COPY sensor.py /lab/sensor.py
RUN chmod +x /start.sh
CMD ["/start.sh"]
