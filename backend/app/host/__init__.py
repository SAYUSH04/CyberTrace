"""Day 28: watch the computer CyberTrace runs on, live, without Docker or Wazuh.

windows.py reads the Windows event logs (also from inside WSL), linux.py reads journald or /var/log/auth.log.
Read-only: nothing on the computer is ever changed. An approved action on it is recommended as commands.
"""
