"""Day 18: real-time operation.

- bus.py      every case change is published; the dashboard receives it over Server-Sent Events
- worker.py   analysis runs in the background, so new alerts never wait for the LLM
- monitor.py  a watcher that reads the lab, the endpoint sensor and Wazuh every few seconds
              and opens cases by itself (no button needed)
"""
