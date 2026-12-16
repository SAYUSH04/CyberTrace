"""A tiny endpoint sensor for the lab server, like a very small EDR (Day 15).

Twice a second it writes one JSON line per change to /var/log/lab-sensor.log:
  process_start       a new program is running (pid, user, name, exe path, command line)
  process_terminated  a program it saw has stopped
  file_created        a new or changed file under /home, /tmp, /var/tmp or /dev/shm (with sha256)

To keep the log readable it ignores root programs that live in system folders
(the docker exec commands CyberTrace itself runs), and itself.
"""

import hashlib
import json
import os
import pwd
import time
from datetime import UTC, datetime

LOG = "/var/log/lab-sensor.log"
HOST = "lab-server-01"
WATCH = ["/home", "/tmp", "/var/tmp", "/dev/shm"]
SYSTEM = ("/usr/", "/bin/", "/sbin/", "/lib")


def write(kind: str, **fields) -> None:
    line = {"ts": datetime.now(UTC).isoformat(), "host": HOST, "type": kind, **fields}
    with open(LOG, "a") as f:
        f.write(json.dumps(line) + "\n")


def proc_info(pid: str) -> dict | None:
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
        with open(f"/proc/{pid}/comm") as f:
            name = f.read().strip()
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            args = f.read().split(b"\0")
        cmd = b" ".join(args).decode(errors="replace").strip()
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:  # another user's process: Docker drops the ptrace capability, so use argv[0]
            exe = args[0].decode(errors="replace") if args and args[0] else ""
        with open(f"/proc/{pid}/status") as f:
            ppid = next(int(x.split()[1]) for x in f if x.startswith("PPid:"))
    except (OSError, StopIteration):
        return None
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = str(uid)
    return {"pid": int(pid), "ppid": ppid, "user": user, "name": name, "exe": exe, "cmd": cmd[:300]}


def sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def main() -> None:
    open(LOG, "a").close()
    os.chmod(LOG, 0o644)
    me = str(os.getpid())
    running: dict[str, dict] = {}
    ignored = {p for p in os.listdir("/proc") if p.isdigit()}  # already running at start
    last_scan = time.time()
    while True:
        pids = {p for p in os.listdir("/proc") if p.isdigit()}
        for pid in sorted(pids - set(running) - ignored, key=int):
            info = proc_info(pid)
            if info is None or pid == me:
                ignored.add(pid)
                continue
            if info["user"] == "root" and info["exe"].startswith(SYSTEM) and info["name"] != "sshd":
                ignored.add(pid)
                continue
            if info["name"] == "sshd":  # sshd children are covered by auth.log
                ignored.add(pid)
                continue
            running[pid] = info
            write("process_start", **info)
        for pid in set(running) - pids:
            info = running.pop(pid)
            write("process_terminated", pid=info["pid"], user=info["user"], name=info["name"], exe=info["exe"])
        ignored &= pids

        now = time.time()
        for root in WATCH:
            for folder, _dirs, files in os.walk(root):
                for name in files:
                    path = os.path.join(folder, name)
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    if st.st_mtime >= last_scan - 0.1 and st.st_mtime < now:
                        try:
                            owner = pwd.getpwuid(st.st_uid).pw_name
                        except KeyError:
                            owner = str(st.st_uid)
                        write("file_created", path=path, user=owner, size=st.st_size,
                              executable=bool(st.st_mode & 0o111), sha256=sha256(path))
        last_scan = now
        time.sleep(0.5)


if __name__ == "__main__":
    main()
