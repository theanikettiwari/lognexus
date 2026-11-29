#!/usr/bin/env python3
"""LOG NEXUS endpoint agent: collect -> normalize -> send. Standard library only.

  python agent.py --config config.json            # normal operation
  python agent.py --config config.json --once     # single collection pass
  python agent.py --demo --server http://localhost:8000   # synthetic data, any OS
"""
import argparse
import json
import os
import platform
import random
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

import normalizers as nz

VERSION = "1.0.0"
HOST = socket.gethostname()
IS_WINDOWS = platform.system() == "Windows"
OS_NAME = "Windows" if IS_WINDOWS else platform.system()
MAX_BUFFER = 5000

DEFAULT_CONFIG = {
    "server_url": "http://localhost:8000",
    "api_key": "dev-key-change-me",
    "agent_id": "",
    "interval_seconds": 10,
    "batch_size": 200,
    "state_file": "agent_state.json",
    "windows_logs": ["System", "Application"],      # add "Security" if running as Administrator
    "linux_files": [
        {"path": "/var/log/syslog", "source_type": "linux_syslog"},
        {"path": "/var/log/auth.log", "source_type": "linux_auth"},
        {"path": "/var/log/messages", "source_type": "linux_syslog"},
    ],
    "app_logs": [],                                  # [{"path": "...", "app": "myapp"}]
}


def log(msg):
    print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, path)


# ------------------------------------------------------------------ collectors
def read_new_lines(path, state, first_run_from_start=False):
    """Tail a file, tracking inode + offset so rotation/truncation is handled."""
    try:
        st = os.stat(path)
    except OSError:
        return []
    key = f"file:{path}"
    pos = state.get(key, {})
    inode, offset = pos.get("inode"), pos.get("offset")
    if offset is None:
        offset = 0 if first_run_from_start else st.st_size
    elif inode != st.st_ino or st.st_size < offset:
        offset = 0  # rotated or truncated
    try:
        with open(path, "r", errors="replace") as f:
            f.seek(offset)
            data = f.read(5_000_000)
            new_offset = f.tell()
    except OSError as exc:
        log(f"cannot read {path}: {exc}")
        return []
    if data and not data.endswith("\n"):  # keep incomplete last line for next pass
        cut = data.rfind("\n") + 1
        new_offset -= len(data[cut:].encode("utf-8", "replace"))
        data = data[:cut]
    state[key] = {"inode": st.st_ino, "offset": new_offset}
    return data.splitlines()


def collect_linux(cfg, state, from_start):
    events = []
    for spec in cfg["linux_files"]:
        for line in read_new_lines(spec["path"], state, from_start):
            ev = nz.parse_syslog_line(line, HOST, spec.get("source_type", "linux_syslog"))
            if ev:
                events.append(ev)
    return events


def collect_app_logs(cfg, state, from_start):
    events = []
    for spec in cfg["app_logs"]:
        app = spec.get("app") or os.path.basename(spec["path"])
        for line in read_new_lines(spec["path"], state, from_start):
            ev = nz.parse_app_line(line, HOST, OS_NAME, app)
            if ev:
                events.append(ev)
    return events


def collect_windows(cfg, state, _from_start):
    events = []
    for log_name in cfg["windows_logs"]:
        last = state.get(f"win:{log_name}", 0)
        ps = (f"Get-WinEvent -LogName '{log_name}' -MaxEvents 300 -ErrorAction SilentlyContinue | "
              "Where-Object { $_.RecordId -gt " + str(last) + " } | "
              "Select-Object RecordId,Id,Level,LevelDisplayName,ProviderName,LogName,"
              "@{n='TimeCreated';e={$_.TimeCreated.ToUniversalTime().ToString('o')}},"
              "@{n='Message';e={ if ($_.Message) { $_.Message.Substring(0,[Math]::Min(2000,$_.Message.Length)) } }} | "
              "ConvertTo-Json -Compress")
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                                 capture_output=True, text=True, timeout=60).stdout.strip()
        except (OSError, subprocess.TimeoutExpired) as exc:
            log(f"PowerShell failed for {log_name}: {exc}")
            continue
        if not out:
            continue
        try:
            recs = json.loads(out)
        except json.JSONDecodeError:
            continue
        recs = [recs] if isinstance(recs, dict) else recs
        if f"win:{log_name}" not in state:  # first run: start from "now", skip history
            state[f"win:{log_name}"] = max((r["RecordId"] for r in recs), default=0)
            continue
        for r in sorted(recs, key=lambda r: r["RecordId"]):
            events.append(nz.parse_windows_event(r, HOST))
            state[f"win:{log_name}"] = max(state[f"win:{log_name}"], r["RecordId"])
    return events


# ------------------------------------------------------------------ demo data
DEMO_APPS = [
    ("sshd", "Accepted password for admin from 10.0.0.{n} port 5{n}22 ssh2", "INFO"),
    ("sshd", "Failed password for invalid user root from 192.168.1.{n} port 4{n}00 ssh2", "ERROR"),
    ("nginx", "GET /api/health 200 {n}ms", "INFO"),
    ("nginx", "upstream timed out (110: Connection timed out) while reading response", "ERROR"),
    ("postgres", "checkpoint complete: wrote {n} buffers", "INFO"),
    ("kernel", "Out of memory: Killed process {n}00 (java)", "CRITICAL"),
    ("systemd", "Started Daily apt download activities.", "INFO"),
    ("myapp", "Retrying database connection (attempt {n}/5)", "WARNING"),
    ("Microsoft-Windows-Security-Auditing", "An account failed to log on. Account Name: user{n}", "ERROR"),
    ("Service Control Manager", "The Print Spooler service entered the running state.", "INFO"),
    ("disk", "Low disk space on volume C: ({n}% free)", "WARNING"),
]


def demo_events(count, hostname, os_name):
    now = datetime.now(timezone.utc)
    out = []
    for i in range(count):
        # CRITICAL events are rare, so a fresh demo isn't buried in alerts
        app, tmpl, sev = random.choices(DEMO_APPS, weights=[0.02 if s == "CRITICAL" else 1 for _, _, s in DEMO_APPS])[0]
        ts = now - timedelta(seconds=random.randint(0, 6 * 3600))
        src = "windows_event" if "Windows" in app or app == "Service Control Manager" else (
            "linux_syslog" if os_name == "Linux" else "application")
        out.append({
            "event_id": str(uuid.uuid4()), "timestamp": nz.to_utc_iso(ts), "hostname": hostname,
            "operating_system": os_name, "source_type": src, "severity": sev, "application": app,
            "message": tmpl.format(n=random.randint(1, 99)),
            "metadata": {"demo": True, "pid": random.randint(100, 9999)}})
    return out


def attack_events(host, os_name, count=8):
    """Simulate a brute-force login attempt happening right now (for live demos)."""
    now = datetime.now(timezone.utc)
    out = []
    for i in range(count):
        ts = now - timedelta(seconds=(count - i) * 2)
        out.append({
            "event_id": str(uuid.uuid4()), "timestamp": nz.to_utc_iso(ts), "hostname": host,
            "operating_system": os_name, "source_type": "linux_auth", "severity": "ERROR",
            "application": "sshd",
            "message": f"Failed password for invalid user admin from 203.0.113.{random.randint(2, 250)} "
                       f"port {random.randint(30000, 60000)} ssh2",
            "metadata": {"demo": True, "simulated_attack": True}})
    return out


# ------------------------------------------------------------------ transport
def send(cfg, agent_id, events, host=None, os_name=None):
    body = json.dumps({"agent_id": agent_id, "hostname": host or HOST, "operating_system": os_name or OS_NAME,
                       "agent_version": VERSION, "events": events}).encode()
    req = urllib.request.Request(
        cfg["server_url"].rstrip("/") + "/api/ingest", data=body, method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": cfg["api_key"]})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())


def flush(cfg, agent_id, buffer, host=None, os_name=None):
    """Send buffered events in batches; return the events still unsent."""
    size = cfg["batch_size"]
    while True:
        batch = buffer[:size]
        try:
            res = send(cfg, agent_id, batch, host, os_name)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            log(f"server rejected batch (HTTP {exc.code}): {detail}")
            if exc.code in (400, 422):      # bad data will never succeed: drop it
                buffer = buffer[len(batch):]
                if buffer:
                    continue
            return buffer
        except (urllib.error.URLError, OSError) as exc:
            log(f"server unreachable ({exc}); keeping {len(buffer)} events buffered")
            return buffer
        buffer = buffer[len(batch):]
        if batch:
            log(f"sent {len(batch)} events (inserted {res['inserted']}, duplicates {res['duplicates']})")
        if not buffer:
            return buffer


def main():
    ap = argparse.ArgumentParser(description="LOG NEXUS agent")
    ap.add_argument("--config", help="path to config.json")
    ap.add_argument("--server", help="override server_url")
    ap.add_argument("--api-key", help="override api_key")
    ap.add_argument("--once", action="store_true", help="run a single pass and exit")
    ap.add_argument("--from-start", action="store_true", help="read existing log files from the beginning")
    ap.add_argument("--demo", type=int, nargs="?", const=300, metavar="N",
                    help="send N synthetic events (default 300) and exit")
    ap.add_argument("--attack", action="store_true",
                    help="simulate a brute-force login attack now (triggers an alert) and exit")
    ap.add_argument("--demo-hosts", type=int, default=3, help="number of fake hosts for --demo")
    args = ap.parse_args()

    cfg = dict(DEFAULT_CONFIG)
    if args.config:
        with open(args.config) as f:
            cfg.update(json.load(f))
    if args.server:
        cfg["server_url"] = args.server
    if args.api_key:
        cfg["api_key"] = args.api_key

    if args.attack:
        host = "demo-linux-01"
        agent_id = cfg.get("agent_id") or str(uuid.uuid5(nz.NAMESPACE, host))
        rest = flush(cfg, agent_id, attack_events(host, "Linux"), host, "Linux")
        if rest:
            sys.exit("Could not deliver; is the server running and the API key correct?")
        log("attack simulated: check the Alerts tab in the dashboard (takes ~1 second)")
        return

    if args.demo is not None:
        for i in range(args.demo_hosts):
            host = f"demo-{'win' if i % 2 else 'linux'}-{i + 1:02d}"
            os_name = "Windows" if i % 2 else "Linux"
            agent_id = cfg.get("agent_id") or str(uuid.uuid5(nz.NAMESPACE, host))
            rest = flush(cfg, agent_id,
                         demo_events(args.demo // args.demo_hosts, host, os_name), host, os_name)
            if rest:
                sys.exit("Could not deliver demo data; is the server running and the API key correct?")
        log("demo data sent")
        return

    state_path = cfg["state_file"]
    state = load_state(state_path)
    agent_id = cfg.get("agent_id") or state.setdefault("agent_id", str(uuid.uuid4()))
    state["agent_id"] = agent_id
    first = "initialized" not in state
    log(f"LOG NEXUS agent {VERSION} on {HOST} ({OS_NAME}) -> {cfg['server_url']}")
    buffer = []
    while True:
        try:
            if IS_WINDOWS:
                buffer += collect_windows(cfg, state, False)
            else:
                buffer += collect_linux(cfg, state, args.from_start and first)
            buffer += collect_app_logs(cfg, state, args.from_start and first)
            state["initialized"] = True
            first = False
            buffer = buffer[-MAX_BUFFER:]
            buffer = flush(cfg, agent_id, buffer)   # also acts as a heartbeat when empty
            save_state(state_path, state)
        except KeyboardInterrupt:
            raise
        except Exception as exc:  # keep the agent alive
            log(f"collection error: {exc!r}")
        if args.once:
            break
        time.sleep(cfg["interval_seconds"])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
