"""Convert source-specific log records into the LOG NEXUS common event schema.

Common schema: event_id, timestamp (UTC ISO-8601), hostname, operating_system,
source_type, severity, application, message, metadata.
"""
import re
import uuid
from datetime import datetime, timezone

NAMESPACE = uuid.UUID("6f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f")

SEVERITY_KEYWORDS = [
    ("CRITICAL", ("panic", "fatal", "critical", "emergency", "kernel bug", "out of memory", "oom-kill")),
    ("ERROR", ("error", "fail", "failed", "failure", "denied", "refused", "invalid user", "exception", "segfault", "timeout")),
    ("WARNING", ("warn", "warning", "deprecated", "retry", "unable", "low disk")),
    ("DEBUG", ("debug", "trace")),
]
LEVEL_ALIASES = {
    "TRACE": "DEBUG", "DEBUG": "DEBUG", "INFO": "INFO", "INFORMATION": "INFO", "NOTICE": "INFO",
    "WARN": "WARNING", "WARNING": "WARNING", "ERR": "ERROR", "ERROR": "ERROR",
    "CRIT": "CRITICAL", "CRITICAL": "CRITICAL", "FATAL": "CRITICAL", "ALERT": "CRITICAL",
    "EMERG": "CRITICAL", "EMERGENCY": "CRITICAL", "VERBOSE": "DEBUG",
}
WINDOWS_LEVELS = {1: "CRITICAL", 2: "ERROR", 3: "WARNING", 4: "INFO", 5: "DEBUG", 0: "INFO"}


def make_event_id(hostname: str, source_type: str, key: str) -> str:
    """Deterministic id so a re-sent record is de-duplicated by the server."""
    return str(uuid.uuid5(NAMESPACE, f"{hostname}|{source_type}|{key}"))


def infer_severity(message: str) -> str:
    low = message.lower()
    for sev, words in SEVERITY_KEYWORDS:
        if any(w in low for w in words):
            return sev
    return "INFO"


def to_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.astimezone()  # treat naive as local time
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _event(hostname, os_name, source_type, severity, application, message, timestamp, key, metadata):
    return {
        "event_id": make_event_id(hostname, source_type, key),
        "timestamp": timestamp,
        "hostname": hostname,
        "operating_system": os_name,
        "source_type": source_type,
        "severity": severity,
        "application": application,
        "message": message[:20000],
        "metadata": metadata or {},
    }


# ------------------------------------------------------------------ Linux syslog
_SYSLOG_TRAD = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+"
    r"(?P<app>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
_SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+(?P<host>\S+)\s+"
    r"(?P<app>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")


def parse_syslog_line(line: str, fallback_host: str, source_type="linux_syslog", now=None):
    line = line.rstrip("\n")
    if not line.strip():
        return None
    now = now or datetime.now()
    m = _SYSLOG_ISO.match(line)
    if m:
        ts = datetime.fromisoformat(m["ts"].replace("Z", "+00:00"))
    else:
        m = _SYSLOG_TRAD.match(line)
        if not m:
            return None
        try:
            ts = datetime.strptime(f"{now.year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        if ts > now.replace(tzinfo=None) and (ts - now.replace(tzinfo=None)).days >= 1:
            ts = ts.replace(year=ts.year - 1)  # log from December read in January
    msg = m["msg"]
    meta = {"raw_host": m["host"]}
    if m["pid"]:
        meta["pid"] = int(m["pid"])
    return _event(fallback_host, "Linux", source_type, infer_severity(msg), m["app"], msg,
                  to_utc_iso(ts), line, meta)


# ------------------------------------------------------------------ Application log
_APP_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
    r"(?:\[?(?P<lvl>[A-Za-z]+)\]?)\s*[-:|]?\s*(?:(?P<app>[\w.\-]+)\s*[-:|]\s*)?(?P<msg>.*)$")


def parse_app_line(line: str, hostname: str, os_name: str, app_name: str, source_type="application"):
    line = line.rstrip("\n")
    if not line.strip():
        return None
    m = _APP_LINE.match(line)
    if m:
        ts = datetime.fromisoformat(m["ts"].replace(",", ".").replace(" ", "T").replace("Z", "+00:00"))
        lvl = LEVEL_ALIASES.get(m["lvl"].upper())
        if lvl:
            return _event(hostname, os_name, source_type, lvl, m["app"] or app_name, m["msg"] or line,
                          to_utc_iso(ts), line, {"file_app": app_name})
    # Unstructured line: stamp with collection time
    return _event(hostname, os_name, source_type, infer_severity(line), app_name, line,
                  to_utc_iso(datetime.now(timezone.utc)), line, {"unparsed": True})


# ------------------------------------------------------------------ Windows Event Log
def parse_windows_event(rec: dict, hostname: str):
    """`rec` is one object from PowerShell Get-WinEvent | ConvertTo-Json."""
    level = rec.get("Level")
    sev = WINDOWS_LEVELS.get(level) or LEVEL_ALIASES.get(str(rec.get("LevelDisplayName", "")).upper(), "INFO")
    log_name = rec.get("LogName") or "Windows"
    message = (rec.get("Message") or "").strip() or f"Event {rec.get('Id')} (no message text)"
    ts = datetime.fromisoformat(str(rec["TimeCreated"]).replace("Z", "+00:00"))
    return _event(
        hostname, "Windows", "windows_event", sev, rec.get("ProviderName") or log_name, message,
        to_utc_iso(ts), f"{log_name}:{rec.get('RecordId')}",
        {"windows_event_id": rec.get("Id"), "log_name": log_name, "record_id": rec.get("RecordId")})
