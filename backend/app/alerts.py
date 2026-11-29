"""Rule-based alerting: "N matching events on one host within T seconds" => an alert."""
import json
from datetime import datetime, timedelta, timezone

from . import db

ALERT_SEVERITIES = ["low", "medium", "high", "critical"]

DEFAULT_RULES = [
    dict(name="Brute-force login attempts",
         description="5 or more failed logins on one host within 60 seconds",
         patterns=["failed password", "failed to log on", "invalid user", "authentication failure"],
         min_severity=None, threshold=5, window_seconds=60, alert_severity="high"),
    dict(name="Critical system event",
         description="Any CRITICAL severity event",
         patterns=[], min_severity="CRITICAL", threshold=1, window_seconds=60, alert_severity="critical"),
    dict(name="Error burst",
         description="10 or more ERROR/CRITICAL events on one host within 5 minutes",
         patterns=[], min_severity="ERROR", threshold=10, window_seconds=300, alert_severity="medium"),
]


def seed_rules(db_path=None) -> None:
    with db.connect(db_path) as conn:
        if db.first_value(conn.execute("SELECT COUNT(*) FROM alert_rules").fetchone()):
            return
        for r in DEFAULT_RULES:
            _insert_rule(conn, r)


def _insert_rule(conn, r) -> int:
    insert = (
        """INSERT INTO alert_rules (name, description, patterns, min_severity, threshold,
                                    window_seconds, alert_severity, enabled)
           VALUES (?,?,?,?,?,?,?,1)"""
    )
    params = (r["name"], r.get("description", ""), json.dumps(r["patterns"]), r["min_severity"],
              r["threshold"], r["window_seconds"], r["alert_severity"])
    if conn.is_postgres:
        return conn.execute(insert + " RETURNING id", params).fetchone()["id"]
    return conn.execute(insert, params).lastrowid


def _rule_dict(row) -> dict:
    d = dict(row)
    d["patterns"] = json.loads(d["patterns"])
    d["enabled"] = bool(d["enabled"])
    return d


def validate_rule(data: dict) -> dict:
    name = str(data.get("name", "")).strip()
    if not name or len(name) > 100:
        raise ValueError("Rule name is required (max 100 characters).")
    patterns = [str(p).strip() for p in (data.get("patterns") or []) if str(p).strip()][:10]
    min_sev = (data.get("min_severity") or None)
    if min_sev:
        min_sev = str(min_sev).upper()
        if min_sev not in db.SEVERITIES:
            raise ValueError(f"min_severity must be one of {db.SEVERITIES}")
    if not patterns and not min_sev:
        raise ValueError("Give at least one text pattern or a minimum severity.")
    try:
        threshold, window = int(data["threshold"]), int(data["window_seconds"])
    except (KeyError, TypeError, ValueError):
        raise ValueError("threshold and window_seconds must be numbers.")
    if not 1 <= threshold <= 1000:
        raise ValueError("threshold must be between 1 and 1000.")
    if not 1 <= window <= 86400:
        raise ValueError("window_seconds must be between 1 and 86400.")
    sev = str(data.get("alert_severity", "medium")).lower()
    if sev not in ALERT_SEVERITIES:
        raise ValueError(f"alert_severity must be one of {ALERT_SEVERITIES}")
    return dict(name=name, description=str(data.get("description", ""))[:300], patterns=patterns,
                min_severity=min_sev, threshold=threshold, window_seconds=window, alert_severity=sev)


def list_rules(db_path=None) -> list:
    with db.connect(db_path) as conn:
        return [_rule_dict(r) for r in conn.execute("SELECT * FROM alert_rules ORDER BY id")]


def create_rule(data: dict, db_path=None) -> dict:
    r = validate_rule(data)
    with db.connect(db_path) as conn:
        rid = _insert_rule(conn, r)
        return _rule_dict(conn.execute("SELECT * FROM alert_rules WHERE id=?", (rid,)).fetchone())


def set_rule_enabled(rule_id: int, enabled: bool, db_path=None) -> bool:
    with db.connect(db_path) as conn:
        return conn.execute("UPDATE alert_rules SET enabled=? WHERE id=?", (int(enabled), rule_id)).rowcount > 0


def delete_rule(rule_id: int, db_path=None) -> bool:
    with db.connect(db_path) as conn:
        return conn.execute("DELETE FROM alert_rules WHERE id=?", (rule_id,)).rowcount > 0


def list_alerts(status=None, limit=100, db_path=None, owner_username=None) -> dict:
    conditions, params = [], []
    if status in ("open", "acknowledged"):
        conditions.append("status = ?")
        params.append(status)
    if owner_username is not None:
        conditions.append("owner_username = ?")
        params.append(owner_username)
    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
    with db.connect(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM alerts {where} ORDER BY triggered_at DESC, id DESC LIMIT ?",
            params + [max(1, min(int(limit), 500))]).fetchall()
        open_where = "WHERE status='open'"
        open_params = []
        if owner_username is not None:
            open_where += " AND owner_username=?"
            open_params.append(owner_username)
        open_count = db.first_value(conn.execute(
            f"SELECT COUNT(*) FROM alerts {open_where}", open_params).fetchone())
    return {"items": [dict(r) for r in rows], "open_count": open_count}


def count_open(db_path=None, owner_username=None) -> int:
    where, params = ("", []) if owner_username is None else (
        " AND owner_username=?", [owner_username])
    with db.connect(db_path) as conn:
        return db.first_value(conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE status='open'" + where, params).fetchone())


def acknowledge(alert_id: int, username: str, db_path=None) -> bool:
    with db.connect(db_path) as conn:
        return conn.execute(
            "UPDATE alerts SET status='acknowledged', acknowledged_by=?, acknowledged_at=? WHERE id=?",
            (username, db.now_iso(), alert_id)).rowcount > 0


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def find_bursts(epochs: list, threshold: int, window: int) -> list:
    """epochs sorted ascending -> list of (start_idx, end_idx) bursts.

    A burst starts at an event and covers every event within `window` seconds of it;
    it counts when it holds >= threshold events. Bursts do not overlap.
    """
    out, i, n = [], 0, len(epochs)
    while i < n:
        j = i
        while j + 1 < n and epochs[j + 1] - epochs[i] <= window:
            j += 1
        if j - i + 1 >= threshold:
            out.append((i, j))
            i = j + 1
        else:
            i += 1
    return out


def evaluate(db_path=None, lookback_hours: int = 24) -> int:
    """Check all enabled rules against recent events. Returns the number of NEW alerts."""
    since = (datetime.now(timezone.utc) - timedelta(hours=lookback_hours)).strftime("%Y-%m-%dT%H:%M:%S")
    created = 0
    with db.connect(db_path) as conn:
        rules = [_rule_dict(r) for r in conn.execute("SELECT * FROM alert_rules WHERE enabled=1")]
        for r in rules:
            where, params = ["timestamp >= ?"], [since]
            if r["patterns"]:
                where.append("(" + " OR ".join("message LIKE ?" for _ in r["patterns"]) + ")")
                params += [f"%{p}%" for p in r["patterns"]]
            if r["min_severity"]:
                sevs = db.SEVERITIES[db.SEVERITIES.index(r["min_severity"]):]
                where.append(f"severity IN ({','.join('?' * len(sevs))})")
                params += sevs
            rows = conn.execute(
                f"SELECT event_id, owner_username, hostname, timestamp FROM events WHERE {' AND '.join(where)} "
                "ORDER BY owner_username, hostname, timestamp", params).fetchall()
            by_host = {}
            for row in rows:
                by_host.setdefault((row["owner_username"], row["hostname"]), []).append(row)
            for (owner_username, host), evs in by_host.items():
                epochs = [_epoch(e["timestamp"]) for e in evs]
                for i, j in find_bursts(epochs, r["threshold"], r["window_seconds"]):
                    count = j - i + 1
                    key = f"{r['id']}|{owner_username}|{host}|{evs[i]['event_id']}"
                    existing = conn.execute("SELECT id FROM alerts WHERE alert_key=?", (key,)).fetchone()
                    msg = f"{r['name']}: {count} matching event(s) within {r['window_seconds']}s on {host}"
                    if existing:
                        conn.execute("UPDATE alerts SET event_count=?, last_event_ts=?, message=? WHERE id=?",
                                     (count, evs[j]["timestamp"], msg, existing["id"]))
                    else:
                        conn.execute(
                            """INSERT INTO alerts (alert_key, owner_username, rule_id, rule_name, severity, hostname,
                                   event_count, first_event_ts, last_event_ts, sample_event_id, message,
                                   status, triggered_at) VALUES (?,?,?,?,?,?,?,?,?,?,?, 'open', ?)""",
                            (key, owner_username, r["id"], r["name"], r["alert_severity"], host, count,
                             evs[i]["timestamp"], evs[j]["timestamp"], evs[i]["event_id"], msg, db.now_iso()))
                        created += 1
    return created
