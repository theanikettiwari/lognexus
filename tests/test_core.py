import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agent"))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import normalizers as nz          # noqa: E402
from app import auth, db, main    # noqa: E402


class NormalizerTests(unittest.TestCase):
    def test_syslog_traditional(self):
        line = "Nov 26 02:00:01 srv1 sshd[812]: Failed password for invalid user root from 1.2.3.4"
        ev = nz.parse_syslog_line(line, "srv1", now=datetime(2026, 11, 26, 12, 0, 0))
        self.assertEqual(ev["severity"], "ERROR")
        self.assertEqual(ev["application"], "sshd")
        self.assertEqual(ev["metadata"]["pid"], 812)
        self.assertEqual(ev["operating_system"], "Linux")
        self.assertTrue(ev["timestamp"].endswith("Z"))

    def test_syslog_iso(self):
        ev = nz.parse_syslog_line("2026-11-26T02:00:01+00:00 h1 kernel: Out of memory: Killed process 9", "h1")
        self.assertEqual(ev["severity"], "CRITICAL")
        self.assertEqual(ev["timestamp"], "2026-11-26T02:00:01.000000Z")

    def test_syslog_garbage_returns_none(self):
        self.assertIsNone(nz.parse_syslog_line("not a log", "h"))
        self.assertIsNone(nz.parse_syslog_line("", "h"))

    def test_deterministic_ids(self):
        line = "Nov 26 02:00:01 srv1 cron[1]: job started"
        a = nz.parse_syslog_line(line, "srv1", now=datetime(2026, 11, 26))
        b = nz.parse_syslog_line(line, "srv1", now=datetime(2026, 11, 26))
        self.assertEqual(a["event_id"], b["event_id"])

    def test_windows_event(self):
        rec = {"RecordId": 42, "Id": 4625, "Level": 2, "LevelDisplayName": "Error",
               "ProviderName": "Microsoft-Windows-Security-Auditing", "LogName": "Security",
               "TimeCreated": "2026-11-26T02:00:00.0000000Z", "Message": "An account failed to log on."}
        ev = nz.parse_windows_event(rec, "WIN01")
        self.assertEqual(ev["severity"], "ERROR")
        self.assertEqual(ev["source_type"], "windows_event")
        self.assertEqual(ev["metadata"]["windows_event_id"], 4625)

    def test_app_line(self):
        ev = nz.parse_app_line("2026-11-26 10:00:00,123 ERROR payments - card declined", "h", "Linux", "shop")
        self.assertEqual(ev["severity"], "ERROR")
        self.assertEqual(ev["application"], "payments")
        self.assertEqual(ev["message"], "card declined")

    def test_all_events_share_schema(self):
        keys = {"event_id", "timestamp", "hostname", "operating_system", "source_type",
                "severity", "application", "message", "metadata"}
        evs = [nz.parse_syslog_line("Nov 26 02:00:01 h a[1]: x", "h", now=datetime(2026, 11, 26)),
               nz.parse_app_line("plain line", "h", "Linux", "app"),
               nz.parse_windows_event({"RecordId": 1, "Id": 1, "Level": 4, "TimeCreated": "2026-01-01T00:00:00Z"}, "h")]
        for e in evs:
            self.assertEqual(set(e), keys)


class DbTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        self.path = self.tmp.name
        db.init_db(self.path)
        self.agent = {"agent_id": "agent-0001", "hostname": "h1", "operating_system": "Linux", "agent_version": "1"}
        self.events = [
            {"event_id": f"evt-{i:05d}", "timestamp": f"2026-11-26T0{i}:00:00.000000Z", "hostname": "h1",
             "operating_system": "Linux", "source_type": "linux_syslog",
             "severity": sev, "application": app, "message": msg, "metadata": {"k": i}}
            for i, (sev, app, msg) in enumerate([
                ("INFO", "sshd", "login ok"), ("ERROR", "nginx", "upstream timeout"),
                ("CRITICAL", "kernel", "Out of memory")])]
        db.insert_events(self.agent, self.events, self.path)

    def tearDown(self):
        os.unlink(self.path)

    def test_dedup(self):
        res = db.insert_events(self.agent, self.events, self.path)
        self.assertEqual(res["inserted"], 0)
        self.assertEqual(res["duplicates"], 3)
        self.assertEqual(db.search_logs(db_path=self.path)["total"], 3)

    def test_search_filters(self):
        self.assertEqual(db.search_logs(q="timeout", db_path=self.path)["total"], 1)
        self.assertEqual(db.search_logs(severity=["ERROR", "CRITICAL"], db_path=self.path)["total"], 2)
        r = db.search_logs(sort="timestamp", order="asc", db_path=self.path)
        self.assertEqual(r["items"][0]["message"], "login ok")
        self.assertEqual(r["items"][0]["metadata"], {"k": 0})
        self.assertEqual(db.search_logs(start="2026-11-26T01:30:00", db_path=self.path)["total"], 1)

    def test_sql_injection_in_sort_is_ignored(self):
        r = db.search_logs(sort="timestamp; DROP TABLE events", db_path=self.path)
        self.assertEqual(r["total"], 3)

    def test_stats_and_sources(self):
        s = db.get_stats(self.path)
        self.assertEqual(s["total_events"], 3)
        self.assertEqual(s["by_severity"]["CRITICAL"], 1)
        self.assertEqual(
            [event["message"] for event in s["recent_events"]],
            ["Out of memory", "upstream timeout", "login ok"],
        )
        src = db.get_sources(self.path)
        self.assertEqual(src[0]["status"], "online")
        self.assertEqual(src[0]["events_received"], 3)

    def test_event_data_is_scoped_by_owner(self):
        other_agent = dict(self.agent, agent_id="agent-0002", hostname="h2")
        db.insert_events(other_agent, self.events, self.path, owner_username="alice")

        self.assertEqual(db.search_logs(owner_username="alice", db_path=self.path)["total"], 3)
        self.assertEqual(db.search_logs(owner_username="bob", db_path=self.path)["total"], 0)
        self.assertEqual(db.get_stats(self.path, owner_username="alice")["total_events"], 3)
        self.assertEqual(len(db.get_sources(self.path, owner_username="alice")), 1)

        alice_event = db.search_logs(owner_username="alice", db_path=self.path)["items"][0]
        self.assertIsNone(db.get_event(alice_event["event_id"], self.path, owner_username="bob"))

    def test_device_ingestion_assigns_owner_and_rejects_bad_key(self):
        device = auth.create_device("alice", "Laptop", self.path)
        payload = main.IngestIn(
            agent_id=device["agent_id"], hostname="laptop-01", operating_system="Linux",
            events=[main.EventIn(**self.events[0])])
        original_db_path = db.DB_PATH
        db.DB_PATH = self.path
        try:
            result = main.ingest(payload, main.BackgroundTasks(), x_api_key=device["api_key"])
            self.assertEqual(result["inserted"], 1)
            self.assertEqual(db.search_logs(owner_username="alice")["total"], 1)
            self.assertEqual(db.search_logs(owner_username="bob")["total"], 0)
            with self.assertRaises(main.HTTPException):
                main.ingest(payload, main.BackgroundTasks(), x_api_key="invalid-key")
        finally:
            db.DB_PATH = original_db_path

    def test_init_db_migrates_existing_records_to_admin(self):
        f = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        f.close()
        try:
            conn = sqlite3.connect(f.name)
            conn.executescript("""
                CREATE TABLE events (
                    event_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, hostname TEXT NOT NULL,
                    operating_system TEXT NOT NULL, source_type TEXT NOT NULL, severity TEXT NOT NULL,
                    application TEXT, message TEXT NOT NULL, metadata TEXT NOT NULL, received_at TEXT NOT NULL
                );
                INSERT INTO events VALUES (
                    'old-event', '2026-11-29T00:00:00Z', 'old-host', 'Linux', 'linux_syslog',
                    'INFO', 'app', 'legacy log', '{}', '2026-11-29T00:00:00Z'
                );
                CREATE TABLE agents (
                    agent_id TEXT PRIMARY KEY, hostname TEXT NOT NULL, operating_system TEXT NOT NULL,
                    agent_version TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    events_received INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, alert_key TEXT NOT NULL UNIQUE,
                    rule_id INTEGER NOT NULL, rule_name TEXT NOT NULL, severity TEXT NOT NULL,
                    hostname TEXT NOT NULL, event_count INTEGER NOT NULL, first_event_ts TEXT NOT NULL,
                    last_event_ts TEXT NOT NULL, sample_event_id TEXT, message TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open', triggered_at TEXT NOT NULL,
                    acknowledged_by TEXT, acknowledged_at TEXT
                );
            """)
            conn.close()
            db.init_db(f.name)
            event = db.get_event("old-event", f.name)
            self.assertEqual(event["owner_username"], "admin")
            self.assertEqual(event["agent_id"], "")
        finally:
            os.unlink(f.name)

    def test_query_allows_select(self):
        r = db.run_query("SELECT severity, COUNT(*) c FROM events GROUP BY severity;", db_path=self.path)
        self.assertEqual(r["columns"], ["severity", "c"])
        self.assertEqual(r["row_count"], 3)

    def test_query_blocks_writes(self):
        for bad in ["DELETE FROM events", "DROP TABLE events", "INSERT INTO events VALUES (1)",
                    "SELECT 1; DELETE FROM events", "PRAGMA writable_schema=1",
                    "WITH x AS (SELECT 1) DELETE FROM events", "ATTACH DATABASE 'x' AS y"]:
            with self.assertRaises(ValueError, msg=bad):
                db.run_query(bad, db_path=self.path)
        self.assertEqual(db.search_logs(db_path=self.path)["total"], 3)

    def test_query_truncates(self):
        r = db.run_query("SELECT * FROM events", limit=2, db_path=self.path)
        self.assertTrue(r["truncated"])
        self.assertEqual(r["row_count"], 2)


class DatabaseAdapterTests(unittest.TestCase):
    def test_postgres_adapter_translates_placeholders(self):
        class Recorder:
            def execute(self, sql, params):
                self.sql = sql
                self.params = params
                return self

        raw = Recorder()
        db._Connection(raw, is_postgres=True).execute(
            "SELECT * FROM events WHERE owner_username=? AND severity=?", ("alice", "ERROR"))
        self.assertEqual(raw.sql, "SELECT * FROM events WHERE owner_username=%s AND severity=%s")
        self.assertEqual(raw.params, ("alice", "ERROR"))

    def test_first_value_supports_sqlite_and_postgres_rows(self):
        self.assertEqual(db.first_value({"total": 4}), 4)
        self.assertEqual(db.first_value((4,)), 4)


if __name__ == "__main__":
    unittest.main()
