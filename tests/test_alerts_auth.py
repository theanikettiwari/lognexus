import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
from app import alerts, auth, db   # noqa: E402


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ev(i, host, msg, ts, sev="ERROR"):
    return {"event_id": f"evt-{host}-{i:05d}", "timestamp": iso(ts), "hostname": host,
            "operating_system": "Linux", "source_type": "linux_auth", "severity": sev,
            "application": "sshd", "message": msg, "metadata": {}}


AGENT = {"agent_id": "agent-0001", "hostname": "h1", "operating_system": "Linux", "agent_version": "1"}


class BurstTests(unittest.TestCase):
    def test_burst_found(self):
        self.assertEqual(alerts.find_bursts([0, 10, 20, 30, 40], 5, 60), [(0, 4)])

    def test_spread_out_events_are_not_a_burst(self):
        self.assertEqual(alerts.find_bursts([0, 100, 200, 300, 400], 5, 60), [])

    def test_two_separate_bursts(self):
        e = [0, 1, 2, 3, 4, 1000, 1001, 1002, 1003, 1004]
        self.assertEqual(alerts.find_bursts(e, 5, 60), [(0, 4), (5, 9)])

    def test_late_burst_after_noise(self):
        self.assertEqual(alerts.find_bursts([0, 500, 1000, 1001, 1002], 3, 10), [(2, 4)])


class AlertTests(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        f.close()
        self.path = f.name
        db.init_db(self.path)
        alerts.seed_rules(self.path)
        self.now = datetime.now(timezone.utc) - timedelta(minutes=5)

    def tearDown(self):
        os.unlink(self.path)

    def test_seed_rules_once(self):
        alerts.seed_rules(self.path)
        self.assertEqual(len(alerts.list_rules(self.path)), len(alerts.DEFAULT_RULES))

    def test_brute_force_triggers_alert(self):
        events = [ev(i, "srv1", "Failed password for root from 1.2.3.4", self.now + timedelta(seconds=i * 3))
                  for i in range(6)]
        db.insert_events(AGENT, events, self.path)
        self.assertEqual(alerts.evaluate(self.path), 1)
        a = alerts.list_alerts(db_path=self.path)
        self.assertEqual(a["open_count"], 1)
        self.assertEqual(a["items"][0]["severity"], "high")
        self.assertEqual(a["items"][0]["hostname"], "srv1")
        self.assertEqual(a["items"][0]["event_count"], 6)

    def test_alert_bursts_are_separated_by_account(self):
        for owner in ("alice", "bob"):
            events = [ev(i, "shared-host", "Failed password", self.now + timedelta(seconds=i))
                      for i in range(5)]
            agent = dict(AGENT, agent_id=f"agent-{owner}")
            db.insert_events(agent, events, self.path, owner_username=owner)

        self.assertEqual(alerts.evaluate(self.path), 2)
        self.assertEqual(alerts.list_alerts(db_path=self.path, owner_username="alice")["open_count"], 1)
        self.assertEqual(alerts.list_alerts(db_path=self.path, owner_username="bob")["open_count"], 1)

    def test_slow_failures_do_not_alert(self):
        events = [ev(i, "srv1", "Failed password for root", self.now + timedelta(seconds=i * 90)) for i in range(3)]
        db.insert_events(AGENT, events, self.path)
        self.assertEqual(alerts.evaluate(self.path), 0)

    def test_hosts_are_counted_separately(self):
        events = [ev(i, f"h{i % 2}", "Failed password", self.now + timedelta(seconds=i)) for i in range(8)]
        db.insert_events(AGENT, events, self.path)   # 4 per host < threshold 5
        self.assertEqual(alerts.evaluate(self.path), 0)

    def test_evaluate_is_idempotent_and_updates_count(self):
        events = [ev(i, "srv1", "Failed password", self.now + timedelta(seconds=i)) for i in range(5)]
        db.insert_events(AGENT, events, self.path)
        self.assertEqual(alerts.evaluate(self.path), 1)
        self.assertEqual(alerts.evaluate(self.path), 0)
        db.insert_events(AGENT, [ev(9, "srv1", "Failed password", self.now + timedelta(seconds=6))], self.path)
        self.assertEqual(alerts.evaluate(self.path), 0)
        self.assertEqual(alerts.list_alerts(db_path=self.path)["items"][0]["event_count"], 6)

    def test_critical_and_oom_rules(self):
        db.insert_events(AGENT, [ev(1, "srv2", "Out of memory: Killed process 5", self.now, "CRITICAL")], self.path)
        self.assertEqual(alerts.evaluate(self.path), 1)   # "Critical system event"

    def test_acknowledge(self):
        db.insert_events(AGENT, [ev(1, "srv2", "kernel panic", self.now, "CRITICAL")], self.path)
        alerts.evaluate(self.path)
        aid = alerts.list_alerts(db_path=self.path)["items"][0]["id"]
        self.assertTrue(alerts.acknowledge(aid, "admin", self.path))
        self.assertEqual(alerts.count_open(self.path), 0)
        self.assertEqual(len(alerts.list_alerts("acknowledged", db_path=self.path)["items"]), 1)
        self.assertFalse(alerts.acknowledge(9999, "admin", self.path))

    def test_disabled_rule_is_skipped(self):
        for r in alerts.list_rules(self.path):
            alerts.set_rule_enabled(r["id"], False, self.path)
        db.insert_events(AGENT, [ev(1, "srv2", "kernel panic", self.now, "CRITICAL")], self.path)
        self.assertEqual(alerts.evaluate(self.path), 0)

    def test_custom_rule_and_validation(self):
        r = alerts.create_rule({"name": "Disk", "patterns": ["low disk"], "threshold": 2,
                                "window_seconds": 60, "alert_severity": "low"}, self.path)
        self.assertTrue(r["enabled"])
        for bad in [{"name": "", "patterns": ["x"], "threshold": 1, "window_seconds": 1},
                    {"name": "x", "patterns": [], "threshold": 1, "window_seconds": 1},
                    {"name": "x", "patterns": ["a"], "threshold": 0, "window_seconds": 1},
                    {"name": "x", "patterns": ["a"], "threshold": 1, "window_seconds": 0},
                    {"name": "x", "patterns": ["a"], "threshold": 1, "window_seconds": 5, "alert_severity": "bogus"},
                    {"name": "x", "min_severity": "NOPE", "threshold": 1, "window_seconds": 5}]:
            with self.assertRaises(ValueError, msg=str(bad)):
                alerts.create_rule(bad, self.path)
        self.assertTrue(alerts.delete_rule(r["id"], self.path))


class AuthTests(unittest.TestCase):
    def setUp(self):
        f = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        f.close()
        self.path = f.name
        db.init_db(self.path)
        auth.seed_users(self.path)
        auth._failures.clear()

    def tearDown(self):
        os.unlink(self.path)

    def test_password_hashing(self):
        h = auth.hash_password("secret")
        self.assertNotIn("secret", h)
        self.assertTrue(auth.verify_password("secret", h))
        self.assertFalse(auth.verify_password("Secret", h))
        self.assertNotEqual(auth.hash_password("secret"), h)    # random salt
        self.assertFalse(auth.verify_password("x", "garbage"))

    def test_login_roles(self):
        self.assertEqual(auth.authenticate("admin", "admin123", self.path), "admin")
        self.assertEqual(auth.authenticate("viewer", "viewer123", self.path), "viewer")
        self.assertIsNone(auth.authenticate("admin", "wrong", self.path))
        self.assertIsNone(auth.authenticate("nobody", "x", self.path))

    def test_public_registration_creates_viewer_and_can_log_in(self):
        username = auth.register_viewer(" New.User ", "a-secure-password", self.path)
        self.assertEqual(username, "new.user")
        self.assertEqual(auth.authenticate("New.User", "a-secure-password", self.path), "viewer")

    def test_registration_rejects_duplicate_username_case_insensitively(self):
        auth.register_viewer("NewUser", "a-secure-password", self.path)
        with self.assertRaises(auth.UsernameTaken):
            auth.register_viewer(" newuser ", "another-secure-password", self.path)

    def test_registration_validates_username_and_password(self):
        for username, password in [
                ("ab", "a-secure-password"),
                ("not allowed", "a-secure-password"),
                ("valid-name", "short"),
                ("valid-name", "x" * 201)]:
            with self.subTest(username=username, password_length=len(password)):
                with self.assertRaises(ValueError):
                    auth.register_viewer(username, password, self.path)

    def test_registration_attempts_are_limited_per_client_ip(self):
        client_ip = "rate-limit-test"
        auth._registration_attempts.pop(client_ip, None)
        try:
            for _ in range(5):
                auth.check_registration_rate_limit(client_ip)
            with self.assertRaises(auth.RegistrationLimited):
                auth.check_registration_rate_limit(client_ip)
        finally:
            auth._registration_attempts.pop(client_ip, None)

    def test_device_key_is_owner_bound_and_revocable(self):
        device = auth.create_device("alice", "Laptop", self.path)
        self.assertEqual(auth.device_owner(device["agent_id"], device["api_key"], self.path), "alice")
        self.assertIsNone(auth.device_owner(device["agent_id"], "wrong-key", self.path))
        self.assertEqual(db.list_devices("alice", self.path)[0]["name"], "Laptop")
        self.assertTrue(db.revoke_device(device["agent_id"], "alice", self.path))
        self.assertIsNone(auth.device_owner(device["agent_id"], device["api_key"], self.path))

    def test_lockout_after_repeated_failures(self):
        for _ in range(auth.MAX_FAILURES):
            self.assertIsNone(auth.authenticate("admin", "bad", self.path))
        with self.assertRaises(auth.LockedOut):
            auth.authenticate("admin", "admin123", self.path)   # even the right password is refused

    def test_token_roundtrip_and_tamper(self):
        t = auth.make_token("admin", "admin")
        self.assertEqual(auth.verify_token(t), {"username": "admin", "role": "admin"})
        payload, sig = t.split(".")
        self.assertIsNone(auth.verify_token(payload + "." + "0" * len(sig)))
        self.assertIsNone(auth.verify_token("junk"))
        self.assertIsNone(auth.verify_token(auth.make_token("admin", "admin", ttl=-1)))   # expired
        # a viewer cannot edit their token to become admin
        vp, vs = auth.make_token("viewer", "viewer").split(".")
        import base64, json
        forged = base64.urlsafe_b64encode(json.dumps({"u": "viewer", "r": "admin", "exp": 9999999999}).encode()).decode()
        self.assertIsNone(auth.verify_token(forged + "." + vs))


if __name__ == "__main__":
    unittest.main()
