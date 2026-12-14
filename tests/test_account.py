"""Lockout (S-05), reset and confirmation links (F-10, S-03, S-07), event log (F-07).

Run with: python -m unittest discover tests
"""
import os
import tempfile
import time
import unittest

_tmp = tempfile.mkdtemp()
os.environ["DB_PATH"] = os.path.join(_tmp, "test.db")
os.environ["APP_SECRET_KEY"] = "test-key"
os.environ["LOCKOUT_ENABLED"] = "true"

import db  # noqa: E402  (must come after the environment is set)

db.init_db("admin@test.local", "admin-password")


class LockoutTest(unittest.TestCase):
    def test_lock_after_five_failures_also_for_unknown_address(self):
        for email in ("admin@test.local", "nobody@test.local"):
            db.clear_failures(email)
            locked = [db.record_failure(email) for _ in range(db.MAX_FAILURES)]
            self.assertEqual(locked, [False] * (db.MAX_FAILURES - 1) + [True], email)
            self.assertGreater(db.locked_for(email), 0)  # stored in the database: also a new session
            self.assertEqual(db.locked_for(email, now=time.time() + db.LOCK_SECONDS + 1), 0)
            db.clear_failures(email)
            self.assertEqual(db.locked_for(email), 0)


class TokenTest(unittest.TestCase):
    def setUp(self):
        with db._connect() as con:  # fresh, unconfirmed account for every test
            con.execute("DELETE FROM users WHERE email_hmac = ?", (db.email_hmac("user@test.local"),))
            con.execute("DELETE FROM tokens")
        db.create_user("user@test.local", "old-password")

    def test_registration_needs_confirmation(self):
        self.assertFalse(db.check_password("user@test.local", "old-password")["verified"])
        self.assertFalse(db.create_user("USER@test.local", "other-password"))  # taken
        db.mark_verified(db.use_token(db.create_token("user@test.local", "verify"), "verify"))
        self.assertTrue(db.check_password("user@test.local", "old-password")["verified"])

    def test_reset_link_single_use_and_hashed(self):
        token = db.create_token("user@test.local", "reset")
        with db._connect() as con:
            stored = [r[0] for r in con.execute("SELECT token_hash FROM tokens")]
        self.assertNotIn(token, stored)
        self.assertIsNone(db.use_token(token, "verify"))  # wrong purpose
        self.assertEqual(db.use_token(token, "reset"), "user@test.local")
        self.assertIsNone(db.use_token(token, "reset"))  # second use
        db.set_password("user@test.local", "new-password")
        self.assertIsNone(db.check_password("user@test.local", "old-password"))
        self.assertTrue(db.check_password("user@test.local", "new-password")["verified"])

    def test_new_link_invalidates_old_one(self):
        old = db.create_token("user@test.local", "reset")
        new = db.create_token("user@test.local", "reset")
        self.assertIsNone(db.use_token(old, "reset"))
        self.assertIsNotNone(db.use_token(new, "reset"))

    def test_expired_link(self):
        token = db.create_token("user@test.local", "reset")
        with db._connect() as con:
            con.execute("UPDATE tokens SET expires = ?", (time.time() - 1,))
        self.assertIsNone(db.use_token(token, "reset"))

    def test_reset_keeps_second_factor(self):
        db.enable_totp("user@test.local", "JBSWY3DPEHPK3PXP", 1)
        db.set_password("user@test.local", "new-password")
        self.assertEqual(db.get_totp("user@test.local")[0], "JBSWY3DPEHPK3PXP")  # A-06


class EventLogTest(unittest.TestCase):
    def setUp(self):
        with db._connect() as con:
            con.execute("DELETE FROM events")
            con.execute("DELETE FROM attempts")

    def test_failures_and_lockout_are_logged(self):
        for _ in range(db.MAX_FAILURES - 1):
            db.record_failure("admin@test.local")
        db.record_failure("admin@test.local", "Mail")
        events = [(ev, m) for _, _, ev, m in db.list_events("admin@test.local")]
        # newest first: the fifth failure (a mail code) caused the lockout
        self.assertEqual(events[:2], [("lockout", "Mail"), ("code_fail", "Mail")])
        self.assertEqual(events[2:], [("password_fail", "")] * (db.MAX_FAILURES - 1))
        db.clear_failures("admin@test.local")

    def test_unknown_address_is_not_stored_in_plaintext(self):
        db.record_failure("nobody@test.local")
        self.assertEqual(db.list_events("nobody@test.local")[0][1], "unknown address")
        with db._connect() as con:
            dump = "\n".join(con.iterdump())
        self.assertNotIn("nobody@test.local", dump)
        db.clear_failures("nobody@test.local")

    def test_logins_are_counted(self):
        db.log_event("admin@test.local", "login_ok", "App")
        db.log_event("admin@test.local", "logout", "App")
        self.assertEqual(db.count_events("admin@test.local", "login_ok"), 1)
        self.assertEqual(db.list_events()[0][1:], ("admin@test.local", "logout", "App"))
        with self.assertRaises(ValueError):
            db.log_event("admin@test.local", "no-such-event")


if __name__ == "__main__":
    unittest.main()
