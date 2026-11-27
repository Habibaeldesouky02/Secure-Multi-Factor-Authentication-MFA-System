"""Lockout (S-05), reset and confirmation links (F-10, S-03, S-07).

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


if __name__ == "__main__":
    unittest.main()
