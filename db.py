"""SQLite storage: user accounts, failed attempts, single-use links and the event log.

Nothing is stored in plaintext:
- password:  Argon2id hash (cannot be reversed)
- email:     HMAC-SHA256 as primary key (for the lookup at login)
             + Fernet (AES) encrypted copy (so we can send the mail code later)

Both email keys are derived from APP_SECRET_KEY. Whoever steals only the
database file sees neither passwords nor email addresses.
"""
import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.fernet import Fernet

DB_PATH = os.environ.get("DB_PATH", "data/mfa.db")
_ph = PasswordHasher()  # Argon2id with library defaults
# Used when the email is unknown, so a wrong email takes as long as a wrong password.
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")


def _load_secret() -> bytes:
    secret = os.environ.get("APP_SECRET_KEY")
    if secret:
        return secret.encode()
    # Fallback for local development only: create a key file next to the database.
    path = os.path.join(os.path.dirname(DB_PATH) or ".", "secret.key")
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            f.write(secrets.token_urlsafe(32))
        print(f"WARNING: APP_SECRET_KEY not set, created {path}. Set it in .env instead.")
    with open(path) as f:
        return f.read().strip().encode()


_SECRET = _load_secret()
_HMAC_KEY = hashlib.sha256(b"email-hmac|" + _SECRET).digest()
_FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"email-enc|" + _SECRET).digest()))


def _connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    return sqlite3.connect(DB_PATH)


def normalize(email: str) -> str:
    return email.strip().lower()


def email_hmac(email: str) -> str:
    return hmac.new(_HMAC_KEY, normalize(email).encode(), hashlib.sha256).hexdigest()


def _encrypt(email: str) -> str:
    return _FERNET.encrypt(normalize(email).encode()).decode()


def _encrypt_raw(text: str) -> str:
    return _FERNET.encrypt(text.encode()).decode()


def _decrypt(token: str) -> str:
    return _FERNET.decrypt(token.encode()).decode()


def init_db(admin_email: str, admin_password: str) -> None:
    """Create the table (migrating the old plaintext table) and the admin account."""
    with _connect() as con:
        cols = [r[1] for r in con.execute("PRAGMA table_info(users)")]
        if "email" in cols:  # old prototype schema with plaintext email
            con.execute("ALTER TABLE users RENAME TO users_old")
        con.execute(
            """CREATE TABLE IF NOT EXISTS users (
                   email_hmac    TEXT PRIMARY KEY,
                   email_enc     TEXT NOT NULL,
                   password_hash TEXT NOT NULL,
                   is_admin      INTEGER NOT NULL DEFAULT 0,
                   created_at    TEXT NOT NULL
               )"""
        )
        if "email" in cols:
            for email, pw_hash, is_admin, created in con.execute(
                "SELECT email, password_hash, is_admin, created_at FROM users_old"
            ).fetchall():
                con.execute(
                    "INSERT OR IGNORE INTO users (email_hmac, email_enc, password_hash, is_admin, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (email_hmac(email), _encrypt(email), pw_hash, is_admin, created),
                )
            con.execute("DROP TABLE users_old")
        cols = [r[1] for r in con.execute("PRAGMA table_info(users)")]
        if "totp_secret_enc" not in cols:  # added with the authenticator app
            con.execute("ALTER TABLE users ADD COLUMN totp_secret_enc TEXT")
            con.execute("ALTER TABLE users ADD COLUMN totp_last_step INTEGER")
        if "verified" not in cols:  # added with email confirmation; old accounts count as confirmed
            con.execute("ALTER TABLE users ADD COLUMN verified INTEGER NOT NULL DEFAULT 1")
        # Failed attempts per email HMAC, also for unknown addresses, so the lockout
        # message looks the same whether an account exists or not (S-05, S-06).
        con.execute(
            """CREATE TABLE IF NOT EXISTS attempts (
                   email_hmac   TEXT PRIMARY KEY,
                   failed       INTEGER NOT NULL DEFAULT 0,
                   locked_until REAL NOT NULL DEFAULT 0
               )"""
        )
        # Reset and confirmation links: stored only as hashes, single use (S-03, S-07).
        con.execute(
            """CREATE TABLE IF NOT EXISTS tokens (
                   token_hash TEXT PRIMARY KEY,
                   email_hmac TEXT NOT NULL,
                   purpose    TEXT NOT NULL,
                   expires    REAL NOT NULL
               )"""
        )
        # Event log (F-07): logins, failed attempts, lockouts and account changes. Keyed by
        # the email HMAC, also for unknown addresses, so no plaintext address is stored.
        con.execute(
            """CREATE TABLE IF NOT EXISTS events (
                   id         INTEGER PRIMARY KEY AUTOINCREMENT,
                   at         TEXT NOT NULL,
                   email_hmac TEXT,
                   event      TEXT NOT NULL,
                   method     TEXT
               )"""
        )
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        if "logins" in tables:  # older schema: only successful logins
            con.execute("INSERT INTO events (at, email_hmac, event, method) "
                        "SELECT logged_in, email_hmac, 'login_ok', method FROM logins ORDER BY id")
            con.execute("DROP TABLE logins")
    if not user_exists(admin_email):
        create_user(admin_email, admin_password, is_admin=True, verified=True)


def user_exists(email: str) -> bool:
    with _connect() as con:
        row = con.execute("SELECT 1 FROM users WHERE email_hmac = ?", (email_hmac(email),)).fetchone()
    return row is not None


def create_user(email: str, password: str, is_admin: bool = False, verified: bool = False) -> bool:
    """Return False if the email is already taken.

    The password is hashed in both cases, so a taken address does not answer faster.
    """
    password_hash = _ph.hash(password)
    try:
        with _connect() as con:
            con.execute(
                "INSERT INTO users (email_hmac, email_enc, password_hash, is_admin, created_at, verified) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (email_hmac(email), _encrypt(email), password_hash, int(is_admin),
                 datetime.now(timezone.utc).isoformat(timespec="seconds"), int(verified)),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def check_password(email: str, password: str) -> dict | None:
    """Return the user (email, is_admin, verified) if the password is correct, else None."""
    with _connect() as con:
        row = con.execute(
            "SELECT email_enc, password_hash, is_admin, verified FROM users WHERE email_hmac = ?",
            (email_hmac(email),),
        ).fetchone()
    try:
        _ph.verify(row[1] if row else _DUMMY_HASH, password)
    except (VerifyMismatchError, InvalidHashError):
        return None
    if row is None:
        return None
    return {"email": _decrypt(row[0]), "is_admin": bool(row[2]), "verified": bool(row[3])}


def set_password(email: str, password: str) -> None:
    """New password after a reset. Also confirms the address (the user proved access to
    the mailbox), removes all open reset links and the failed-attempt counter.
    The authenticator app stays active: a reset must not switch off the second factor (A-06)."""
    password_hash = _ph.hash(password)
    key = email_hmac(email)
    with _connect() as con:
        con.execute("UPDATE users SET password_hash = ?, verified = 1 WHERE email_hmac = ?",
                    (password_hash, key))
        con.execute("DELETE FROM tokens WHERE email_hmac = ? AND purpose = 'reset'", (key,))
        con.execute("DELETE FROM attempts WHERE email_hmac = ?", (key,))


def mark_verified(email: str) -> None:
    with _connect() as con:
        con.execute("UPDATE users SET verified = 1 WHERE email_hmac = ?", (email_hmac(email),))


# --- Failed attempts and lockout (S-05) ---------------------------------------

MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60
# Switched off only for the brute-force experiment without lockout (A-01).
LOCKOUT_ENABLED = os.environ.get("LOCKOUT_ENABLED", "true").lower() != "false"


def locked_for(email: str, now: float | None = None) -> int:
    """Seconds the address is still locked, 0 if not locked."""
    if not LOCKOUT_ENABLED:
        return 0
    now = time.time() if now is None else now
    with _connect() as con:
        row = con.execute("SELECT locked_until FROM attempts WHERE email_hmac = ?",
                          (email_hmac(email),)).fetchone()
    return max(0, int(row[0] - now)) if row else 0


def record_failure(email: str, method: str | None = None, now: float | None = None) -> bool:
    """Count and log one failed attempt: the password if method is None, otherwise a code
    of that second factor ("Mail" or "App"). Return True if the address is now locked."""
    now = time.time() if now is None else now
    key = email_hmac(email)
    locked = False
    with _connect() as con:
        con.execute("INSERT OR IGNORE INTO attempts (email_hmac) VALUES (?)", (key,))
        con.execute("UPDATE attempts SET failed = failed + 1 WHERE email_hmac = ?", (key,))
        failed = con.execute("SELECT failed FROM attempts WHERE email_hmac = ?", (key,)).fetchone()[0]
        if LOCKOUT_ENABLED and failed >= MAX_FAILURES:
            con.execute("UPDATE attempts SET failed = 0, locked_until = ? WHERE email_hmac = ?",
                        (now + LOCK_SECONDS, key))
            locked = True
    log_event(email, "code_fail" if method else "password_fail", method)
    if locked:
        log_event(email, "lockout", method)
    return locked


def clear_failures(email: str) -> None:
    """Only after a full login (both factors). After the password alone this would let an
    attacker who knows the password reset the counter and guess codes forever."""
    with _connect() as con:
        con.execute("DELETE FROM attempts WHERE email_hmac = ?", (email_hmac(email),))


# --- Single-use links: password reset and email confirmation (F-10, S-07) ------

TOKEN_SECONDS = {"reset": 30 * 60, "verify": 24 * 60 * 60}


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_token(email: str, purpose: str) -> str:
    """Return a new random token; only its hash is stored. A new reset link
    makes older reset links of the same account invalid."""
    token = secrets.token_urlsafe(32)
    key = email_hmac(email)
    with _connect() as con:
        con.execute("DELETE FROM tokens WHERE email_hmac = ? AND purpose = ?", (key, purpose))
        con.execute("INSERT INTO tokens (token_hash, email_hmac, purpose, expires) VALUES (?, ?, ?, ?)",
                    (_token_hash(token), key, purpose, time.time() + TOKEN_SECONDS[purpose]))
    return token


def use_token(token: str, purpose: str) -> str | None:
    """Redeem a token once. Return the account's email, or None if unknown, used or expired."""
    th = _token_hash(token or "")
    with _connect() as con:
        row = con.execute(
            "SELECT t.expires, u.email_enc FROM tokens t JOIN users u ON u.email_hmac = t.email_hmac "
            "WHERE t.token_hash = ? AND t.purpose = ?", (th, purpose)).fetchone()
        # Delete first: only the request that actually removed the row may use it (S-03).
        deleted = con.execute("DELETE FROM tokens WHERE token_hash = ? AND purpose = ?",
                              (th, purpose)).rowcount
    if not row or deleted != 1 or time.time() > row[0]:
        return None
    return _decrypt(row[1])


def list_users() -> list[tuple]:
    with _connect() as con:
        rows = con.execute(
            "SELECT email_enc, is_admin, created_at FROM users ORDER BY created_at"
        ).fetchall()
    return [(_decrypt(enc), is_admin, created) for enc, is_admin, created in rows]


# --- Event log (F-07) -----------------------------------------------------------

EVENTS = {
    "login_ok":        "Login complete (password and second factor)",
    "password_fail":   "Wrong email or password",
    "code_fail":       "Wrong second-factor code",
    "code_expired":    "Email code entered after it expired",
    "lockout":         "Address locked after too many failed attempts",
    "login_blocked":   "Attempt while the address was locked",
    "mail_code_sent":  "Email code sent",
    "logout":          "Logout",
    "registered":      "New account created",
    "register_taken":  "Registration with an address that already has an account",
    "email_verified":  "Email address confirmed",
    "reset_requested": "Password reset link requested",
    "password_reset":  "Password changed with a reset link",
    "totp_enabled":    "Authenticator app set up",
}


def log_event(email: str | None, event: str, method: str | None = None) -> None:
    """Append one event. Time in UTC with milliseconds, precise enough to measure guess
    rates (A-01). Never pass passwords or codes here (S-01)."""
    if event not in EVENTS:
        raise ValueError(f"unknown event {event!r}")
    with _connect() as con:
        con.execute(
            "INSERT INTO events (at, email_hmac, event, method) VALUES (?, ?, ?, ?)",
            (datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
             email_hmac(email) if email else None, event, method),
        )


def list_events(email: str | None = None, limit: int = 200) -> list[tuple]:
    """Newest first: (time, account, event, method). All events if email is None.
    The account is shown as "unknown address" if no account has this address."""
    sql = ("SELECT e.at, u.email_enc, e.event, e.method FROM events e "
           "LEFT JOIN users u ON u.email_hmac = e.email_hmac")
    args: tuple = ()
    if email is not None:
        sql += " WHERE e.email_hmac = ?"
        args = (email_hmac(email),)
    with _connect() as con:
        rows = con.execute(sql + " ORDER BY e.id DESC LIMIT ?", args + (limit,)).fetchall()
    return [(at, _decrypt(enc) if enc else "unknown address", event, method or "")
            for at, enc, event, method in rows]


def count_events(email: str, event: str) -> int:
    with _connect() as con:
        return con.execute("SELECT COUNT(*) FROM events WHERE email_hmac = ? AND event = ?",
                           (email_hmac(email), event)).fetchone()[0]


def get_totp(email: str) -> tuple[str | None, int | None]:
    """Return (secret, last used time step); secret is None if no app is set up."""
    with _connect() as con:
        row = con.execute(
            "SELECT totp_secret_enc, totp_last_step FROM users WHERE email_hmac = ?",
            (email_hmac(email),),
        ).fetchone()
    if not row or not row[0]:
        return None, None
    return _decrypt(row[0]), row[1]


def enable_totp(email: str, secret: str, step: int) -> None:
    """Store the (encrypted) TOTP secret after the user confirmed a first code."""
    with _connect() as con:
        con.execute(
            "UPDATE users SET totp_secret_enc = ?, totp_last_step = ? WHERE email_hmac = ?",
            (_encrypt_raw(secret), step, email_hmac(email)),
        )


def use_totp_step(email: str, step: int) -> bool:
    """Mark a time step as used. False if it (or a later one) was already used."""
    with _connect() as con:
        cur = con.execute(
            "UPDATE users SET totp_last_step = ? WHERE email_hmac = ? "
            "AND (totp_last_step IS NULL OR totp_last_step < ?)",
            (step, email_hmac(email), step),
        )
    return cur.rowcount == 1
