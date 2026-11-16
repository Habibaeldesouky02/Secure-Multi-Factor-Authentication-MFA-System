"""SQLite storage for user accounts.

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
                    "INSERT OR IGNORE INTO users VALUES (?, ?, ?, ?, ?)",
                    (email_hmac(email), _encrypt(email), pw_hash, is_admin, created),
                )
            con.execute("DROP TABLE users_old")
        con.execute(
            """CREATE TABLE IF NOT EXISTS logins (
                   id         INTEGER PRIMARY KEY AUTOINCREMENT,
                   email_hmac TEXT NOT NULL REFERENCES users(email_hmac),
                   method     TEXT NOT NULL,
                   logged_in  TEXT NOT NULL
               )"""
        )
    if not user_exists(admin_email):
        create_user(admin_email, admin_password, is_admin=True)


def user_exists(email: str) -> bool:
    with _connect() as con:
        row = con.execute("SELECT 1 FROM users WHERE email_hmac = ?", (email_hmac(email),)).fetchone()
    return row is not None


def create_user(email: str, password: str, is_admin: bool = False) -> bool:
    """Return False if the email is already taken."""
    try:
        with _connect() as con:
            con.execute(
                "INSERT INTO users VALUES (?, ?, ?, ?, ?)",
                (email_hmac(email), _encrypt(email), _ph.hash(password), int(is_admin),
                 datetime.now(timezone.utc).isoformat(timespec="seconds")),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def check_password(email: str, password: str) -> dict | None:
    """Return the user (email, is_admin) if the password is correct, else None."""
    with _connect() as con:
        row = con.execute(
            "SELECT email_enc, password_hash, is_admin FROM users WHERE email_hmac = ?",
            (email_hmac(email),),
        ).fetchone()
    try:
        _ph.verify(row[1] if row else _DUMMY_HASH, password)
    except (VerifyMismatchError, InvalidHashError):
        return None
    if row is None:
        return None
    return {"email": _decrypt(row[0]), "is_admin": bool(row[2])}


def list_users() -> list[tuple]:
    with _connect() as con:
        rows = con.execute(
            "SELECT email_enc, is_admin, created_at FROM users ORDER BY created_at"
        ).fetchall()
    return [(_decrypt(enc), is_admin, created) for enc, is_admin, created in rows]


def log_login(email: str, method: str) -> None:
    """Record a successful login (password and second factor)."""
    with _connect() as con:
        con.execute(
            "INSERT INTO logins (email_hmac, method, logged_in) VALUES (?, ?, ?)",
            (email_hmac(email), method, datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )


def list_logins(email: str | None = None) -> list[tuple]:
    """Newest first. All logins if email is None, otherwise only that account's."""
    sql = ("SELECT u.email_enc, l.method, l.logged_in FROM logins l "
           "JOIN users u ON u.email_hmac = l.email_hmac")
    args: tuple = ()
    if email is not None:
        sql += " WHERE l.email_hmac = ?"
        args = (email_hmac(email),)
    with _connect() as con:
        rows = con.execute(sql + " ORDER BY l.id DESC", args).fetchall()
    return [(_decrypt(enc), method, ts) for enc, method, ts in rows]
