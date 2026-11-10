"""SQLite storage for user accounts. The email address is the primary key."""
import os
import sqlite3
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError

DB_PATH = os.environ.get("DB_PATH", "data/mfa.db")
_ph = PasswordHasher()  # Argon2id with library defaults
# Used when the email is unknown, so a wrong email takes as long as a wrong password.
_DUMMY_HASH = _ph.hash("dummy-password-for-timing")


def _connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    return sqlite3.connect(DB_PATH)


def normalize(email: str) -> str:
    return email.strip().lower()


def init_db(admin_email: str, admin_password: str) -> None:
    """Create the table and the admin account if they do not exist yet."""
    with _connect() as con:
        con.execute(
            """CREATE TABLE IF NOT EXISTS users (
                   email         TEXT PRIMARY KEY,
                   password_hash TEXT NOT NULL,
                   is_admin      INTEGER NOT NULL DEFAULT 0,
                   created_at    TEXT NOT NULL
               )"""
        )
    if not user_exists(admin_email):
        create_user(admin_email, admin_password, is_admin=True)


def user_exists(email: str) -> bool:
    with _connect() as con:
        row = con.execute("SELECT 1 FROM users WHERE email = ?", (normalize(email),)).fetchone()
    return row is not None


def create_user(email: str, password: str, is_admin: bool = False) -> bool:
    """Return False if the email is already taken."""
    try:
        with _connect() as con:
            con.execute(
                "INSERT INTO users (email, password_hash, is_admin, created_at) VALUES (?, ?, ?, ?)",
                (normalize(email), _ph.hash(password), int(is_admin),
                 datetime.now(timezone.utc).isoformat(timespec="seconds")),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def check_password(email: str, password: str) -> dict | None:
    """Return the user (email, is_admin) if the password is correct, else None."""
    with _connect() as con:
        row = con.execute(
            "SELECT email, password_hash, is_admin FROM users WHERE email = ?", (normalize(email),)
        ).fetchone()
    try:
        _ph.verify(row[1] if row else _DUMMY_HASH, password)
    except (VerifyMismatchError, InvalidHashError):
        return None
    if row is None:
        return None
    return {"email": row[0], "is_admin": bool(row[2])}


def list_users() -> list[tuple]:
    with _connect() as con:
        return con.execute(
            "SELECT email, is_admin, created_at FROM users ORDER BY created_at"
        ).fetchall()
