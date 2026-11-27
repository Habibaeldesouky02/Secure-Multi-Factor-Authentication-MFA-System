"""Email OTP (F-04): 6-digit code, sent by email, valid for 5 minutes, single use.

The pending code lives only in st.session_state (server side) and only as a
hash. Requirements: S-02 (secrets), S-03 (single use), S-04 (constant time).
"""
import hashlib
import hmac
import os
import secrets
import smtplib
import time
from email.message import EmailMessage

CODE_LENGTH = 6
VALID_SECONDS = 5 * 60

SMTP_HOST = os.environ.get("SMTP_HOST", "localhost")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "1025"))
MAIL_FROM = os.environ.get("MAIL_FROM", "Secure MFA Login <no-reply@mfa.local>")


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def new_code() -> tuple[str, dict]:
    """Return the plain code (to send) and the pending entry (to keep in the session)."""
    code = "".join(secrets.choice("0123456789") for _ in range(CODE_LENGTH))
    return code, {"hash": _hash(code), "expires": time.time() + VALID_SECONDS}


def check(pending: dict | None, entered: str) -> str:
    """Return 'ok', 'expired' or 'wrong'. The caller deletes the entry after 'ok'."""
    if not pending:
        return "expired"
    if time.time() > pending["expires"]:
        return "expired"
    if hmac.compare_digest(pending["hash"], _hash(entered.strip())):
        return "ok"
    return "wrong"


def send_mail(to: str, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = MAIL_FROM
    msg["To"] = to
    msg.set_content(body)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as smtp:
        smtp.send_message(msg)


def send(to: str, code: str) -> None:
    send_mail(
        to,
        f"Your login code: {code}",
        f"Your login code is {code}\n\n"
        f"It is valid for {VALID_SECONDS // 60} minutes and can be used only once.\n"
        "If you did not try to log in, someone knows your password: change it.",
    )
