"""Mails for registration and password reset (F-10).

Sent in a background thread: the page answers equally fast whether a mail goes
out or not, so response times do not reveal whether an account exists (S-06).
"""
import os
import threading
from urllib.parse import urlencode

import db
from mail_otp import send_mail

BASE_URL = os.environ.get("APP_BASE_URL", "http://localhost:8000").rstrip("/")


def _link(param: str, token: str) -> str:
    return f"{BASE_URL}/?{urlencode({param: token})}"


def _background(fn):
    """Run fn in a thread (including its database work), so the caller returns at once."""
    def start(*args) -> None:
        def run() -> None:
            try:
                fn(*args)
            except OSError as exc:  # nobody waits for the result; the server log shows it
                print(f"Account mail could not be sent: {exc.__class__.__name__}")
        threading.Thread(target=run, daemon=True).start()
    return start


@_background
def registration(email: str, created: bool) -> None:
    """New account: confirmation link. Taken address: a hint to the real owner instead."""
    if created:
        hours = db.TOKEN_SECONDS["verify"] // 3600
        send_mail(email, "Confirm your email address",
                  "Welcome to MFA Service.\n\n"
                  f"Confirm your address with this link (valid for {hours} hours):\n"
                  f"{_link('verify', db.create_token(email, 'verify'))}\n\n"
                  "If you did not create an account, ignore this mail.")
    else:
        send_mail(email, "Someone tried to register with your address",
                  "Someone tried to create a new account with this email address, "
                  "but an account already exists.\n\n"
                  "If this was you and you forgot your password, use 'Forgot password?' "
                  f"on the login page: {BASE_URL}\n"
                  "If it was not you, you can ignore this mail.")


@_background
def reset_link(email: str) -> None:
    """Send a reset link if the account exists; otherwise do nothing, silently."""
    if not db.user_exists(email):
        return
    minutes = db.TOKEN_SECONDS["reset"] // 60
    send_mail(email, "Reset your password",
              "Someone asked to reset the password of your MFA Service account.\n\n"
              f"Set a new password with this link (valid for {minutes} minutes, works once):\n"
              f"{_link('reset', db.create_token(email, 'reset'))}\n\n"
              "Your second factor stays active: after the reset you still need it to log in.\n"
              "If you did not ask for this, ignore this mail. Your password stays the same.")


@_background
def password_changed(email: str) -> None:
    send_mail(email, "Your password was changed",
              "The password of your MFA Service account was just changed.\n\n"
              "If this was not you, someone has access to your mailbox. Secure it and reset "
              "your password again.")
