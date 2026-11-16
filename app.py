"""Prototype: password login, second factor by mail (email OTP), registration.

The second factor by app (TOTP) is not implemented yet.
"""
import os

import streamlit as st

import db
import mail_otp

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@mfa.local")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin")
MIN_PASSWORD_LENGTH = 8

st.set_page_config(page_title="Secure MFA Login", page_icon="🔐", layout="centered")


@st.cache_resource
def _setup() -> bool:
    db.init_db(ADMIN_EMAIL, ADMIN_PASSWORD)
    return True


_setup()
state = st.session_state
state.setdefault("step", "password")  # password -> mfa_choice -> mail_code -> logged_in
state.setdefault("user", None)
state.setdefault("mfa_method", None)
state.setdefault("mail_pending", None)  # hash + expiry of the sent code


def logout() -> None:
    state.clear()


def page_password() -> None:
    st.title("🔐 Secure MFA Login")
    tab_login, tab_register = st.tabs(["Login", "Create account"])

    with tab_login:
        with st.form("login"):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Log in")
        if submitted:
            user = db.check_password(email, password)
            if user:
                state.user = user
                state.step = "mfa_choice"
                st.rerun()
            else:
                # Same message for unknown email and wrong password.
                st.error("Email or password is wrong.")

    with tab_register:
        with st.form("register", clear_on_submit=True):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            repeat = st.text_input("Repeat password", type="password")
            submitted = st.form_submit_button("Create account")
        if submitted:
            if "@" not in email or "." not in email.split("@")[-1]:
                st.error("Please enter a valid email address.")
            elif len(password) < MIN_PASSWORD_LENGTH:
                st.error(f"The password needs at least {MIN_PASSWORD_LENGTH} characters.")
            elif password != repeat:
                st.error("The passwords do not match.")
            elif db.create_user(email, password):
                st.success("Account created. You can log in now.")
            else:
                st.error("This email address is already registered.")


def send_mail_code() -> bool:
    """Send a new code; any older code becomes invalid. Return False on failure."""
    code, pending = mail_otp.new_code()
    try:
        mail_otp.send(state.user["email"], code)
    except OSError as exc:
        st.error(f"The email could not be sent ({exc.__class__.__name__}). Is the mail server running?")
        return False
    state.mail_pending = pending
    return True


def page_mfa_choice() -> None:
    st.title("Second factor")
    st.write(f"Password correct for **{state.user['email']}**. Choose your second factor:")
    method = st.radio(
        "Method",
        ["App", "Mail"],
        index=1,
        captions=["Code from an authenticator app (TOTP), not available yet",
                  "6-digit code sent by email"],
    )
    col1, col2 = st.columns(2)
    if col1.button("Continue", type="primary"):
        if method == "App":
            st.warning("The authenticator app is not implemented yet. Please choose Mail.")
        elif send_mail_code():
            state.mfa_method = method
            state.step = "mail_code"
            st.rerun()
    if col2.button("Cancel"):
        logout()
        st.rerun()


def page_mail_code() -> None:
    st.title("Code by email")
    st.write(f"We sent a {mail_otp.CODE_LENGTH}-digit code to **{state.user['email']}**. "
             f"It is valid for {mail_otp.VALID_SECONDS // 60} minutes.")
    with st.form("mail_code", clear_on_submit=True):
        entered = st.text_input("Code", max_chars=mail_otp.CODE_LENGTH)
        submitted = st.form_submit_button("Verify", type="primary")
    if submitted:
        result = mail_otp.check(state.mail_pending, entered)
        if result == "ok":
            state.mail_pending = None  # single use (S-03)
            db.log_login(state.user["email"], state.mfa_method)
            state.step = "logged_in"
            st.rerun()
        elif result == "expired":
            st.error("The code has expired. Please request a new one.")
        else:
            st.error("The code is wrong.")
    col1, col2 = st.columns(2)
    if col1.button("Send new code"):
        if send_mail_code():
            st.success("A new code has been sent. The old code is no longer valid.")
    if col2.button("Cancel"):
        logout()
        st.rerun()


def page_logged_in() -> None:
    st.title("✅ Logged in")
    st.write(f"Welcome, **{state.user['email']}**. Second factor chosen: **{state.mfa_method}**.")
    if state.user["is_admin"]:
        st.subheader("Admin: all users")
        st.table([
            {"Email": e, "Admin": "yes" if a else "", "Created (UTC)": c}
            for e, a, c in db.list_users()
        ])
    if state.user["is_admin"]:
        st.subheader("Admin: all logins")
        logins = db.list_logins()
    else:
        st.subheader("Your logins")
        logins = db.list_logins(state.user["email"])
    st.table([
        {"Time (UTC)": ts, "Account": e, "Second factor": m}
        for e, m, ts in logins
    ])
    if st.button("Log out"):
        logout()
        st.rerun()


PAGES = {
    "password": page_password,
    "mfa_choice": page_mfa_choice,
    "mail_code": page_mail_code,
    "logged_in": page_logged_in,
}
PAGES[state.step]()
