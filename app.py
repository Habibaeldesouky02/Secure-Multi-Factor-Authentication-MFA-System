"""Prototype: password login, choice of second factor (app or mail), registration.

The second factor itself is not implemented yet (no mail server, no TOTP).
"""
import os

import streamlit as st

import db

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
state.setdefault("step", "password")  # password -> mfa_choice -> logged_in
state.setdefault("user", None)
state.setdefault("mfa_method", None)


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


def page_mfa_choice() -> None:
    st.title("Second factor")
    st.write(f"Password correct for **{state.user['email']}**. Choose your second factor:")
    method = st.radio(
        "Method",
        ["App", "Mail"],
        captions=["Code from an authenticator app (TOTP)", "6-digit code sent by email"],
    )
    col1, col2 = st.columns(2)
    if col1.button("Continue", type="primary"):
        state.mfa_method = method
        state.step = "logged_in"
        st.rerun()
    if col2.button("Cancel"):
        logout()
        st.rerun()
    st.info("Prototype: the code check for app and mail is not implemented yet. "
            "'Continue' skips it.")


def page_logged_in() -> None:
    st.title("✅ Logged in")
    st.write(f"Welcome, **{state.user['email']}**. Second factor chosen: **{state.mfa_method}**.")
    if state.user["is_admin"]:
        st.subheader("Admin: all users")
        st.table([
            {"Email": e, "Admin": "yes" if a else "", "Created (UTC)": c}
            for e, a, c in db.list_users()
        ])
    if st.button("Log out"):
        logout()
        st.rerun()


{"password": page_password, "mfa_choice": page_mfa_choice, "logged_in": page_logged_in}[state.step]()
