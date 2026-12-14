"""Prototype: password login, second factor by mail (email OTP) or by app (TOTP), registration.

The authenticator app is set up after a successful login, never during one.
"""
import html
import math
import os

import streamlit as st

import config  # noqa: F401  (loads .env; must come before the modules that read settings)
import account_mail
import db
import mail_otp
import totp

ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@mfa.local")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin")
MIN_PASSWORD_LENGTH = 8

st.set_page_config(page_title="MFA Service", layout="wide")

STEPS = ["Password", "Second factor", "Verified"]

STYLE = """
<style>
:root {
  --bg: #0a1a33; --surface: #11264a; --surface-2: #16305a; --line: #24406e;
  --ink: #f4f7fb; --muted: #a9b8cf; --blue: #cfe3ff; --green: #86d45b; --lilac: #c8b4f4;
  --serif: Georgia, "Times New Roman", serif; --radius: 10px;
}
.block-container { max-width: 1120px; padding-top: 3rem; padding-bottom: 3rem; }
header[data-testid="stHeader"] { background: transparent; }
[data-testid="stHeaderActionElements"] { display: none; }
h3 { font-family: var(--serif) !important; font-weight: 400 !important; }
/* Theme enforced in CSS too, so it works even without .streamlit/config.toml */
.stApp { background: var(--bg) !important; color: var(--ink); }
[data-testid="stDecoration"] { display: none !important; }
button[kind="primary"], button[kind="primaryFormSubmit"],
[data-testid="stBaseButton-primary"], [data-testid="stBaseButton-primaryFormSubmit"] {
  background: var(--green) !important; border-color: var(--green) !important;
  color: #0a1a33 !important; font-weight: 600; }
button[kind="primary"]:hover, button[kind="primaryFormSubmit"]:hover { filter: brightness(1.07); }
button[kind="primary"] p, button[kind="primaryFormSubmit"] p { color: #0a1a33 !important; }
button[data-baseweb="tab"][aria-selected="true"] p { color: var(--green) !important; }
[data-baseweb="tab-highlight"] { background-color: var(--green) !important; }
[data-baseweb="tab-border"] { background-color: var(--line) !important; }
label[data-baseweb="radio"]:has(input:checked) > div:first-child {
  background-color: var(--green) !important; border-color: var(--green) !important; }
[data-baseweb="input"], [data-baseweb="base-input"], [data-baseweb="input"] input {
  background-color: var(--surface-2) !important; color: var(--ink) !important; }
[data-baseweb="input"] { border-color: var(--line) !important; }
[data-baseweb="input"]:focus-within { border-color: var(--green) !important; }

/* Small text and labels about 4pt (~5px) larger; headlines unchanged */
[data-testid="stWidgetLabel"] p, [data-testid="stWidgetLabel"] label { font-size: 19px !important; }
button[data-baseweb="tab"] p { font-size: 19px !important; }
.stButton button p, [data-testid="stFormSubmitButton"] button p { font-size: 20px !important; }
.stButton button, [data-testid="stFormSubmitButton"] button { min-height: 3rem; }
[data-baseweb="input"] input { font-size: 20px !important; }
[data-testid="stMarkdownContainer"] p, [data-testid="stCaptionContainer"],
[data-testid="stCaptionContainer"] p { font-size: 20px; }
label[data-baseweb="radio"] p { font-size: 20px !important; }
[data-testid="stAlert"] p, [data-testid="stTable"] { font-size: 19px !important; }
/* Secondary buttons: white outline */
button[kind="secondary"] { border-color: rgba(255,255,255,0.45) !important; color: #ffffff !important; }

/* Landing: one headline over everything, then text and login side by side */
.eyebrow { font-size: 1.1rem; letter-spacing: 0.12em; text-transform: uppercase; color: var(--blue); }
.headline { font-family: var(--serif); font-weight: 400; color: var(--ink);
        font-size: clamp(2.6rem, 6vw, 5.2rem); line-height: 1.02; letter-spacing: -0.01em;
        margin: 0.9rem 0 2.75rem; max-width: 15ch; }
.intro p { color: var(--muted); font-size: 1.4rem; line-height: 1.65; max-width: 44ch; margin: 0; }
.facts { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 1.75rem; }
.fact { border: 1px solid rgba(255,255,255,0.35); background: rgba(255,255,255,0.06); color: #ffffff; border-radius: 999px;
        padding: 0.35rem 0.95rem; font-size: 1.15rem; }
.moment { font-family: var(--serif); color: #ffffff; font-size: clamp(2rem, 4.5vw, 3.6rem);
        line-height: 1.1; padding: 4.5rem 0 1rem; border-top: 1px solid var(--line); margin-top: 4rem; }

/* Cards */
.card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius);
        padding: 1.5rem 1.5rem 1.3rem; height: 100%; transition: transform .2s; }
.card:hover { transform: translateY(-2px); }
.card .label { font-size: 1.05rem; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; }
.card .h { font-family: var(--serif); font-size: 1.45rem; line-height: 1.25; margin: 0.5rem 0 0.5rem; color: var(--ink); }
.card p { margin: 0; color: var(--muted); line-height: 1.6; font-size: 1.25rem; }
.card.blue .label { color: var(--blue); } .card.green .label { color: var(--green); }
.card.lilac .label { color: var(--lilac); }
.section-title { font-family: var(--serif); font-size: 2rem; margin: 1rem 0 1.25rem; color: var(--ink); }

/* Login */
.panel-title { font-family: var(--serif); font-size: 1.9rem; margin: 0 0 0.25rem; color: var(--ink); }
.panel-lede { color: var(--muted); margin: 0 0 0.75rem; font-size: 1.3rem; }
div[data-testid="stForm"] { background: var(--surface); border: 1px solid var(--line);
        border-radius: var(--radius); padding: 1.5rem; }

/* Inner pages */
.topbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap;
        gap: 0.75rem; padding: 0 0 1.1rem; margin-bottom: 2.5rem; border-bottom: 1px solid var(--line); }
.brand { font-family: var(--serif); font-size: 1.25rem; color: var(--ink); }
.brand span { font-family: inherit; color: var(--muted); font-size: 1.25rem; margin-left: 0.5rem; }
.steps { display: flex; gap: 0.4rem; flex-wrap: wrap; }
.step { font-size: 1.1rem; color: var(--muted); border: 1px solid var(--line); border-radius: 999px;
        padding: 0.2rem 0.75rem; }
.step.done { color: var(--ink); }
.step.on { color: #0a1a33; background: #ffffff; border-color: #ffffff; font-weight: 700; }
.page-title { font-family: var(--serif); font-size: clamp(2.2rem, 4vw, 3.2rem); line-height: 1.05;
        margin: 0 0 0.6rem; color: var(--ink); }
.page-lede { color: var(--muted); font-size: 1.35rem; line-height: 1.6; margin: 0 0 1.75rem; max-width: 52ch; }
.page-lede b { color: var(--ink); }
.account { font-size: 20px; color: var(--muted); margin: 0 0 1rem; } .account b { color: var(--ink); }

/* Stat tiles */
.tile { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); padding: 1.2rem 1.35rem; }
.tile .k { font-size: 1.05rem; text-transform: uppercase; letter-spacing: 0.08em; font-weight: 700; }
.tile .v { font-family: var(--serif); font-size: 2rem; color: var(--ink); margin-top: 0.25rem; }
.tile.blue .k { color: var(--blue); } .tile.green .k { color: var(--green); } .tile.lilac .k { color: var(--lilac); }

@media (max-width: 640px) {
  .block-container { padding-top: 1.5rem; }
  .headline { margin-bottom: 1.75rem; }
  .moment { padding-top: 3rem; margin-top: 2.5rem; }
}
@media (prefers-reduced-motion: reduce) { .card { transition: none; } }
</style>
"""


def _html(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def _card(color: str, label: str, title: str, text: str) -> str:
    return (f'<div class="card {color}"><div class="label">{label}</div>'
            f'<div class="h">{title}</div><p>{text}</p></div>')


def _topbar(current: int) -> None:
    """Navy bar for the inner pages: product name and the three-step indicator."""
    chips = []
    for i, name in enumerate(STEPS):
        cls = "step on" if i == current else ("step done" if i < current else "step")
        chips.append(f'<span class="{cls}">{i + 1}. {name}</span>')
    _html(f'<div class="topbar"><div class="brand">MFA Service<span>Secure login demonstrator</span></div>'
          f'<div class="steps">{"".join(chips)}</div></div>')


def _page_title(title: str, lede: str) -> None:
    _html(f'<div class="page-title">{title}</div><p class="page-lede">{lede}</p>')


_html(STYLE)


@st.cache_resource
def _setup() -> bool:
    db.init_db(ADMIN_EMAIL, ADMIN_PASSWORD)
    return True


_setup()
state = st.session_state

# Links from the account mails: ?reset=<token> or ?verify=<token>. The token is removed
# from the address bar at once; it never sets a login state (S-09).
_params = st.query_params
if "reset" in _params:
    _token = _params["reset"]
    st.query_params.clear()
    state.clear()
    state.reset_token = _token
    state.step = "reset_password"
elif "verify" in _params:
    _verified = db.use_token(_params["verify"], "verify")
    st.query_params.clear()
    state.clear()
    if _verified:
        db.mark_verified(_verified)
        db.log_event(_verified, "email_verified")
        state.notice = ("success", "Your email address is confirmed. You can log in now.")
    else:
        state.notice = ("error", "This confirmation link is invalid or has expired. "
                                 "Use 'Forgot password?' to get a new link.")

state.setdefault("step", "password")  # password -> mfa_choice -> mail_code | totp_code -> logged_in
state.setdefault("user", None)        # also: forgot -> (mail) -> reset_password
state.setdefault("mfa_method", None)
state.setdefault("mail_pending", None)  # hash + expiry of the sent code
state.setdefault("totp_pending", None)  # secret shown during setup, not yet confirmed
state.setdefault("flash", None)         # one-time success message on the logged-in page
state.setdefault("notice", None)        # one-time (kind, text) message on the login page
state.setdefault("reset_token", None)


def logout() -> None:
    state.clear()


def _lock_message(seconds: int) -> str:
    """The same text for every address, registered or not (S-06)."""
    minutes = max(1, math.ceil(seconds / 60))
    return f"Too many failed attempts. Please try again in {minutes} minute{'s' if minutes > 1 else ''}."


def _password_problem(password: str, repeat: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"The password needs at least {MIN_PASSWORD_LENGTH} characters."
    if password != repeat:
        return "The passwords do not match."
    return None


def _lock_out() -> None:
    """End the half-finished login and go back to the start page with the lock message."""
    seconds = db.locked_for(state.user["email"])
    logout()
    state.notice = ("error", _lock_message(seconds))
    st.rerun()


def _code_failed(message: str) -> None:
    """Count a wrong second-factor code against the account (S-05)."""
    if db.record_failure(state.user["email"], state.mfa_method):
        _lock_out()
    st.error(message)


def _login_done() -> None:
    db.clear_failures(state.user["email"])
    db.log_event(state.user["email"], "login_ok", state.mfa_method)
    state.step = "logged_in"
    st.rerun()


def page_password() -> None:
    _html('<div class="eyebrow">HFT Stuttgart &middot; IT Security Project &middot; WS 2026/27</div>'
          '<div class="headline">Your Multi-Factor Authentication Service</div>')
    intro, form_col = st.columns([1.15, 1], gap="large")
    with intro:
        _html(
            '<div class="intro"><p>With this project we show how a login protects an identity '
            'with two factors: a password and a one-time code. We built both factors ourselves, '
            'attack them in our own lab and compare email codes with authenticator apps.</p>'
            '<div class="facts">'
            '<span class="fact">Argon2id password hashes</span>'
            '<span class="fact">6-digit email code, 5 minutes</span>'
            '<span class="fact">Single-use codes</span>'
            '<span class="fact">No external identity provider</span>'
            '</div></div>'
        )
    with form_col:
        _html('<div class="panel-title">Log in</div>'
              '<p class="panel-lede">Step 1 of 3: your password. The second factor follows.</p>')
        if state.notice:
            kind, text = state.notice
            (st.success if kind == "success" else st.error)(text)
            state.notice = None
        _login_forms()

    _html('<div class="moment">Two factors. Built by hand. Attacked on purpose.</div>')
    _html('<div class="section-title">What we compare</div>')
    c1, c2, c3 = st.columns(3, gap="medium")
    c1.markdown(_card("blue", "Factor A &middot; available", "Code by email",
                      "A random 6-digit code goes to your inbox. It expires after 5 minutes "
                      "and works only once."), unsafe_allow_html=True)
    c2.markdown(_card("green", "Factor B &middot; available", "Authenticator app",
                      "A time-based code (TOTP, RFC 6238) from an app on your phone, "
                      "implemented by us following the standard."), unsafe_allow_html=True)
    c3.markdown(_card("lilac", "Attack lab", "How easy is a bypass?",
                      "We attack both factors in our own lab: guessing, phishing relay, "
                      "and password reset as a way around MFA."), unsafe_allow_html=True)


def _login_forms() -> None:
    tab_login, tab_register = st.tabs(["Log in", "Create account"])

    with tab_login:
        with st.form("login"):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Log in", type="primary", use_container_width=True)
        if submitted:
            # Lockout is counted per address, also for unknown ones: the message
            # does not reveal whether an account exists (S-05, S-06).
            locked = db.locked_for(email)
            user = None if locked else db.check_password(email, password)
            if locked:
                db.log_event(email, "login_blocked")
                st.error(_lock_message(locked))
            elif user is None:
                if db.record_failure(email):
                    st.error(_lock_message(db.locked_for(email)))
                else:
                    # Same message for unknown email and wrong password.
                    st.error("Email or password is wrong.")
            elif not user["verified"]:
                # Only shown to someone who knows the password.
                st.warning("Please confirm your email address first: open the link we sent you. "
                           "No mail? Use 'Forgot password?' to get a new link.")
            else:
                state.user = user
                state.step = "mfa_choice"
                st.rerun()
        if st.button("Forgot password?"):
            state.step = "forgot"
            st.rerun()

    with tab_register:
        with st.form("register", clear_on_submit=True):
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            repeat = st.text_input("Repeat password", type="password")
            submitted = st.form_submit_button("Create account", type="primary", use_container_width=True)
        if submitted:
            problem = _password_problem(password, repeat)
            if "@" not in email or "." not in email.split("@")[-1]:
                st.error("Please enter a valid email address.")
            elif problem:
                st.error(problem)
            else:
                # Same answer whether the address is new or taken (S-06). The mail tells
                # the difference, and only the owner of the mailbox can read it.
                created = db.create_user(email, password)
                db.log_event(email, "registered" if created else "register_taken")
                account_mail.registration(email, created)
                st.success("Thank you. We have sent a mail to this address. "
                           "Open the link in it to confirm your account, then log in.")


def send_mail_code() -> bool:
    """Send a new code; any older code becomes invalid. Return False on failure."""
    code, pending = mail_otp.new_code()
    try:
        mail_otp.send(state.user["email"], code)
    except OSError as exc:
        st.error(f"The email could not be sent ({exc.__class__.__name__}). Is the mail server running?")
        return False
    state.mail_pending = pending
    db.log_event(state.user["email"], "mail_code_sent", "Mail")
    return True


def page_mfa_choice() -> None:
    _topbar(1)
    main, side = st.columns([3, 2], gap="large")
    with side:
        _html(_card("blue", "Why a second factor?", "A password alone is not enough",
                    "Passwords leak, get reused or guessed. A second factor means an attacker "
                    "also needs your inbox or your phone."))
    with main:
        _mfa_choice_form()


def _mfa_choice_form() -> None:
    _page_title("Choose your second factor", "Your password is correct. Now confirm that it is really you.")
    _html(f'<p class="account">Account: <b>{html.escape(state.user["email"])}</b></p>')
    has_app = db.get_totp(state.user["email"])[0] is not None
    method = st.radio(
        "Method",
        ["App", "Mail"],
        index=0 if has_app else 1,
        captions=["Code from your authenticator app, e.g. Ente Auth" if has_app
                  else "Not set up yet: log in with Mail once, then set up the app",
                  "6-digit code sent to your email, valid for 5 minutes"],
    )
    col1, col2 = st.columns(2)
    if col1.button("Continue", type="primary"):
        if method == "App":
            if has_app:
                state.mfa_method = method
                state.step = "totp_code"
                st.rerun()
            else:
                st.warning("No authenticator app is set up for this account yet. "
                           "Log in with Mail, then choose 'Set up authenticator app'.")
        elif send_mail_code():
            state.mfa_method = method
            state.step = "mail_code"
            st.rerun()
    if col2.button("Cancel"):
        logout()
        st.rerun()


def page_mail_code() -> None:
    _topbar(1)
    main, side = st.columns([3, 2], gap="large")
    with side:
        _html(_card("blue", "Where is my code?", "Check your inbox",
                    "In the local setup every mail is caught by Mailpit. Open its web interface "
                    "(by default on port 8025) to read the code."))
        _html('<div style="height:1rem"></div>')
        _html(_card("green", "Good to know", "One code, one use",
                    "Requesting a new code makes the old one invalid, and every "
                    "code expires after 5 minutes."))
    with main:
        _mail_code_form()


def _mail_code_form() -> None:
    _page_title("Enter the code from your email",
                f"We sent a {mail_otp.CODE_LENGTH}-digit code to <b>{html.escape(state.user['email'])}</b>. "
                f"It is valid for {mail_otp.VALID_SECONDS // 60} minutes and works only once.")
    with st.form("mail_code", clear_on_submit=True):
        entered = st.text_input("Code", max_chars=mail_otp.CODE_LENGTH)
        submitted = st.form_submit_button("Verify", type="primary")
    if submitted:
        if db.locked_for(state.user["email"]):  # e.g. locked from another tab
            db.log_event(state.user["email"], "login_blocked", state.mfa_method)
            _lock_out()
        result = mail_otp.check(state.mail_pending, entered)
        if result == "ok":
            state.mail_pending = None  # single use (S-03)
            _login_done()
        elif result == "expired":
            db.log_event(state.user["email"], "code_expired", "Mail")
            st.error("The code has expired. Please request a new one.")
        else:
            _code_failed("The code is wrong.")
    col1, col2 = st.columns(2)
    if col1.button("Send new code"):
        if send_mail_code():
            st.success("A new code has been sent. The old code is no longer valid.")
    if col2.button("Cancel"):
        logout()
        st.rerun()


def page_totp_code() -> None:
    _topbar(1)
    main, side = st.columns([3, 2], gap="large")
    with side:
        _html(_card("green", "Where is my code?", "Open your authenticator app",
                    "Look for the entry <b>MFA Service</b>. The code changes every 30 seconds; "
                    "each code works only once."))
    with main:
        _page_title("Enter the code from your app",
                    f"Account: <b>{html.escape(state.user['email'])}</b>")
        with st.form("totp_code", clear_on_submit=True):
            entered = st.text_input("Code", max_chars=totp.DIGITS)
            submitted = st.form_submit_button("Verify", type="primary")
        if submitted:
            if db.locked_for(state.user["email"]):  # e.g. locked from another tab
                db.log_event(state.user["email"], "login_blocked", state.mfa_method)
                _lock_out()
            secret, last_step = db.get_totp(state.user["email"])
            step = totp.matching_step(secret, entered, last_step) if secret else None
            if step is not None and db.use_totp_step(state.user["email"], step):
                _login_done()
            else:
                _code_failed("The code is wrong or has already been used. Wait for the next code.")
        if st.button("Cancel"):
            logout()
            st.rerun()


def page_totp_setup() -> None:
    """Reachable only from the logged-in page, i.e. after both factors succeeded."""
    _topbar(2)
    secret = state.totp_pending
    email = state.user["email"]
    main, side = st.columns([3, 2], gap="large")
    with side:
        _html(_card("green", "Which app?", "Ente Auth or any TOTP app",
                    "Free and open source: Ente Auth or 2FAS (Android and iOS). "
                    "Google and Microsoft Authenticator work too."))
    with main:
        _page_title("Set up your authenticator app",
                    "1. Open the app and tap <b>+</b>, then <b>Scan a QR code</b>.<br>"
                    "2. Scan the code below.<br>"
                    "3. Enter the 6-digit code the app shows to confirm.")
        st.image(totp.qr_png(totp.provisioning_uri(secret, email)), width=240)
        with st.expander("Cannot scan? Enter the key by hand"):
            st.code(" ".join(secret[i:i + 4] for i in range(0, len(secret), 4)), language=None)
            st.caption("Type: time-based (TOTP), SHA-1, 6 digits, 30 seconds")
        with st.form("totp_setup", clear_on_submit=True):
            entered = st.text_input("Code from the app", max_chars=totp.DIGITS)
            submitted = st.form_submit_button("Confirm and activate", type="primary")
        if submitted:
            step = totp.matching_step(secret, entered, None)
            if step is not None:
                db.enable_totp(email, secret, step)
                db.log_event(email, "totp_enabled", "App")
                state.totp_pending = None
                state.flash = "Authenticator app activated. Next time you can log in with App."
                state.step = "logged_in"
                st.rerun()
            else:
                st.error("The code does not match. Check that the phone's time is set automatically.")
        if st.button("Cancel"):
            state.totp_pending = None
            state.step = "logged_in"
            st.rerun()


def page_logged_in() -> None:
    _topbar(2)
    _page_title("You are logged in", f"Welcome, <b>{html.escape(state.user['email'])}</b>. "
                "Both factors were verified and your session is active.")
    login_count = db.count_events(state.user["email"], "login_ok")
    t1, t2, t3 = st.columns(3, gap="medium")
    t1.markdown(f'<div class="tile blue"><div class="k">Second factor</div>'
                f'<div class="v">{state.mfa_method}</div></div>', unsafe_allow_html=True)
    t2.markdown(f'<div class="tile lilac"><div class="k">Your logins</div>'
                f'<div class="v">{login_count}</div></div>', unsafe_allow_html=True)
    t3.markdown(f'<div class="tile green"><div class="k">Role</div>'
                f'<div class="v">{"Admin" if state.user["is_admin"] else "User"}</div></div>',
                unsafe_allow_html=True)
    _html('<div style="height:1.5rem"></div>')
    if state.flash:
        st.success(state.flash)
        state.flash = None
    st.subheader("Authenticator app")
    if db.get_totp(state.user["email"])[0]:
        st.write("Active. You can choose **App** as second factor when you log in.")
    elif st.button("Set up authenticator app", type="primary"):
        state.totp_pending = totp.new_secret()
        state.step = "totp_setup"
        st.rerun()
    if state.user["is_admin"]:
        st.subheader("Admin: all users")
        st.table([
            {"Email": e, "Admin": "yes" if a else "", "Created (UTC)": c}
            for e, a, c in db.list_users()
        ])
    if state.user["is_admin"]:
        st.subheader("Admin: event log")
        st.caption("Logins, failed attempts, lockouts and account changes of all addresses, newest first.")
        events = db.list_events()
    else:
        st.subheader("Your account activity")
        st.caption("Logins, failed attempts and lockouts for your address, newest first.")
        events = db.list_events(state.user["email"])
    st.dataframe(
        [{"Time (UTC)": at, "Account": acc, "Event": db.EVENTS[ev], "Factor": m}
         for at, acc, ev, m in events],
        hide_index=True, use_container_width=True,
    )
    if st.button("Log out"):
        db.log_event(state.user["email"], "logout", state.mfa_method)
        logout()
        st.rerun()


def page_forgot() -> None:
    main, side = st.columns([3, 2], gap="large")
    with side:
        _html(_card("lilac", "Good to know", "Your second factor stays",
                    "A reset only changes the password. To log in afterwards you still need "
                    "your email code or your authenticator app."))
    with main:
        minutes = db.TOKEN_SECONDS["reset"] // 60
        _page_title("Forgot your password?",
                    "Enter your email address. If an account exists, we send you a link "
                    "to set a new password.")
        with st.form("forgot", clear_on_submit=True):
            email = st.text_input("Email")
            submitted = st.form_submit_button("Send link", type="primary")
        if submitted:
            db.log_event(email, "reset_requested")
            account_mail.reset_link(email)
            # Same answer for every address (S-06).
            st.success(f"If an account exists for this address, we have sent a link. "
                       f"It is valid for {minutes} minutes and works once.")
        if st.button("Back to login"):
            state.step = "password"
            st.rerun()


def page_reset_password() -> None:
    main, side = st.columns([3, 2], gap="large")
    with side:
        _html(_card("lilac", "Good to know", "Your second factor stays",
                    "After the reset you log in with the new password and your email code "
                    "or authenticator app, as before."))
    with main:
        _page_title("Set a new password", "Choose a new password for your account.")
        with st.form("reset_password", clear_on_submit=True):
            password = st.text_input("New password", type="password")
            repeat = st.text_input("Repeat new password", type="password")
            submitted = st.form_submit_button("Save password", type="primary")
        if submitted:
            problem = _password_problem(password, repeat)
            # The link is redeemed only after the input is valid, so a typo does not burn it.
            email = None if problem else db.use_token(state.reset_token, "reset")
            if problem:
                st.error(problem)
            elif email is None:
                st.error("This link is invalid, already used or expired. "
                         "Request a new one with 'Forgot password?'.")
            else:
                db.set_password(email, password)
                db.log_event(email, "password_reset")
                account_mail.password_changed(email)
                logout()
                state.notice = ("success", "Your password was changed. Log in with the new "
                                           "password and your second factor.")
                st.rerun()
        if st.button("Back to login"):
            logout()
            st.rerun()


PAGES = {
    "forgot": page_forgot,
    "reset_password": page_reset_password,
    "password": page_password,
    "mfa_choice": page_mfa_choice,
    "mail_code": page_mail_code,
    "totp_code": page_totp_code,
    "totp_setup": page_totp_setup,
    "logged_in": page_logged_in,
}
PAGES[state.step]()
