# Secure MFA Login: Email OTP vs. Authenticator App

A small web application with a self-built login. After the password, users confirm their identity with a second factor: a code sent by email or a code from an authenticator app. We implement both factors ourselves, attack them in our own lab, and compare the results.

> **Status:** 🚧 In development. University IT security project (HFT Stuttgart, WS 2026/27).
> Detailed requirements: [project_requirements.md](project_requirements.md)

## Research question


Many applications hand authentication over to an external provider and treat it as a black box. This project builds the whole login flow by hand to show how user identities are actually protected. A password check against hashed credentials is followed by a time-limited one-time password (OTP) delivered by email.

## How it works

1. **Password check.** Accounts are stored in a SQLite database. Passwords are stored only as hashes, and email addresses only in protected form. Only if the password is correct does the login continue.
2. **Choose the second factor.** The user picks **app** or **mail**.
   - **Mail:** a 6-digit code is sent by email and is valid for 5 minutes.
   - **App:** the user enters the current code from an authenticator app (e.g. TOTP, RFC 6238, implemented by us).
3. **Code check.** The code is accepted only once and only while valid. Failed attempts are counted per address in the database; after 5 failures the address is locked for 15 minutes.
4. **Session.** The login state is kept on the server in the Streamlit session (`st.session_state`) and is set only after both factors have been checked. Logging out clears it.
5. **Event log.** Logins, failed attempts, lockouts and account changes are written to the database. Admins see all events, users see their own.

```mermaid
flowchart LR
    A[Username + password] --> B{Password correct?}
    B -- No --> A
    B -- Yes --> C{Choose second factor}
    C -- App --> D[Enter code from authenticator app]
    C -- Mail --> E[Receive code by email and enter it]
    D --> F{Code valid?}
    E --> F
    F -- No --> X[Count failed attempt]
    F -- Yes --> G[Logged in]
```

"App" requires that the authenticator app has been set up first. "Mail" is always available because every account has an email address.

## Features

- Hashed password storage with no plaintext credentials
- Cryptographically secure OTPs that expire
- Second factor delivered out of band (email or app)
- Multi-step session handling with `st.session_state`
- Lockout after 5 failed attempts, also across tabs and sessions
- Event log of logins, failed attempts and lockouts
- Self-contained, with a local SQLite database and no external identity provider

## Tech stack

- Python
- Streamlit (web page and application logic)
- SQLite (user accounts)
- Docker with Docker Compose (optional)
- Mailpit as a local mail server for the email codes

## Getting started

The current prototype offers password login, registration of new users and the second factor by mail: a 6-digit code is sent by email, is valid for 5 minutes and can be used only once. The second factor by app (TOTP, e.g. with Ente Auth) is set up after a first login with mail: scan the QR code on the logged-in page and confirm one code.

New accounts must be confirmed with a link sent by email before the first login. "Forgot password?" sends a reset link (valid for 30 minutes, single use); the reset changes only the password, the second factor stays active. After 5 failed attempts (password or code) the address is locked for 15 minutes; set `LOCKOUT_ENABLED=false` only for the brute-force experiment.

**With Docker** (requires Docker with Docker Compose):

```bash
git clone https://github.com/Habibaeldesouky02/Secure-Multi-Factor-Authentication-MFA-System.git
cd Secure-Multi-Factor-Authentication-MFA-System
cp .env.example .env    # optional: change the admin login and the secret key
docker compose up --build
```

**Without Docker** (requires Python 3.12, as in the Docker image, and [Mailpit](https://mailpit.axllent.org/) running locally on its default ports):

```bash
cp .env.example .env    # optional: the app reads it at start
pip install -r requirements.txt
streamlit run app.py --server.port 8000
```

**Tests:**

```bash
python -m unittest discover tests
```

- Application: http://localhost:8000 (use `localhost`, not `0.0.0.0`)
- Admin login for local development: `admin@mfa.local` / `admin`
- Mailpit (received emails, including the login codes): http://localhost:8025

### Configuration

All settings come from a `.env` file in the project folder; [.env.example](.env.example) lists them. Docker Compose reads it, and without Docker `config.py` loads it at start. `.env` is in `.gitignore`, so real values (SMTP login, secret key) never reach the repository.

| Setting | Purpose |
|---|---|
| `DB_PATH` | SQLite database file, default `data/mfa.db` |
| `APP_SECRET_KEY` | Key for the email HMAC and encryption; keep it together with the database |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Admin account, created with a new database |
| `SMTP_HOST`, `SMTP_PORT`, `MAIL_FROM` | Mail server, Mailpit by default |
| `APP_BASE_URL` | Address in the reset and confirmation links |
| `LOCKOUT_ENABLED` | `false` only for the brute-force experiment (A-01) |

### Database

One SQLite file (`data/mfa.db`) with these tables:

| Table | Contents |
|---|---|
| `users` | Email as HMAC and encrypted copy, Argon2id password hash, encrypted TOTP secret, last used TOTP step |
| `attempts` | Failed attempts and lock time per address |
| `tokens` | Reset and confirmation links, only as SHA-256 hashes |
| `events` | Event log: time, address HMAC, event, second factor |

The database and `data/secret.key` are not in the repository. Without the key the email addresses in the database cannot be read.

## Project structure

| File | Purpose |
|---|---|
| `app.py` | Streamlit pages and login flow |
| `config.py` | Loads `.env` |
| `db.py` | Storage: accounts, lockout, links, event log |
| `mail_otp.py` | Email code and sending mail |
| `account_mail.py` | Confirmation, reset and notice mails |
| `totp.py` | TOTP after RFC 6238, QR code |
| `tests/` | Unit tests |
| `presentation/` | Slides (LaTeX Beamer) |

## Learning objectives

This project bridges the gap between theoretical IT security concepts and practical software engineering. Its focus is implementing MFA as a way to secure a web application login.

**IT security**

- **Vulnerability mitigation:** Understanding and preventing common OWASP vulnerabilities, especially Broken Authentication. The goal is a secure validation flow that could work even without persistent backend storage.
- **Out-of-band verification:** Understanding the benefits and limitations of delivering the second factor by app or email, compared with local authenticator apps.

**Implementation**

- **State management in a stateless framework:** Securely handling multi-step sessions, OTP validation and expiration tracking using only `st.session_state` in Streamlit.

## Goal

The project will deliver a working, lightweight authentication engine. It should be usable for end users and follow modern IT security best practices. It also serves as a proof of concept that strict security controls and secure session management are possible in a self-contained Python application without heavy backend infrastructure.

## Team

Three students of HFT Stuttgart.
