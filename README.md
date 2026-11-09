# Secure MFA Login: Email OTP vs. Authenticator App

A small web application with a self-built login. After the password, users confirm their identity with a second factor: a code sent by email or a code from an authenticator app. We implement both factors ourselves, attack them in our own lab, and compare the results.

> **Status:** 🚧 In development. University IT security project (HFT Stuttgart, WS 2026/27).
> Detailed requirements: [project_requirements.md](project_requirements.md)

## Research question


Many applications hand authentication over to an external provider and treat it as a black box. This project builds the whole login flow by hand to show how user identities are actually protected. A password check against hashed credentials is followed by a time-limited one-time password (OTP) delivered by email or SMS.

## How it works

1. **Password check.** The username and password are hashed and stored in the database or a file. Only if the password is correct does the login continue.
2. **Choose the second factor.** The user picks **app** or **mail**.
   - **Mail:** a 6-digit code is sent by email and is valid for 5 minutes.
   - **App:** the user enters the current code from an authenticator app (e.g. TOTP, RFC 6238, implemented by us).
3. **Code check.** The code is accepted only once and only while valid. Failed attempts are counted per account in the database; after 5 failures the account is locked or delayed.
4. **Session.** After a successful login, the shell server issues a new session ID in an `HttpOnly`, `Secure`, `SameSite` cookie.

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
- Second factor delivered out of band (email or SMS)
- Multi-step session handling with `st.session_state`
- Self-contained, with no database and no external identity provider

## Tech stack

- Python
- Streamlit
- Email or SMS gateway for OTP delivery

## Getting started
WORK IN PROGRESS

Might require Docker with Docker Compose, if we use Docker.

```bash
git clone https://github.com/Habibaeldesouky02/Secure-Multi-Factor-Authentication-MFA-System.git
cd Secure-Multi-Factor-Authentication-MFA-System
might cp .env.example .env
might docker compose up
```

- Application: http://localhost:8000
- Mailpit (received emails): http://localhost:8025

### Configuration
Credentials for the email/OTP App gateway, such as an SMTP login or an app, belong in `.streamlit/secrets.toml` and never in the source code. Add this file to `.gitignore` so it is never pushed to GitHub.

## Learning objectives

This project bridges the gap between theoretical IT security concepts and practical software engineering. Its focus is implementing MFA as a way to secure a web application login.

**IT security**

- **Vulnerability mitigation:** Understanding and preventing common OWASP vulnerabilities, especially Broken Authentication. The goal is a secure validation flow that could work even without persistent backend storage.
- **Out-of-band verification:** Understanding the benefits and limitations of delivering the second factor by SMS or email, compared with local authenticator apps.

**Implementation**

- **State management in a stateless framework:** Securely handling multi-step sessions, OTP validation and expiration tracking using only `st.session_state` in Streamlit.

## Goal

The project will deliver a working, lightweight authentication engine. It should be usable for end users and follow modern IT security best practices. It also serves as a proof of concept that strict security controls and secure session management are possible in a self-contained Python application without heavy backend infrastructure.

## Team

Three students of HFT Stuttgart.
