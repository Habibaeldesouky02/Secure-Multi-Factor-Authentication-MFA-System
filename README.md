# Secure MFA Login (Python + Streamlit)

A custom multi-factor authentication (MFA) module built from scratch in Python and Streamlit, without relying on third-party authentication providers.

> **Status:** 🚧 In development. University IT security project.

## Overview

Many applications hand authentication over to an external provider and treat it as a black box. This project builds the whole login flow by hand to show how user identities are actually protected. A password check against hashed credentials is followed by a time-limited one-time password (OTP) delivered by email or SMS.

## How it works

1. **Credential check.** The username and password are verified against securely hashed passwords stored in a configuration file or an in-memory dictionary. Passwords are never stored in plaintext.
2. **OTP generation.** After the first step succeeds, the app generates a cryptographically secure, time-bound OTP.
3. **Out-of-band delivery.** The OTP is sent to the user through an external email or SMS gateway.
4. **OTP verification.** The user enters the code. It is accepted only if it matches and has not expired.
5. **Session handling.** The state of the multi-step login (current step, OTP, expiry time) is tracked in `st.session_state`. No persistent backend storage is used.

```mermaid
flowchart LR
    A[Username + password] --> B{Hash matches?}
    B -- No --> A
    B -- Yes --> C[Generate time-bound OTP]
    C --> D[Send via email / SMS]
    D --> E[User enters OTP]
    E --> F{Valid and not expired?}
    F -- No --> X[Access denied]
    F -- Yes --> G[Access granted]
```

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

```bash
git clone https://github.com/Habibaeldesouky02/Secure-Multi-Factor-Authentication-MFA-System.git
cd Secure-Multi-Factor-Authentication-MFA-System
pip install -r requirements.txt
streamlit run app.py
```

> Replace `app.py` with the name of your main file.

### Configuration

Credentials for the email/SMS gateway, such as an SMTP login or an SMS API key, belong in `.streamlit/secrets.toml` and never in the source code. Add this file to `.gitignore` so it is never pushed to GitHub.

## Learning objectives

This project bridges the gap between theoretical IT security concepts and practical software engineering. Its focus is implementing MFA as a way to secure a web application login.

**IT security**

- **Vulnerability mitigation:** Understanding and preventing common OWASP vulnerabilities, especially Broken Authentication. The goal is a secure validation flow even without persistent backend storage.
- **Out-of-band verification:** Understanding the benefits and limitations of delivering the second factor by SMS or email, compared with local authenticator apps.

**Implementation**

- **State management in a stateless framework:** Securely handling multi-step sessions, OTP validation and expiration tracking using only `st.session_state` in Streamlit.

## Goal

The project will deliver a working, lightweight authentication engine. It should be usable for end users and follow modern IT security best practices. It also serves as a proof of concept that strict security controls and secure session management are possible in a self-contained Python application without heavy backend infrastructure.

## Team

- Name – role
- Name – role

---

Created as part of *[course name]* at HFT Stuttgart, *[semester]*.
