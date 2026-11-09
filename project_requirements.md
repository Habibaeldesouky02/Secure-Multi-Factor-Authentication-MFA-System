# Project Requirements: Email OTP vs. Authenticator App

> **Status:** Draft, not yet agreed with Prof. Seedorf.
> Course "Aktuelle Themen der IT-Sicherheit" (Current Topics in IT Security), HFT Stuttgart, WS 2026/27

> **Note on containers:** We **might** use Docker. Docker is **not required**: the application must run without Docker, directly with Python on the host. If we use Docker, the setup is described in section 3.

## 1. The project in one sentence

We build a small web application with its own login, implement two second factors ourselves (a code by email and a code from an authenticator app), attack both in our own lab, and compare the results.

**Research question:** How do email OTP and TOTP authenticator apps differ in security and login effort, and how easily can the second factor be bypassed through password reset or account recovery?

## 2. Scope

- **No passkeys.** Another group covers this topic.
- **No SMS.** Sending SMS requires a paid gateway provider.
- **No third-party identity provider** (no Auth0, Firebase Auth or similar). We build the login flow ourselves. For hashing, HMAC and random numbers we use vetted libraries.
- **No user study.** All measurements are taken with scripts.
- **Demonstrator, not a production system.** No internet deployment, no scaling.

## 3. Architecture

```mermaid
flowchart LR
    U[Browser] -->|HTTP / WebSocket| S[Streamlit app<br/>Python: UI + logic]
    S --> D[(Storage<br/>database or file)]
    S -->|SMTP| M[Mailpit<br/>local test mail server]
    A[Authenticator app<br/>on the phone] -. type code .-> U
```

| Component | Technology | Purpose |
|---|---|---|
| Application | Python with Streamlit | User interface and all logic: registration, password check, generating and checking OTPs, lockouts. The state of the multi-step login (current step, pending email OTP, expiry time) is kept in `st.session_state`. |
| Storage | Database (e.g. SQLite) or a file, not yet decided | Users, password hashes, TOTP seeds, failed attempts, used TOTP time steps, log |
| Mail server | [Mailpit](https://mailpit.axllent.org/) | Catches all mail locally and shows it in the browser. No domain needed, nothing leaves the machine. Test scripts can read the codes automatically through its REST API. |

`st.session_state` only lives as long as one browser session. Anything that must survive a new tab or a new session (failed-attempt counters, lockouts, used TOTP time steps) is therefore kept in the storage, not in `st.session_state` (see S-05).

For the live demo we can optionally switch to a regular free mail account (e.g. GMX, or Gmail with an app password). Only the SMTP settings change.

### Running without Docker (default)

- Start Mailpit as a standalone binary.
- Start the app with `streamlit run app.py --server.port 8000`.
- Application: `localhost:8000`, Mailpit web UI: `localhost:8025`.

### Running with Docker (optional)

If we use Docker, everything is started from **one** `docker-compose.yml` with `docker compose up`.

| Container | Contents | Address |
|---|---|---|
| `app` | Streamlit app; storage file lives in a volume | `localhost:8000` |
| `mailpit` | Local test mail server | SMTP `mailpit:1025` (internal), web UI `localhost:8025` |
| `relay` (later) | Phishing proxy for attack A-03, started only when needed via a Compose profile | `localhost:8080` |

- Mailpit is a **separate container** but **part of the same Compose file**. The app reaches it via the service name `mailpit` on the internal Docker network.
- Settings for Docker Compose come from a `.env` file that is not in the repository. A `.env.example` without real values is in the repository.

### Login flow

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

Choosing "app" requires that the authenticator app has been set up first. "Mail" is always available because every account has an email address.

## 4. Features

### Must

| ID | Feature |
|---|---|
| F-01 | Registration with username, email address and password |
| F-02 | Login, step 1: the password is checked against the stored hash. Only if the password is correct does the login continue to step 2. |
| F-03 | Login, step 2: users choose whether to provide the second factor **by app** or **by mail** |
| F-04 | **By mail (email OTP):** 6-digit code sent by email, valid for 5 minutes |
| F-05 | **By app (TOTP):** own implementation of RFC 6238, setup via QR code, works with e.g. Google or Microsoft Authenticator |
| F-06 | Logout; afterwards the login state in `st.session_state` is cleared |
| F-07 | Log of all login attempts, failed attempts and lockouts |

### Should: password reset and account recovery

| ID | Feature |
|---|---|
| F-10 | Forgotten password: reset link by email, single use, time-limited |
| F-11 | Lost second factor (e.g. lost phone): recovery with backup codes that are shown once during setup |

This part matters for the analysis: if a reset by email also resets the second factor, MFA is bypassed. This is exactly what we test (A-06).

## 5. Security requirements

| ID | Requirement |
|---|---|
| S-01 | Hash passwords with Argon2id; never store or log them in plaintext |
| S-02 | Generate OTPs, reset tokens and backup codes with the `secrets` module |
| S-03 | Every code and every reset link becomes invalid after a single use |
| S-04 | Compare codes in constant time (`hmac.compare_digest`) |
| S-05 | Count failed attempts per account in the storage (database or file) and lock or delay after 5 failures; a new tab or a new session does not reset the counter |
| S-06 | Error messages do not reveal whether a username or email address exists |
| S-07 | Store backup codes and reset tokens only as hashes |
| S-08 | Credentials (SMTP login etc.) are kept in `.streamlit/secrets.toml`, which is listed in `.gitignore` and never in the source code |
| S-09 | The login state is set only in `st.session_state` on the server and only after both factors succeeded; no login data in URL parameters or browser storage |

## 6. Attacks and tests

All attacks target only our own system, as scripts wherever possible so they are reproducible.

| ID | Attack | Email OTP | TOTP | Metric |
|---|---|---|---|---|
| A-01 | Brute-forcing the code | ✓ | ✓ | Success rate with and without lockout |
| A-02 | Reusing a code (replay) | ✓ | ✓ | Accepted yes/no |
| A-03 | Real-time relay phishing (own proxy; must pass Streamlit's WebSocket traffic) | ✓ | ✓ | Success yes/no |
| A-04 | Username enumeration via error messages or response times | shared | shared | Measurable difference yes/no |
| A-05 | Taking over the channel (email account or TOTP seed) | ✓ | ✓ | Qualitative assessment |
| A-06 | Bypassing MFA via password reset or recovery | ✓ | ✓ | Possible yes/no |

In addition, there are unit tests for both methods; for TOTP, using the test vectors from RFC 6238.

### Experiment: code length, character set and brute force (extends A-01)

**Scenario:** The attacker already knows the victim's email address and password, so they have passed step 1 and only need to guess the second-factor code. This experiment runs only against our own system in our own lab.

**Background: code format per method**

- **Email OTP:** the server generates the code and sends it by mail, so we choose length and character set ourselves.
- **TOTP:** the app computes the code from a shared secret and the current time. The format is fixed by RFC 6238 and by common authenticator apps: **digits only, 6 or 8 digits**.

**Code space per variant**

| Code format | Possible codes |
|---|---|
| 6 digits | 10⁶ = 1 million |
| 8 digits | 10⁸ = 100 million |
| 12 digits | 10¹² = 1 trillion |
| 6 characters, a–z and 0–9 | 36⁶ ≈ 2.2 billion |
| 6 characters, A–Z, a–z and 0–9 | 62⁶ ≈ 57 billion |

**Expected results (to be verified by measurement)**

The figures below assume 1,000 guesses per second. The real rate is measured against our system in step 1.

| Code format | Average time to hit, **no lockout** | Average time to hit, **lockout** (5 failures → 15 min) |
|---|---|---|
| 6 digits | ~8 minutes | ~5–6 years |
| 8 digits | ~14 hours | centuries |
| 6 characters alphanumeric | ~13 days | practically impossible |
| 12 digits | ~16 years | practically impossible |

For email OTP, the code also expires after 5 minutes. At 1,000 guesses per second, an attacker gets 300,000 guesses per code, i.e. a **30 % chance per 6-digit code** without lockout. After a few newly requested codes they are very likely in.

**Hypothesis:** The lockout (S-05) contributes far more to security than a longer code. This is why 6 digits are the common standard: easy to type, and secure enough as long as rate limiting works.

**Procedure**

1. Measure how many guesses per second a script achieves against our system (N repetitions, median and spread).
2. Run brute force with the **lockout disabled** and measure the time to success. This is suitable as a live demo.
3. To keep step 2 feasible for all variants, additionally run it in a **reduced code space** (e.g. 3 digits, N ≥ 100 runs) and check that the measured hit rate matches the calculation.
4. Calculate the same scenario **with the lockout enabled** from the measured guess rate.
5. Compare the variants in a table: 6, 8 and 12 digits, alphanumeric.
6. Compare email OTP with TOTP. With a tolerance window of ±1 time step, TOTP accepts up to 3 codes at the same time, so a single guess is **3× more likely** to hit. In return, a TOTP code is valid for a much shorter time (30–90 s instead of 5 min).

**Metrics:** guesses per second; time to success without lockout; hit rate in the reduced code space compared with the calculation; calculated time to success with lockout per code variant and per method.

## 7. Comparison

All values are collected with scripts; there is no user study.

| Criterion | How we measure it |
|---|---|
| Security | Results of A-01 to A-06 |
| Time to log in | Scripted logins, at least 100 per method; median and spread |
| Effort | Setup steps, external dependencies, what happens when a device is lost |

## 8. Development stages and schedule

We develop the application in stages. Each stage ends with a working state on `main` that starts (with or without Docker) and whose tests pass. The next stage begins only once the done criterion is met. Exceptions: stages 2 and 3 run in parallel, and we start the attacks from stage 6 as soon as the respective method is ready.

| Stage | Contents | Requirements | Done when … | Due |
|---|---|---|---|---|
| **0 – Foundation** | Project structure, empty Streamlit app, storage layout, Mailpit, `.streamlit/secrets.toml` template, test setup; optionally `docker-compose.yml` | S-08 | The start page loads and a test email arrives in Mailpit. Also: direction agreed with Prof. Seedorf, roles assigned. | 16 Nov 2026 |
| **1 – Password login** | Registration, password login, session handling, logout | F-01, F-02, F-06, S-01, S-06, S-09 | A user can register, log in and log out. The storage contains only the Argon2id hash. | 23 Nov 2026 |
| **2 – Email OTP** | Generate code, send by email, verify; selection page for the second factor | F-03, F-04, S-02, S-03, S-04 | Login is only possible with password **and** a valid email code. Expired and already-used codes are rejected. | 30 Nov 2026 |
| **3 – TOTP** (parallel to 2) | TOTP per RFC 6238, setup via QR code | F-05, S-02, S-04 | The RFC test vectors pass, and login works with a real authenticator app. | 30 Nov 2026 |
| **4 – Hardening** | Lockout after failed attempts, logging, uniform error messages | F-07, S-05, S-06 | After 5 failed attempts the lockout applies, also in a new tab. All events appear in the log. | 7 Dec 2026 |
| | **Interim presentation:** demo of both methods, first results for A-01 and A-02 | | | **7 Dec 2026** |
| **5 – Reset and recovery** | Password reset via email link, backup codes | F-10, F-11, S-07 | Reset and recovery work; tokens and codes are single use and stored only as hashes. | 21 Dec 2026 |
| **6 – Attacks and measurements** | Attack scripts, relay proxy for A-03, scripted login-time measurements | A-01 to A-06 | All attacks are documented reproducibly as scripts or protocols; measurements are evaluated. | 8 Jan 2027 |
| **7 – Wrap-up** | Comparison matrix, presentation with live demo, report, cleaned-up repository | – | Presentation given, report and source code submitted. | Presentation **11/18 Jan 2027**, report **31 Jan 2027** |

According to the course schedule there are no sessions between 21 Dec and 11 Jan. Stage 6 should therefore be far enough along before the holidays that only the evaluation remains in January.

## 9. Open points

- Role assignment
- Storage: database (e.g. SQLite) or file
- Tool for the relay attack (A-03)

**Decided:** application with Streamlit; local mail server with Mailpit; Docker is optional (we might use it, it is not required); no SMS; no user study.
