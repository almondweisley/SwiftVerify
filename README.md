# SwiftVerify
Lightweight authentication service that generates "disappearing" passwords.

#**Title: SwiftVerify: A Time-Sensitive OTP Engine**

**Description:**
A robust backend implementation of a One-Time Password (OTP) system designed for high-security authentication. This project demonstrates the lifecycle of a dynamic credential: from secure generation and cryptographic hashing to strictly enforced expiration and single-use invalidation logic.

**Key Features:**
**Temporal Expiry:** Passwords automatically invalidate after a 120-second window.
**Atomic Invalidation:** "Burn-on-use" logic to prevent replay attacks.
**Secure Storage:** Implements one-way hashing (Argon2/Bcrypt) to ensure zero plain-text exposure.
**Rate Limiting:** Built-in protection against brute-force guessing.

## Getting started

Requires Python 3.12+ and PostgreSQL.

```bash
python -m venv .venv
source .venv/Scripts/activate   # Git Bash on Windows; macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# Create the database (CREATEDB lets `manage.py test` create a test database)
psql -U postgres -h localhost -c "CREATE ROLE otp_user LOGIN CREATEDB PASSWORD 'yourpassword';"
psql -U postgres -h localhost -c "CREATE DATABASE otp_db OWNER otp_user;"

# Configure: copy the example and fill in DJANGO_SECRET_KEY and DB_PASSWORD
cd swift_verify                 # manage.py lives here, not in the repository root
cp .env.example .env

python manage.py migrate
python manage.py runserver
```

Settings are read from `swift_verify/.env`. Variables set in your shell override the file.

> **Windows: "You don't have permission to access that port"** means Hyper-V/WSL has reserved the port (8000 often is). Check with `netsh interface ipv4 show excludedportrange protocol=tcp`, and run on a port outside those ranges, e.g. `python manage.py runserver 18080`.

| Variable | Default | Notes |
|---|---|---|
| `DJANGO_SECRET_KEY` | none (required) | `python -c "import secrets; print(secrets.token_hex(50))"` |
| `DJANGO_DEBUG` | `false` | |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated |
| `DB_NAME` / `DB_USER` / `DB_PASSWORD` | `otp_db` / `otp_user` / empty | |
| `DB_HOST` / `DB_PORT` | `localhost` / `5432` | |
| `EMAIL_BACKEND` | SMTP; console when `DJANGO_DEBUG=true` | Console prints emails to the server output, which is handy locally |
| `EMAIL_HOST` / `EMAIL_PORT` | `localhost` / `587` | Your SMTP provider |
| `EMAIL_HOST_USER` / `EMAIL_HOST_PASSWORD` | empty | |
| `EMAIL_USE_TLS` | `true` | STARTTLS |
| `DEFAULT_FROM_EMAIL` | `SwiftVerify <no-reply@localhost>` | Sender address on passphrase emails |

For local development, `DJANGO_DEBUG=true` is enough: passphrase emails are printed in the `runserver` output instead of being sent.

The passphrase policy (lifetime, attempt limit, request limit) is set with the `OTP_*` values at the bottom of `swift_verify/otp_auth/settings.py`.

## Running the tests

The tests use an in-memory SQLite database, so they don't need PostgreSQL:

```bash
cd swift_verify
python manage.py test --settings=otp_auth.settings_test
```

## API

### `POST /otp/generate/`

```bash
curl -X POST http://localhost:8000/otp/generate/ \
  -H "Content-Type: application/json" \
  -d '{"user_id": "evano@example.com"}'
# 200 {"ok": true, "message": "Passphrase sent. Check your email.", "expires_in_seconds": 120}
```

Emails a new passphrase (such as `violet-anchor-47`) to `user_id`. The passphrase is never returned in the response. Issuing a new passphrase invalidates the user's previous one. Each user can request 5 passphrases per 10 minutes; after that the endpoint returns `429`. If the email can't be sent, the new passphrase is discarded and the endpoint returns `503`.

### `POST /otp/verify/`

```bash
curl -X POST http://localhost:8000/otp/verify/ \
  -H "Content-Type: application/json" \
  -d '{"user_id": "evano@example.com", "passphrase": "violet-anchor-47"}'
# 200 {"ok": true, "message": "Login successful."}
```

A passphrase works once, within 120 seconds, and is burned after 5 wrong guesses. Every failure (wrong, expired, already used, never issued) returns the same `401 {"ok": false, "message": "Invalid or expired passphrase."}`, so callers can't tell which check failed. Malformed requests return `400`.

## Project layout

```
swift_verify/
├── manage.py
├── otp_auth/            Django project: settings, URLs, WSGI
└── otp/
    ├── models.py        OTPToken (hashed passphrase) and OTPAuditLog
    ├── services.py      issue_token() (creates and emails) and verify_token(): all the security logic
    ├── views.py         Thin JSON views over the services
    ├── wordlist.py      Words used to build passphrases
    └── tests.py
```

## Known limitations

- Anyone can ask for a passphrase to be emailed to any address. Only the owner of that inbox can use it, but the per-user limit is what stops the address being flooded. Limit requests per IP at the reverse proxy as well.
- Failed sends count toward the per-user limit, so during a mail outage a user can be locked out of requesting passphrases for up to 10 minutes.
- Emails are sent during the request, which waits for the mail server for up to 10 seconds (`EMAIL_TIMEOUT`).
- Used and expired tokens are kept for auditing; nothing purges them yet.
