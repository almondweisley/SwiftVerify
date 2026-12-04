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
.venv/Scripts/activate          # Windows; use `source .venv/bin/activate` on macOS/Linux
pip install -r requirements.txt

# Create the database
psql -U postgres -c "CREATE USER otp_user WITH PASSWORD 'yourpassword';"
psql -U postgres -c "CREATE DATABASE otp_db OWNER otp_user;"

# Configure (see the table below), then:
cd swift_verify
python manage.py migrate
python manage.py runserver
```

| Variable | Default | Notes |
|---|---|---|
| `DJANGO_SECRET_KEY` | none (required) | `python -c "import secrets; print(secrets.token_hex(50))"` |
| `DJANGO_DEBUG` | `false` | |
| `DJANGO_ALLOWED_HOSTS` | `localhost,127.0.0.1` | Comma-separated |
| `DB_NAME` / `DB_USER` / `DB_PASSWORD` | `otp_db` / `otp_user` / empty | |
| `DB_HOST` / `DB_PORT` | `localhost` / `5432` | |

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
# 201 {"passphrase": "violet-anchor-47", "expires_in_seconds": 120}
```

Issuing a new passphrase invalidates the user's previous one. Each user can request 5 passphrases per 10 minutes; after that the endpoint returns `429`.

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
    ├── services.py      issue_token() and verify_token(): all the security logic
    ├── views.py         Thin JSON views over the services
    ├── wordlist.py      Words used to build passphrases
    └── tests.py
```

## Known limitations

- `/otp/generate/` returns the passphrase to whoever calls it and trusts the `user_id` in the request. Before real use, either put it behind authentication or send the passphrase to the user by email or SMS instead of returning it.
- Rate limiting covers passphrase requests per user and guesses per passphrase. Limit requests per IP at the reverse proxy as well.
- Used and expired tokens are kept for auditing; nothing purges them yet.
