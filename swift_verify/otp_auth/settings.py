"""
Settings for the SwiftVerify OTP service.

Everything environment-specific comes from environment variables or a local
.env file (see .env.example), so no secrets live in the repository.
"""
import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

# Read swift_verify/.env if it exists. Variables already set in the real
# environment take precedence over the file.
load_dotenv(BASE_DIR / ".env")


def env(name, default=None):
    value = os.environ.get(name) or default  # an empty value counts as unset
    if value is None:
        raise ImproperlyConfigured(f"Set the {name} environment variable.")
    return value


SECRET_KEY = env("DJANGO_SECRET_KEY")
DEBUG = env("DJANGO_DEBUG", "false").lower() == "true"
ALLOWED_HOSTS = [h for h in env("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h]

INSTALLED_APPS = [
    "otp",
]

# A JSON API with no cookies or sessions, so no session/CSRF/auth middleware.
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
]

ROOT_URLCONF = "otp_auth.urls"
WSGI_APPLICATION = "otp_auth.wsgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("DB_NAME", "otp_db"),
        "USER": env("DB_USER", "otp_user"),
        "PASSWORD": env("DB_PASSWORD", ""),
        "HOST": env("DB_HOST", "localhost"),
        "PORT": env("DB_PORT", "5432"),
    }
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = False
USE_TZ = True

# Email delivery of passphrases. With DEBUG on, emails are printed to the
# console unless EMAIL_BACKEND says otherwise; with it off, they go out over SMTP.
EMAIL_BACKEND = env(
    "EMAIL_BACKEND",
    "django.core.mail.backends.console.EmailBackend"
    if DEBUG
    else "django.core.mail.backends.smtp.EmailBackend",
)
EMAIL_HOST = env("EMAIL_HOST", "localhost")
EMAIL_PORT = int(env("EMAIL_PORT", "587"))
EMAIL_HOST_USER = env("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = env("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = env("EMAIL_USE_TLS", "true").lower() == "true"
EMAIL_TIMEOUT = 10  # seconds; don't let a slow mail server hang requests
DEFAULT_FROM_EMAIL = env("DEFAULT_FROM_EMAIL", "SwiftVerify <no-reply@localhost>")

# One-time passphrase policy
OTP_TTL_SECONDS = 120  # how long a passphrase stays valid
OTP_MAX_ATTEMPTS = 5  # wrong guesses allowed before a passphrase is burned
OTP_ISSUE_LIMIT = 5  # passphrases one user may request...
OTP_ISSUE_WINDOW_SECONDS = 600  # ...within this many seconds
