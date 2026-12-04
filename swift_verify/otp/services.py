"""
Core OTP logic: issuing passphrases and verifying them.

Views call into this module. Nothing here knows about HTTP.
"""
import logging
import secrets
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from django.conf import settings
from django.core.mail import send_mail
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from .models import OTPAuditLog, OTPToken
from .wordlist import ADJECTIVES, NOUNS

logger = logging.getLogger(__name__)

# Argon2id with argon2-cffi's recommended (RFC 9106) parameters.
_hasher = PasswordHasher()

# Checked when there is no live token, so that path costs as much time as a
# real check and response timing doesn't reveal whether a token exists.
_DUMMY_HASH = _hasher.hash("swiftverify-no-live-token")


class RateLimited(Exception):
    """The user has requested too many passphrases recently."""


class DeliveryFailed(Exception):
    """The passphrase email couldn't be sent."""


def generate_passphrase():
    """Return a random passphrase such as 'violet-anchor-47'."""
    adjective = secrets.choice(ADJECTIVES)
    noun = secrets.choice(NOUNS)
    return f"{adjective}-{noun}-{secrets.randbelow(100):02d}"


def issue_token(user_id, ip_address=None):
    """
    Create a passphrase for user_id and email it to that address.

    The plain-text passphrase exists only in the email; only its Argon2id hash
    is stored. Any passphrase the user already holds is invalidated, so each
    user has at most one live passphrase.

    Raises RateLimited once the user has requested OTP_ISSUE_LIMIT passphrases
    within OTP_ISSUE_WINDOW_SECONDS, and DeliveryFailed if the email can't be
    sent (the new passphrase is then burned).
    """
    now = timezone.now()
    window_start = now - timedelta(seconds=settings.OTP_ISSUE_WINDOW_SECONDS)
    recent = OTPToken.objects.filter(user_id=user_id, created_at__gte=window_start).count()
    if recent >= settings.OTP_ISSUE_LIMIT:
        _log(user_id, OTPAuditLog.Action.RATE_LIMITED, ip_address)
        raise RateLimited

    passphrase = generate_passphrase()
    passphrase_hash = _hasher.hash(passphrase)
    with transaction.atomic():
        OTPToken.objects.filter(user_id=user_id, used=False).update(used=True)
        token = OTPToken.objects.create(
            user_id=user_id,
            passphrase_hash=passphrase_hash,
            expires_at=now + timedelta(seconds=settings.OTP_TTL_SECONDS),
        )

    # Sent after the transaction commits, so no database locks are held while
    # waiting on the mail server.
    try:
        _send_passphrase(user_id, passphrase)
    except OSError as exc:  # covers smtplib errors and connection failures
        logger.exception("Couldn't send a passphrase email")
        OTPToken.objects.filter(pk=token.pk).update(used=True)
        _log(user_id, OTPAuditLog.Action.DELIVERY_FAILED, ip_address)
        raise DeliveryFailed from exc

    _log(user_id, OTPAuditLog.Action.ISSUED, ip_address)


def verify_token(user_id, passphrase, ip_address=None):
    """
    Return True if passphrase is user_id's live passphrase, and burn it so it
    can't be used again. Every kind of failure returns False the same way.
    """
    now = timezone.now()
    token = (
        OTPToken.objects.filter(user_id=user_id, used=False, expires_at__gt=now)
        .order_by("-created_at")
        .first()
    )
    if token is None or not _claim_attempt(token, now):
        _check(_DUMMY_HASH, passphrase)
        return _fail(user_id, ip_address)

    if not _check(token.passphrase_hash, passphrase):
        OTPToken.objects.filter(
            pk=token.pk, attempts__gte=settings.OTP_MAX_ATTEMPTS
        ).update(used=True)
        return _fail(user_id, ip_address)

    # Burn on use. The used=False guard means that if two requests submit the
    # correct passphrase at the same moment, only one of them succeeds.
    if not OTPToken.objects.filter(pk=token.pk, used=False).update(used=True):
        return _fail(user_id, ip_address)

    _log(user_id, OTPAuditLog.Action.VERIFIED, ip_address)
    return True


def _send_passphrase(user_id, passphrase):
    send_mail(
        subject="Your SwiftVerify passphrase",
        message=(
            f"Your one-time passphrase is:\n\n    {passphrase}\n\n"
            f"It works once and expires in {settings.OTP_TTL_SECONDS} seconds.\n\n"
            "If you didn't ask for this, you can ignore this email."
        ),
        from_email=None,  # DEFAULT_FROM_EMAIL
        recipient_list=[user_id],
    )


def _claim_attempt(token, now):
    """
    Count one attempt against the token before the passphrase is checked, so
    parallel guesses can't get past OTP_MAX_ATTEMPTS. Returns False if the
    token was used, expired or out of attempts in the meantime.
    """
    return bool(
        OTPToken.objects.filter(
            pk=token.pk,
            used=False,
            expires_at__gt=now,
            attempts__lt=settings.OTP_MAX_ATTEMPTS,
        ).update(attempts=F("attempts") + 1)
    )


def _check(passphrase_hash, passphrase):
    try:
        return _hasher.verify(passphrase_hash, passphrase)
    except (VerificationError, InvalidHashError):
        return False


def _fail(user_id, ip_address):
    _log(user_id, OTPAuditLog.Action.FAILED, ip_address)
    return False


def _log(user_id, action, ip_address):
    OTPAuditLog.objects.create(user_id=user_id, action=action, ip_address=ip_address)
