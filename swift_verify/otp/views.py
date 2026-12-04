"""HTTP layer: parse the JSON request, call the service, shape the response."""
import json

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.http import JsonResponse
from django.views import View

from . import services

# Same message whether the passphrase was wrong, expired, already used or
# never issued, so a caller can't tell which condition failed.
GENERIC_FAILURE = "Invalid or expired passphrase."
MAX_PASSPHRASE_LENGTH = 64


class InvalidRequest(Exception):
    pass


class GenerateTokenView(View):
    def post(self, request):
        try:
            user_id = _user_id(_read_json(request))
        except InvalidRequest as exc:
            return _error(str(exc), 400)

        try:
            services.issue_token(user_id, _client_ip(request))
        except services.RateLimited:
            return _error("Too many requests. Try again later.", 429)
        except services.DeliveryFailed:
            return _error("Couldn't send the passphrase. Try again later.", 503)

        return JsonResponse(
            {
                "ok": True,
                "message": "Passphrase sent. Check your email.",
                "expires_in_seconds": settings.OTP_TTL_SECONDS,
            }
        )


class VerifyTokenView(View):
    def post(self, request):
        try:
            data = _read_json(request)
            user_id = _user_id(data)
            passphrase = _passphrase(data)
        except InvalidRequest as exc:
            return _error(str(exc), 400)

        if services.verify_token(user_id, passphrase, _client_ip(request)):
            return JsonResponse({"ok": True, "message": "Login successful."})
        return _error(GENERIC_FAILURE, 401)


def _read_json(request):
    try:
        data = json.loads(request.body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise InvalidRequest("Request body must be JSON.")
    if not isinstance(data, dict):
        raise InvalidRequest("Request body must be a JSON object.")
    return data


def _user_id(data):
    user_id = data.get("user_id")
    if not isinstance(user_id, str) or not user_id.strip():
        raise InvalidRequest("user_id is required.")
    user_id = user_id.strip().lower()
    try:
        validate_email(user_id)
    except ValidationError:
        raise InvalidRequest("user_id must be an email address.")
    return user_id


def _passphrase(data):
    passphrase = data.get("passphrase")
    if not isinstance(passphrase, str) or not passphrase.strip():
        raise InvalidRequest("passphrase is required.")
    if len(passphrase) > MAX_PASSPHRASE_LENGTH:
        raise InvalidRequest("passphrase is too long.")
    return passphrase.strip().lower()


def _client_ip(request):
    # REMOTE_ADDR only. Behind a reverse proxy, configure it to set this
    # rather than trusting X-Forwarded-For from clients.
    return request.META.get("REMOTE_ADDR")


def _error(message, status):
    return JsonResponse({"ok": False, "message": message}, status=status)
