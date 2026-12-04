import json
import re
from datetime import timedelta
from unittest import mock

from django.conf import settings
from django.core import mail
from django.test import SimpleTestCase, TestCase
from django.urls import reverse
from django.utils import timezone

from . import services
from .models import OTPAuditLog, OTPToken
from .views import GENERIC_FAILURE
from .wordlist import ADJECTIVES, NOUNS

USER = "evano@example.com"
OTHER_USER = "someone@example.com"
TTL = timedelta(seconds=settings.OTP_TTL_SECONDS)


def frozen(moment):
    """Make timezone.now() return `moment` inside the with-block."""
    return mock.patch("django.utils.timezone.now", return_value=moment)


def emailed_passphrase():
    """The passphrase in the most recent email (Django's test outbox)."""
    return re.search(r"[a-z]+-[a-z]+-\d{2}", mail.outbox[-1].body)[0]


def issue(user_id, ip_address=None):
    services.issue_token(user_id, ip_address)
    return emailed_passphrase()


class PassphraseTests(SimpleTestCase):
    def test_passphrases_are_adjective_noun_number(self):
        for _ in range(50):
            passphrase = services.generate_passphrase()
            match = re.fullmatch(r"([a-z]+)-([a-z]+)-(\d{2})", passphrase)
            self.assertIsNotNone(match, passphrase)
            self.assertIn(match[1], ADJECTIVES)
            self.assertIn(match[2], NOUNS)

    def test_wordlists_are_unique_lowercase_words(self):
        for words in (ADJECTIVES, NOUNS):
            self.assertEqual(len(words), 128)
            self.assertEqual(len(set(words)), len(words))
            self.assertTrue(all(w.isalpha() and w.islower() for w in words))


class IssueTokenTests(TestCase):
    def test_emails_the_passphrase_to_the_user(self):
        services.issue_token(USER)
        self.assertEqual(len(mail.outbox), 1)
        email = mail.outbox[0]
        self.assertEqual(email.to, [USER])
        self.assertEqual(email.from_email, settings.DEFAULT_FROM_EMAIL)
        self.assertEqual(email.subject, "Your SwiftVerify passphrase")
        self.assertIn(f"{settings.OTP_TTL_SECONDS} seconds", email.body)

    def test_returns_nothing_so_callers_cannot_leak_the_passphrase(self):
        self.assertIsNone(services.issue_token(USER))

    def test_failed_email_burns_the_new_passphrase(self):
        with mock.patch.object(services, "send_mail", side_effect=OSError("mail server down")):
            with self.assertLogs("otp.services", "ERROR"):
                with self.assertRaises(services.DeliveryFailed):
                    services.issue_token(USER, "203.0.113.7")
        self.assertTrue(OTPToken.objects.get().used)
        self.assertEqual(
            list(OTPAuditLog.objects.values_list("action", "ip_address")),
            [("delivery_failed", "203.0.113.7")],
        )

    def test_stores_only_an_argon2id_hash(self):
        passphrase = issue(USER)
        token = OTPToken.objects.get()
        self.assertTrue(token.passphrase_hash.startswith("$argon2id$"))
        self.assertNotIn(passphrase, token.passphrase_hash)

    def test_passphrase_expires_after_ttl(self):
        start = timezone.now()
        with frozen(start):
            issue(USER)
        self.assertEqual(OTPToken.objects.get().expires_at, start + TTL)

    def test_new_passphrase_invalidates_the_previous_one(self):
        first = issue(USER)
        second = issue(USER)
        self.assertFalse(services.verify_token(USER, first))
        self.assertTrue(services.verify_token(USER, second))
        # Using the newer passphrase must not bring the older one back.
        self.assertFalse(services.verify_token(USER, first))

    def test_rate_limits_requests_per_user(self):
        start = timezone.now()
        with frozen(start):
            for _ in range(settings.OTP_ISSUE_LIMIT):
                issue(USER)
            with self.assertRaises(services.RateLimited):
                issue(USER)
            self.assertEqual(len(mail.outbox), settings.OTP_ISSUE_LIMIT)  # no email sent
            issue(OTHER_USER)  # other users are unaffected

        window_over = start + timedelta(seconds=settings.OTP_ISSUE_WINDOW_SECONDS + 1)
        with frozen(window_over):
            issue(USER)

        self.assertEqual(
            OTPAuditLog.objects.filter(action=OTPAuditLog.Action.RATE_LIMITED).count(), 1
        )


class VerifyTokenTests(TestCase):
    def test_correct_passphrase_verifies(self):
        passphrase = issue(USER)
        self.assertTrue(services.verify_token(USER, passphrase))

    def test_passphrase_is_single_use(self):
        passphrase = issue(USER)
        self.assertTrue(services.verify_token(USER, passphrase))
        self.assertFalse(services.verify_token(USER, passphrase))

    def test_wrong_passphrase_fails(self):
        issue(USER)
        self.assertFalse(services.verify_token(USER, "wrong-guess-00"))

    def test_passphrase_works_until_it_expires(self):
        start = timezone.now()
        with frozen(start):
            passphrase = issue(USER)
        with frozen(start + TTL - timedelta(seconds=1)):
            self.assertTrue(services.verify_token(USER, passphrase))

    def test_expired_passphrase_fails(self):
        start = timezone.now()
        with frozen(start):
            passphrase = issue(USER)
        with frozen(start + TTL):
            self.assertFalse(services.verify_token(USER, passphrase))

    def test_passphrase_only_works_for_its_own_user(self):
        passphrase = issue(USER)
        issue(OTHER_USER)
        self.assertFalse(services.verify_token(OTHER_USER, passphrase))

    def test_unknown_user_fails(self):
        self.assertFalse(services.verify_token(USER, "violet-anchor-47"))

    def test_passphrase_is_burned_after_max_wrong_attempts(self):
        passphrase = issue(USER)
        for _ in range(settings.OTP_MAX_ATTEMPTS):
            self.assertFalse(services.verify_token(USER, "wrong-guess-00"))
        self.assertTrue(OTPToken.objects.get().used)
        self.assertFalse(services.verify_token(USER, passphrase))

    def test_correct_passphrase_still_works_after_fewer_wrong_attempts(self):
        passphrase = issue(USER)
        for _ in range(settings.OTP_MAX_ATTEMPTS - 1):
            services.verify_token(USER, "wrong-guess-00")
        self.assertTrue(services.verify_token(USER, passphrase))

    def test_parallel_guesses_cannot_exceed_the_attempt_limit(self):
        # Other requests have claimed every attempt but not finished yet.
        passphrase = issue(USER)
        OTPToken.objects.update(attempts=settings.OTP_MAX_ATTEMPTS)
        self.assertFalse(services.verify_token(USER, passphrase))

    def test_only_one_of_two_simultaneous_correct_submissions_succeeds(self):
        passphrase = issue(USER)

        def other_request_burns_it_first(passphrase_hash, candidate):
            OTPToken.objects.update(used=True)
            return True

        with mock.patch.object(services, "_check", side_effect=other_request_burns_it_first):
            self.assertFalse(services.verify_token(USER, passphrase))

    def test_every_event_is_audited(self):
        passphrase = issue(USER, "203.0.113.7")
        services.verify_token(USER, "wrong-guess-00", "203.0.113.7")
        services.verify_token(USER, passphrase, "203.0.113.7")
        events = list(OTPAuditLog.objects.order_by("id").values_list("action", "ip_address"))
        self.assertEqual(
            events,
            [
                ("issued", "203.0.113.7"),
                ("failed", "203.0.113.7"),
                ("verified", "203.0.113.7"),
            ],
        )


class ApiTests(TestCase):
    def post(self, name, body, **extra):
        if not isinstance(body, str):
            body = json.dumps(body)
        return self.client.post(
            reverse(f"otp:{name}"), data=body, content_type="application/json", **extra
        )

    def generate(self, user_id=USER):
        self.assertEqual(self.post("generate", {"user_id": user_id}).status_code, 200)
        return emailed_passphrase()

    def test_generate_emails_the_passphrase_instead_of_returning_it(self):
        response = self.post("generate", {"user_id": f" {USER.upper()} "})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {
                "ok": True,
                "message": "Passphrase sent. Check your email.",
                "expires_in_seconds": settings.OTP_TTL_SECONDS,
            },
        )
        self.assertEqual(mail.outbox[0].to, [USER])
        self.assertNotIn(emailed_passphrase().encode(), response.content)

    def test_generate_returns_503_when_email_fails(self):
        with mock.patch.object(services, "send_mail", side_effect=OSError("mail server down")):
            with self.assertLogs("otp.services", "ERROR"):
                response = self.post("generate", {"user_id": USER})
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.json()["ok"])

    def test_login_with_generated_passphrase(self):
        passphrase = self.generate()
        response = self.post("verify", {"user_id": USER, "passphrase": passphrase})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"ok": True, "message": "Login successful."})

    def test_verify_ignores_case_and_surrounding_spaces(self):
        passphrase = self.generate()
        response = self.post(
            "verify", {"user_id": f" {USER.upper()} ", "passphrase": f"  {passphrase.upper()} "}
        )
        self.assertEqual(response.status_code, 200)

    def test_every_failure_looks_the_same(self):
        start = timezone.now()
        with frozen(start):
            expired = self.generate(OTHER_USER)
        used = self.generate()
        self.post("verify", {"user_id": USER, "passphrase": used})

        attempts = {
            "already used": {"user_id": USER, "passphrase": used},
            "never issued": {"user_id": "nobody@example.com", "passphrase": used},
        }
        responses = {name: self.post("verify", body) for name, body in attempts.items()}
        with frozen(start + TTL):
            responses["expired"] = self.post(
                "verify", {"user_id": OTHER_USER, "passphrase": expired}
            )
        fresh = self.generate("third@example.com")
        responses["wrong"] = self.post(
            "verify", {"user_id": "third@example.com", "passphrase": fresh + "x"}
        )

        for name, response in responses.items():
            with self.subTest(name):
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.json(), {"ok": False, "message": GENERIC_FAILURE})

    def test_rejects_malformed_requests(self):
        cases = [
            ("generate", "not json"),
            ("generate", "[]"),
            ("generate", {}),
            ("generate", {"user_id": 5}),
            ("generate", {"user_id": "not-an-email"}),
            ("verify", {"user_id": USER}),
            ("verify", {"user_id": USER, "passphrase": "   "}),
            ("verify", {"user_id": USER, "passphrase": "x" * 65}),
        ]
        for name, body in cases:
            with self.subTest(endpoint=name, body=body):
                response = self.post(name, body)
                self.assertEqual(response.status_code, 400)
                self.assertFalse(response.json()["ok"])
        self.assertFalse(OTPToken.objects.exists())
        self.assertEqual(mail.outbox, [])

    def test_too_many_generate_requests_returns_429(self):
        for _ in range(settings.OTP_ISSUE_LIMIT):
            self.generate()
        response = self.post("generate", {"user_id": USER})
        self.assertEqual(response.status_code, 429)

    def test_only_post_is_allowed(self):
        for name in ("generate", "verify"):
            with self.subTest(name):
                self.assertEqual(self.client.get(reverse(f"otp:{name}")).status_code, 405)

    def test_records_client_ip(self):
        self.post("generate", {"user_id": USER}, REMOTE_ADDR="198.51.100.4")
        self.assertEqual(OTPAuditLog.objects.get().ip_address, "198.51.100.4")
