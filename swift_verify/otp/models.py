from django.db import models


class OTPToken(models.Model):
    """A one-time passphrase issued to a user. Only its hash is stored."""

    user_id = models.EmailField()
    passphrase_hash = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used = models.BooleanField(default=False)
    attempts = models.PositiveSmallIntegerField(default=0)

    class Meta:
        indexes = [models.Index(fields=["user_id", "created_at"])]


class OTPAuditLog(models.Model):
    """One row per issue, verification, failure, rate-limit or delivery-failure event."""

    class Action(models.TextChoices):
        ISSUED = "issued"
        DELIVERY_FAILED = "delivery_failed"
        VERIFIED = "verified"
        FAILED = "failed"
        RATE_LIMITED = "rate_limited"

    user_id = models.EmailField()
    action = models.CharField(max_length=20, choices=Action.choices)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user_id} - {self.action} at {self.timestamp:%Y-%m-%d %H:%M:%S}"
