import json
from datetime import timedelta

from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from dojo.connectors.clients.registry import CONNECTOR_TYPE_CHOICES

SCHEDULE_CHOICES = ((6, _("Every 6 hours")), (12, _("Every 12 hours")), (24, _("Every 24 hours")))

# A run that has not finished after this long is assumed dead (worker killed) and may be claimed again.
STALE_RUN_AFTER = timedelta(hours=6)


class Connector(models.Model):

    """
    A scheduled pull from a vendor API into one Test.

    The first run imports into a new Test under ``engagement``; later runs reimport into that Test,
    so findings the vendor no longer reports are closed.
    """

    label = models.CharField(max_length=200, help_text=_("A name to recognise this connection by."))
    connector_type = models.CharField(max_length=30, choices=CONNECTOR_TYPE_CHOICES)
    base_url = models.URLField(max_length=2000, blank=True, default="", help_text=_("API URL. Leave empty for the vendor's default."))
    # Non-secret, vendor specific settings (e.g. Wiz auth URL, severity filter).
    config = models.JSONField(default=dict, blank=True)
    # Secrets, stored AES encrypted via dojo.utils.dojo_crypto_encrypt. Never returned by the API.
    credentials_encrypted = models.TextField(blank=True, default="", editable=False)

    engagement = models.ForeignKey("dojo.Engagement", on_delete=models.CASCADE, related_name="connectors")
    test = models.ForeignKey("dojo.Test", null=True, blank=True, on_delete=models.SET_NULL, related_name="+", editable=False)
    run_as = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL, related_name="+",
                               help_text=_("User the imports are attributed to."))
    environment = models.CharField(max_length=200, default="Production")
    minimum_severity = models.CharField(max_length=10, default="Info")

    enabled = models.BooleanField(default=True)
    schedule_hours = models.PositiveSmallIntegerField(choices=SCHEDULE_CHOICES, default=24)

    created = models.DateTimeField(auto_now_add=True)
    last_run_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_success_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_status = models.CharField(max_length=20, blank=True, default="", editable=False)
    last_error = models.TextField(blank=True, default="", editable=False)
    # Set when a run claims the connector and refreshed as the run makes progress, so a run that stops
    # reporting for STALE_RUN_AFTER is taken to be dead.
    running_since = models.DateTimeField(null=True, blank=True, editable=False)
    # How many batches the records are split into. Fixed on the first run (0 = not decided yet) because a
    # finding must land in the same batch on every run: each batch is imported as its own ``service`` scope.
    batch_count = models.PositiveSmallIntegerField(default=0, editable=False)

    class Meta:
        ordering = ["label"]
        constraints = [models.UniqueConstraint(fields=["connector_type", "label"], name="unique_connector_label_per_type")]

    def __str__(self):
        return f"{self.get_connector_type_display()}: {self.label}"

    def clean(self):
        from dojo.models import Finding  # noqa: PLC0415 -- avoid circular import at model load
        if self.minimum_severity not in Finding.SEVERITIES:
            raise ValidationError({"minimum_severity": _("Must be one of: %s") % ", ".join(Finding.SEVERITIES)})
        if not isinstance(self.config, dict):
            raise ValidationError({"config": _("Must be a JSON object.")})

    # -- credentials ---------------------------------------------------------------------------
    def set_credentials(self, credentials: dict[str, str]) -> None:
        from dojo.utils import dojo_crypto_encrypt  # noqa: PLC0415
        self.credentials_encrypted = dojo_crypto_encrypt(json.dumps(credentials)) if credentials else ""

    def get_credentials(self) -> dict[str, str]:
        from dojo.utils import prepare_for_view  # noqa: PLC0415
        if not self.credentials_encrypted:
            return {}
        decrypted = prepare_for_view(self.credentials_encrypted)
        if isinstance(decrypted, bytes):
            decrypted = decrypted.decode("utf-8")
        return json.loads(decrypted) if decrypted else {}

    # -- scheduling ----------------------------------------------------------------------------
    def is_due(self, now=None) -> bool:
        now = now or timezone.now()
        if not self.enabled:
            return False
        if self.running_since and now - self.running_since < STALE_RUN_AFTER:
            return False
        return self.last_run_at is None or now >= self.last_run_at + timedelta(hours=self.schedule_hours)


class ConnectorRun(models.Model):

    """One execution of a connector, kept for the Diagnostics view and troubleshooting."""

    STATUS_RUNNING = "running"
    STATUS_SUCCESS = "success"
    STATUS_FAILED = "failed"

    connector = models.ForeignKey(Connector, on_delete=models.CASCADE, related_name="runs")
    started = models.DateTimeField(default=timezone.now)
    finished = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=20, default=STATUS_RUNNING)
    records_fetched = models.PositiveIntegerField(default=0)
    batches_total = models.PositiveIntegerField(default=0)
    batches_done = models.PositiveIntegerField(default=0)
    new = models.PositiveIntegerField(default=0)
    closed = models.PositiveIntegerField(default=0)
    reactivated = models.PositiveIntegerField(default=0)
    untouched = models.PositiveIntegerField(default=0)
    error = models.TextField(blank=True, default="")

    class Meta:
        ordering = ["-started"]
        indexes = [models.Index(fields=["connector", "-started"])]
