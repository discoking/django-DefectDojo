from django.contrib import admin

from dojo.connectors.models import Connector, ConnectorRun


@admin.register(Connector)
class ConnectorAdmin(admin.ModelAdmin):

    """Credentials are write-only through the API; the encrypted blob is never shown here."""

    list_display = ("label", "connector_type", "enabled", "schedule_hours", "last_run_at", "last_status")
    exclude = ("credentials_encrypted",)


@admin.register(ConnectorRun)
class ConnectorRunAdmin(admin.ModelAdmin):
    list_display = ("connector", "started", "status", "new", "closed")
    readonly_fields = [f.name for f in ConnectorRun._meta.fields]
