from rest_framework import serializers

from dojo.connectors.clients.registry import CLIENTS
from dojo.connectors.models import Connector, ConnectorRun


class ConnectorSerializer(serializers.ModelSerializer):

    """Credentials are write-only: they are encrypted on save and never returned."""

    credentials = serializers.DictField(child=serializers.CharField(), write_only=True, required=False)
    credentials_set = serializers.SerializerMethodField()

    class Meta:
        model = Connector
        fields = (
            "id", "label", "connector_type", "base_url", "config", "credentials", "credentials_set",
            "engagement", "test", "run_as", "environment", "minimum_severity", "enabled", "schedule_hours",
            "created", "last_run_at", "last_success_at", "last_status", "last_error",
        )
        read_only_fields = ("test", "created", "last_run_at", "last_success_at", "last_status", "last_error")

    def get_credentials_set(self, obj) -> bool:
        return bool(obj.credentials_encrypted)

    def get_fields(self):
        fields = super().get_fields()
        if self.instance is not None and not isinstance(self.instance, (list, tuple)) and hasattr(self.instance, "pk"):
            # Changing the vendor would orphan the Test the connector imports into.
            fields["connector_type"].read_only = True
        return fields

    def validate(self, attrs):
        attrs = super().validate(attrs)
        connector_type = attrs.get("connector_type") or (self.instance.connector_type if self.instance else None)
        credentials = attrs.get("credentials")
        if credentials is not None or self.instance is None:
            required = CLIENTS[connector_type].required_credentials
            missing = [name for name in required if not (credentials or {}).get(name)]
            if missing:
                raise serializers.ValidationError({"credentials": f"Required: {', '.join(missing)}"})
        return attrs

    def _apply(self, instance, credentials):
        if credentials is not None:
            instance.set_credentials(credentials)
            instance.save(update_fields=["credentials_encrypted"])
        return instance

    def create(self, validated_data):
        credentials = validated_data.pop("credentials", None)
        if validated_data.get("run_as") is None:
            validated_data["run_as"] = self.context["request"].user
        instance = super().create(validated_data)
        return self._apply(instance, credentials)

    def update(self, instance, validated_data):
        credentials = validated_data.pop("credentials", None)
        instance = super().update(instance, validated_data)
        return self._apply(instance, credentials)


class ConnectorRunSerializer(serializers.ModelSerializer):
    class Meta:
        model = ConnectorRun
        fields = "__all__"
