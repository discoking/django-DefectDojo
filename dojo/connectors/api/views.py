from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.viewsets import ReadOnlyModelViewSet

from dojo.api_v2.strict_filters import StrictDjangoFilterBackend
from dojo.api_v2.views import DojoModelViewSet
from dojo.authorization import api_permissions as permissions
from dojo.connectors.api.serializers import ConnectorRunSerializer, ConnectorSerializer
from dojo.connectors.clients.base import ConnectorError
from dojo.connectors.models import Connector, ConnectorRun
from dojo.connectors.services import test_connector
from dojo.connectors.tasks import run_connector_task


class ConnectorViewSet(DojoModelViewSet):

    """Manage connectors. Every action needs the matching configuration permission (superusers by default)."""

    serializer_class = ConnectorSerializer
    queryset = Connector.objects.none()
    filter_backends = (StrictDjangoFilterBackend,)
    filterset_fields = ["id", "label", "connector_type", "enabled", "engagement", "last_status"]
    permission_classes = (IsAuthenticated, permissions.UserHasConnectorPermission)

    def get_queryset(self):
        return Connector.objects.all().order_by("id")

    @extend_schema(request=None, responses={200: dict})
    @action(detail=True, methods=["post"])
    def test_connection(self, request, pk=None):
        """Check the stored credentials against the vendor without importing anything."""
        connector = self.get_object()
        try:
            return Response({"ok": True, "message": test_connector(connector)})
        except ConnectorError as exc:
            return Response({"ok": False, "message": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    @extend_schema(request=None, responses={202: dict})
    @action(detail=True, methods=["post"])
    def run(self, request, pk=None):
        """Queue an immediate run, ignoring the schedule."""
        connector = self.get_object()
        run_connector_task.delay(connector.pk, force=True)
        return Response({"queued": True}, status=status.HTTP_202_ACCEPTED)


class ConnectorRunViewSet(ReadOnlyModelViewSet):
    serializer_class = ConnectorRunSerializer
    queryset = ConnectorRun.objects.none()
    filter_backends = (StrictDjangoFilterBackend,)
    filterset_fields = ["id", "connector", "status"]
    permission_classes = (IsAuthenticated, permissions.UserHasConnectorPermission)

    def get_queryset(self):
        return ConnectorRun.objects.all().order_by("-started")
