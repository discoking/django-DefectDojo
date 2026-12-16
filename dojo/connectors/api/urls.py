from dojo.connectors.api.views import ConnectorRunViewSet, ConnectorViewSet


def add_connector_urls(router):
    router.register(r"connectors", ConnectorViewSet, basename="connector")
    router.register(r"connector_runs", ConnectorRunViewSet, basename="connector_run")
    return router
