from dojo.connectors.clients.base import BaseConnectorClient
from dojo.connectors.clients.tenable_io import TenableIOClient
from dojo.connectors.clients.wiz import WizClient

# connector_type -> client class. Add new vendors here.
CLIENTS: dict[str, type[BaseConnectorClient]] = {
    "wiz": WizClient,
    "tenable_io": TenableIOClient,
}

CONNECTOR_TYPE_CHOICES = (
    ("wiz", "Wiz"),
    ("tenable_io", "Tenable.io"),
)
