import logging

from dojo.celery import app
from dojo.connectors.models import Connector
from dojo.connectors.services import run_connector

logger = logging.getLogger(__name__)


@app.task
def run_connector_task(connector_id: int, *, force: bool = False):
    run = run_connector(connector_id, force=force)
    return run.status if run else "skipped"


@app.task
def run_due_connectors():
    """Beat entry point: queue every connector whose schedule says it is due."""
    queued = 0
    for connector in Connector.objects.filter(enabled=True):
        if connector.is_due():
            run_connector_task.delay(connector.pk)
            queued += 1
    return queued
