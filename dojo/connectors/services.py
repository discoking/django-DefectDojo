"""Run a connector: fetch from the vendor, then import or reimport the result through the normal importers."""
from __future__ import annotations

import json
import logging
import tempfile

from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from dojo.connectors.clients.base import ConnectorError
from dojo.connectors.clients.registry import CLIENTS
from dojo.connectors.models import STALE_RUN_AFTER, Connector, ConnectorRun

logger = logging.getLogger(__name__)

# Fetched records are spooled to disk past this size instead of held in memory.
SPOOL_MAX_BYTES = 32 * 1024 * 1024
MAX_ERROR_LENGTH = 2000


def build_client(connector: Connector):
    try:
        client_class = CLIENTS[connector.connector_type]
    except KeyError:
        msg = f"Unknown connector type '{connector.connector_type}'"
        raise ConnectorError(msg) from None
    return client_class(base_url=connector.base_url, credentials=connector.get_credentials(), config=connector.config)


def test_connector(connector: Connector) -> str:
    return build_client(connector).test_connection()


def _claim(connector: Connector) -> bool:
    """Atomically mark the connector as running. False if another worker holds it."""
    now = timezone.now()
    not_running = Q(running_since__isnull=True) | Q(running_since__lt=now - STALE_RUN_AFTER)
    return bool(Connector.objects.filter(pk=connector.pk).filter(not_running).update(running_since=now))


def _spool_records(client) -> tuple[tempfile.SpooledTemporaryFile, int]:
    """Stream the vendor records into a JSON array without holding them all in memory."""
    spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_MAX_BYTES)  # noqa: SIM115 -- closed by the caller
    count = 0
    spool.write(b"[")
    for record in client.iter_records():
        if count:
            spool.write(b",")
        spool.write(json.dumps(record).encode("utf-8"))
        count += 1
    spool.write(b"]")
    spool.seek(0)
    return spool, count


def run_connector(connector_id: int, *, force: bool = False) -> ConnectorRun | None:
    """
    Execute one connector run. Returns the ConnectorRun, or None when skipped.

    Skipped when disabled (unless ``force``) or when another worker is already running it.
    """
    # Imported here: dojo.tasks imports this package's tasks at load time, and the importers import dojo.tasks.
    from dojo.importers.services import import_scan, reimport_scan  # noqa: PLC0415

    connector = Connector.objects.select_related("engagement", "test", "run_as").get(pk=connector_id)
    if not connector.enabled and not force:
        return None
    if not _claim(connector):
        logger.info("Connector %s is already running, skipping", connector_id)
        return None

    run = ConnectorRun.objects.create(connector=connector)
    spool = None
    try:
        if connector.run_as is None:
            msg = "No user is set for this connector to import as"
            raise ConnectorError(msg)

        client = build_client(connector)
        spool, count = _spool_records(client)
        run.records_fetched = count

        scan_file = SimpleUploadedFile("connector.json", spool.read(), content_type="application/json")
        common = {
            "user": connector.run_as,
            "scan_file": scan_file,
            "scan_type": client.scan_type,
            "environment": connector.environment,
            # The environment is a name an administrator typed into the connector; create it if the
            # instance does not have it yet, rather than failing every run.
            "auto_create_context": True,
            "minimum_severity": connector.minimum_severity,
            "scan_date": timezone.now(),
        }
        if connector.test_id:
            result = reimport_scan(test=connector.test, close_old_findings=True, **common)
        else:
            result = import_scan(engagement=connector.engagement, close_old_findings=False, test_title=connector.label, **common)
            connector.test = result.test

        run.new, run.closed, run.reactivated, run.untouched = result.new, result.closed, result.reactivated, result.untouched
        run.status = ConnectorRun.STATUS_SUCCESS
        connector.last_success_at = timezone.now()
        connector.last_error = ""
    except ConnectorError as exc:
        _record_failure(run, connector, str(exc))
    except Exception:
        # Importer or database failures: log the traceback, show a generic message (no secrets in it).
        logger.exception("Connector %s failed", connector_id)
        _record_failure(run, connector, "Unexpected error during import, see the server log")
    finally:
        if spool is not None:
            spool.close()
        _finish(run, connector)
    return run


def _record_failure(run: ConnectorRun, connector: Connector, message: str) -> None:
    run.status = ConnectorRun.STATUS_FAILED
    run.error = message[:MAX_ERROR_LENGTH]
    connector.last_error = run.error


def _finish(run: ConnectorRun, connector: Connector) -> None:
    now = timezone.now()
    run.finished = now
    with transaction.atomic():
        run.save()
        Connector.objects.filter(pk=connector.pk).update(
            test=connector.test,
            last_run_at=now,
            last_status=run.status,
            last_error=connector.last_error,
            last_success_at=connector.last_success_at,
            running_since=None,
        )
