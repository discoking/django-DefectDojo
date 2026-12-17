"""Run a connector: fetch from the vendor, then import or reimport the result through the normal importers."""
from __future__ import annotations

import json
import logging
import math
import tempfile
import zlib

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
# Report progress (database row and log line) after every this many fetched records.
PROGRESS_EVERY = 500
# Records are imported in batches of about this many, so memory and the importer's per-call work stay bounded.
TARGET_BATCH_RECORDS = 5000
MAX_BATCHES = 512
# Each batch file stays in memory up to this size, then spills to disk.
BATCH_SPOOL_BYTES = 1024 * 1024


def build_client(connector: Connector):
    try:
        client_class = CLIENTS[connector.connector_type]
    except KeyError:
        msg = f"Unknown connector type '{connector.connector_type}'"
        raise ConnectorError(msg) from None
    # The minimum severity is also given to the client, so it can ask the vendor for just those findings.
    config = {**connector.config, "minimum_severity": connector.minimum_severity}
    return client_class(base_url=connector.base_url, credentials=connector.get_credentials(), config=config)


def test_connector(connector: Connector) -> str:
    return build_client(connector).test_connection()


def _claim(connector: Connector) -> bool:
    """Atomically mark the connector as running. False if another worker holds it."""
    now = timezone.now()
    not_running = Q(running_since__isnull=True) | Q(running_since__lt=now - STALE_RUN_AFTER)
    return bool(Connector.objects.filter(pk=connector.pk).filter(not_running).update(running_since=now))


def spool_records(client, on_progress=None) -> tuple[tempfile.SpooledTemporaryFile, int]:
    """
    Stream the vendor records to a temporary file, one JSON document per line, without holding them in memory.

    ``on_progress(count)`` is called every PROGRESS_EVERY records and once more with the final count.
    """
    spool = tempfile.SpooledTemporaryFile(max_size=SPOOL_MAX_BYTES)  # noqa: SIM115 -- closed by the caller
    count = 0
    for record in client.iter_records():
        spool.write(json.dumps(record).encode("utf-8") + b"\n")
        count += 1
        if on_progress and count % PROGRESS_EVERY == 0:
            on_progress(count)
    spool.seek(0)
    if on_progress and count % PROGRESS_EVERY != 0:
        on_progress(count)
    return spool, count


def split_into_batches(spool, batch_count: int, key_of) -> list[tempfile.SpooledTemporaryFile]:
    """
    Distribute the spooled records over ``batch_count`` files by a stable hash of ``key_of(record)``.

    The same key always gives the same batch, which is what lets each batch be reimported on its own.
    """
    spool.seek(0)
    if batch_count == 1:
        return [spool]
    batches = [tempfile.SpooledTemporaryFile(max_size=BATCH_SPOOL_BYTES) for _ in range(batch_count)]  # noqa: SIM115 -- closed by the caller
    for line in spool:
        if line.strip():
            batches[zlib.crc32(key_of(json.loads(line)).encode("utf-8")) % batch_count].write(line)
    for batch in batches:
        batch.seek(0)
    return batches


def _as_json_array(batch) -> bytes:
    batch.seek(0)
    return b"[" + b",".join(line.strip() for line in batch if line.strip()) + b"]"


def _batch_count_for(connector: Connector, record_count: int) -> int:
    """The connector's batch count, chosen from the first run's size and then never changed."""
    if not connector.batch_count:
        connector.batch_count = min(MAX_BATCHES, max(1, math.ceil(record_count / TARGET_BATCH_RECORDS)))
        Connector.objects.filter(pk=connector.pk).update(batch_count=connector.batch_count)
    return connector.batch_count


def _heartbeat(connector: Connector) -> None:
    Connector.objects.filter(pk=connector.pk).update(running_since=timezone.now())


def run_connector(connector_id: int, *, force: bool = False) -> ConnectorRun | None:
    """
    Execute one connector run. Returns the ConnectorRun, or None when skipped.

    Skipped when disabled (unless ``force``) or when another worker is already running it.

    The vendor records are fetched first, then imported in batches, each batch as its own import or
    reimport scoped by ``service``. A reimport closes every finding in its scope that is missing from
    the file, so scoping by a stable batch is what keeps one batch from closing another's findings.
    """
    # Imported here: dojo.tasks imports this package's tasks at load time, and the importers import dojo.tasks.
    from dojo.importers.services import import_scan, reimport_scan  # noqa: PLC0415

    connector = Connector.objects.select_related("engagement", "test", "run_as").get(pk=connector_id)
    if not connector.enabled and not force:
        return None
    if not _claim(connector):
        logger.info("Connector %s is already running, skipping", connector_id)
        return None

    # The claim only succeeds when no run has reported progress recently, so a run still marked
    # running belongs to a worker that died.
    ConnectorRun.objects.filter(connector=connector, status=ConnectorRun.STATUS_RUNNING).update(
        status=ConnectorRun.STATUS_FAILED, finished=timezone.now(), error="The worker stopped before this run finished (it was probably out of memory).",
    )
    run = ConnectorRun.objects.create(connector=connector)
    spool = None
    batches = []
    try:
        if connector.run_as is None:
            msg = "No user is set for this connector to import as"
            raise ConnectorError(msg)

        client = build_client(connector)

        def report_progress(fetched: int) -> None:
            # Straight to the database, so the run history page shows it while the run is still going.
            ConnectorRun.objects.filter(pk=run.pk).update(records_fetched=fetched)
            _heartbeat(connector)
            logger.info("Connector %s (%s): %d records fetched", connector.pk, connector.label, fetched)

        spool, count = spool_records(client, on_progress=report_progress)
        run.records_fetched = count
        batch_count = _batch_count_for(connector, count)
        run.batches_total = batch_count
        ConnectorRun.objects.filter(pk=run.pk).update(batches_total=batch_count)
        logger.info("Connector %s (%s): fetch finished with %d records, importing in %d batch(es)", connector.pk, connector.label, count, batch_count)
        batches = split_into_batches(spool, batch_count, client.record_key)

        scan_date = timezone.now()
        for index, batch in enumerate(batches):
            common = {
                "user": connector.run_as,
                "scan_file": SimpleUploadedFile("connector.json", _as_json_array(batch), content_type="application/json"),
                "scan_type": client.scan_type,
                "environment": connector.environment,
                # The environment is a name an administrator typed into the connector; create it if the
                # instance does not have it yet, rather than failing every run.
                "auto_create_context": True,
                "minimum_severity": connector.minimum_severity,
                "scan_date": scan_date,
                # With a single batch the findings carry no service, as for any ordinary import.
                "service": f"batch-{index:03d}" if batch_count > 1 else None,
            }
            if connector.test_id:
                result = reimport_scan(test=connector.test, close_old_findings=True, **common)
            else:
                result = import_scan(engagement=connector.engagement, close_old_findings=False, test_title=connector.label, **common)
                connector.test = result.test
                # Saved at once: if a later batch fails, the next run must reimport into this test.
                Connector.objects.filter(pk=connector.pk).update(test=result.test)
            batch.close()

            run.new += result.new
            run.closed += result.closed
            run.reactivated += result.reactivated
            run.untouched += result.untouched
            run.batches_done = index + 1
            ConnectorRun.objects.filter(pk=run.pk).update(
                batches_done=run.batches_done, new=run.new, closed=run.closed, reactivated=run.reactivated, untouched=run.untouched,
            )
            _heartbeat(connector)
            logger.info("Connector %s (%s): batch %d of %d imported", connector.pk, connector.label, index + 1, batch_count)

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
        for batch in batches:
            batch.close()
        _finish(run, connector)
    return run


def _record_failure(run: ConnectorRun, connector: Connector, message: str) -> None:
    run.status = ConnectorRun.STATUS_FAILED
    if run.batches_total > 1 and run.batches_done:
        message += f" ({run.batches_done} of {run.batches_total} batches had been imported; they are kept)"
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
