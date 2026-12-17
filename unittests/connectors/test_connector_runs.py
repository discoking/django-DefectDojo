from datetime import timedelta
from unittest.mock import patch

from django.utils import timezone

from dojo.connectors.clients.base import BaseConnectorClient, ConnectorError
from dojo.connectors.models import Connector, ConnectorRun
from dojo.connectors.services import run_connector, split_into_batches, spool_records
from dojo.connectors.tasks import run_due_connectors
from dojo.models import Dojo_User, Engagement, Finding
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


def tenable_record(plugin_id, name="Plugin", host="h1.example.com", severity="high"):
    return {
        "asset": {"fqdn": host}, "plugin": {"id": plugin_id, "name": name},
        "port": {"port": 443, "protocol": "TCP"}, "severity": severity, "state": "OPEN",
    }


class FakeClient(BaseConnectorClient):

    """Replays whatever ``FakeClient.records`` holds; raises ``FakeClient.error`` when set."""

    scan_type = "Tenable.io API Scan"
    records: list = []
    error: Exception | None = None

    def __init__(self, **kwargs):
        pass

    def test_connection(self):
        return "ok"

    def iter_records(self):
        yield from self.records
        if self.error:
            raise self.error


@versioned_fixtures
class TestConnectorRuns(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        FakeClient.records, FakeClient.error = [], None
        self.user = Dojo_User.objects.get(username="admin")
        self.connector = Connector(
            label="prod", connector_type="tenable_io", engagement=Engagement.objects.first(), run_as=self.user,
        )
        self.connector.set_credentials({"access_key": "a", "secret_key": "b"})
        self.connector.save()
        patcher = patch("dojo.connectors.services.build_client", side_effect=lambda _connector: FakeClient())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_credentials_are_encrypted_at_rest_and_round_trip(self):
        self.connector.refresh_from_db()
        self.assertNotIn("secret_key", self.connector.credentials_encrypted)
        self.assertNotIn('"b"', self.connector.credentials_encrypted)
        self.assertEqual({"access_key": "a", "secret_key": "b"}, self.connector.get_credentials())

    def test_first_run_imports_then_reimport_closes_what_disappeared(self):
        FakeClient.records = [tenable_record(1), tenable_record(2)]
        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_SUCCESS, run.status)
        self.assertEqual((2, 2), (run.records_fetched, run.new))
        self.connector.refresh_from_db()
        self.assertIsNotNone(self.connector.test)
        self.assertEqual("success", self.connector.last_status)
        self.assertIsNone(self.connector.running_since)
        self.assertEqual(2, Finding.objects.filter(test=self.connector.test, active=True).count())

        FakeClient.records = [tenable_record(1)]
        test_id = self.connector.test_id
        run = run_connector(self.connector.pk)
        self.assertEqual((0, 1), (run.new, run.closed))
        self.connector.refresh_from_db()
        self.assertEqual(test_id, self.connector.test_id, "the second run reuses the same Test")
        self.assertEqual(1, Finding.objects.filter(test_id=test_id, active=True).count())
        self.assertEqual(1, Finding.objects.filter(test_id=test_id, is_mitigated=True).count())

    def test_vendor_failure_is_recorded_and_the_connector_is_released(self):
        FakeClient.error = ConnectorError("Tenable.io export ended with status ERROR")
        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_FAILED, run.status)
        self.connector.refresh_from_db()
        self.assertEqual("failed", self.connector.last_status)
        self.assertIn("status ERROR", self.connector.last_error)
        self.assertIsNone(self.connector.running_since)
        self.assertIsNone(self.connector.test, "a failed first run creates no Test")

    def test_unexpected_failure_hides_internal_details(self):
        FakeClient.error = RuntimeError("password=hunter2")
        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_FAILED, run.status)
        self.assertNotIn("hunter2", run.error)

    def test_failed_run_keeps_previous_findings_open(self):
        FakeClient.records = [tenable_record(1)]
        run_connector(self.connector.pk)
        FakeClient.records, FakeClient.error = [], ConnectorError("boom")
        run_connector(self.connector.pk)
        self.connector.refresh_from_db()
        self.assertEqual(1, Finding.objects.filter(test=self.connector.test, active=True).count(), "an outage must not close findings")

    def test_connector_already_running_is_skipped(self):
        Connector.objects.filter(pk=self.connector.pk).update(running_since=timezone.now())
        self.assertIsNone(run_connector(self.connector.pk))
        self.assertEqual(0, ConnectorRun.objects.count())

    def test_stale_claim_is_taken_over(self):
        Connector.objects.filter(pk=self.connector.pk).update(running_since=timezone.now() - timedelta(hours=7))
        FakeClient.records = [tenable_record(1)]
        self.assertEqual(ConnectorRun.STATUS_SUCCESS, run_connector(self.connector.pk).status)

    def test_disabled_is_skipped_unless_forced(self):
        Connector.objects.filter(pk=self.connector.pk).update(enabled=False)
        self.assertIsNone(run_connector(self.connector.pk))
        FakeClient.records = [tenable_record(1)]
        self.assertIsNotNone(run_connector(self.connector.pk, force=True))

    def test_no_run_as_user_fails_cleanly(self):
        Connector.objects.filter(pk=self.connector.pk).update(run_as=None)
        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_FAILED, run.status)
        self.assertIn("No user", run.error)

    def test_is_due(self):
        now = timezone.now()
        self.assertTrue(self.connector.is_due(now), "never run")
        self.connector.last_run_at = now - timedelta(hours=23)
        self.assertFalse(self.connector.is_due(now))
        self.connector.last_run_at = now - timedelta(hours=25)
        self.assertTrue(self.connector.is_due(now))
        self.connector.enabled = False
        self.assertFalse(self.connector.is_due(now))

    def test_beat_queues_only_due_connectors(self):
        not_due = Connector.objects.create(
            label="recent", connector_type="wiz", engagement=self.connector.engagement, run_as=self.user,
            last_run_at=timezone.now(),
        )
        with patch("dojo.connectors.tasks.run_connector_task.delay") as delay:
            self.assertEqual(1, run_due_connectors())
        delay.assert_called_once_with(self.connector.pk)
        self.assertNotEqual(not_due.pk, self.connector.pk)

    def test_tasks_accept_the_arguments_the_project_task_base_adds(self):
        """DojoAsyncTask.apply_async injects async_user_id; a task whose signature rejects it raises TypeError."""
        from dojo.connectors.tasks import run_connector_task  # noqa: PLC0415
        run_connector_task.apply_async(args=[self.connector.pk], kwargs={"force": True})
        run_due_connectors.apply_async()
        # and the injected argument is stripped again before the task body runs
        with patch("dojo.connectors.tasks.run_connector") as run:
            run.return_value = None
            self.assertEqual("skipped", run_connector_task(self.connector.pk, force=True, async_user_id=self.user.pk))
        run.assert_called_once_with(self.connector.pk, force=True)

    def test_progress_is_reported_while_fetching(self):
        reported = []
        with patch("dojo.connectors.services.PROGRESS_EVERY", 2):
            FakeClient.records = [tenable_record(i) for i in range(5)]
            spool, count = spool_records(FakeClient(), on_progress=reported.append)
            spool.close()
        self.assertEqual(5, count)
        self.assertEqual([2, 4, 5], reported, "every PROGRESS_EVERY records, then the final count")

    def test_no_extra_final_report_when_count_is_a_multiple(self):
        reported = []
        with patch("dojo.connectors.services.PROGRESS_EVERY", 2):
            FakeClient.records = [tenable_record(i) for i in range(4)]
            spool, _ = spool_records(FakeClient(), on_progress=reported.append)
            spool.close()
        self.assertEqual([2, 4], reported)

    def test_run_row_shows_the_fetched_count_while_the_import_is_still_running(self):
        FakeClient.records = [tenable_record(i) for i in range(5)]
        seen = {}

        def spy_import(**kwargs):
            seen["records_fetched"] = ConnectorRun.objects.get().records_fetched
            seen["status"] = ConnectorRun.objects.get().status
            msg = "stop here"
            raise ConnectorError(msg)

        with patch("dojo.importers.services.import_scan", side_effect=spy_import):
            run_connector(self.connector.pk)
        self.assertEqual((5, "running"), (seen["records_fetched"], seen["status"]))


@versioned_fixtures
class TestBatchedRuns(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        FakeClient.records, FakeClient.error = [], None
        self.user = Dojo_User.objects.get(username="admin")
        self.connector = Connector(label="big", connector_type="tenable_io", engagement=Engagement.objects.first(), run_as=self.user)
        self.connector.set_credentials({"access_key": "a", "secret_key": "b"})
        self.connector.save()
        for target in (patch("dojo.connectors.services.build_client", side_effect=lambda _connector: FakeClient()),
                       patch("dojo.connectors.services.TARGET_BATCH_RECORDS", 2)):
            target.start()
            self.addCleanup(target.stop)

    def active(self):
        return Finding.objects.filter(test=self.connector.test, active=True)

    def test_batch_count_follows_the_first_runs_size_and_is_then_fixed(self):
        FakeClient.records = [tenable_record(i) for i in range(5)]
        run = run_connector(self.connector.pk)
        self.assertEqual((3, 3), (run.batches_total, run.batches_done))
        self.connector.refresh_from_db()
        self.assertEqual(3, self.connector.batch_count)
        FakeClient.records = [tenable_record(i) for i in range(20)]
        self.assertEqual(3, run_connector(self.connector.pk).batches_total, "a later, bigger run keeps the batches: findings must stay where they are")

    def test_every_record_is_imported_once_across_batches(self):
        FakeClient.records = [tenable_record(i) for i in range(7)]
        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_SUCCESS, run.status, run.error)
        self.assertEqual(7, run.new)
        self.connector.refresh_from_db()
        self.assertEqual(7, self.active().count())
        services = set(self.active().values_list("service", flat=True))
        self.assertTrue(all(service.startswith("batch-") for service in services), services)
        self.assertEqual(1, type(self.connector).objects.count(), "all batches share the one test")

    def test_a_reimport_closes_only_what_disappeared_not_other_batches(self):
        FakeClient.records = [tenable_record(i) for i in range(7)]
        run_connector(self.connector.pk)
        self.connector.refresh_from_db()
        test_id = self.connector.test_id
        FakeClient.records = [tenable_record(i) for i in range(7) if i != 3]
        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_SUCCESS, run.status, run.error)
        self.assertEqual((0, 1, 6), (run.new, run.closed, run.untouched))
        self.connector.refresh_from_db()
        self.assertEqual(test_id, self.connector.test_id)
        self.assertEqual(6, self.active().count())

    def test_a_batch_that_became_empty_still_closes_its_findings(self):
        FakeClient.records = [tenable_record(i) for i in range(7)]
        run_connector(self.connector.pk)
        FakeClient.records = []
        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_SUCCESS, run.status, run.error)
        self.assertEqual(7, run.closed)
        self.connector.refresh_from_db()
        self.assertEqual(0, self.active().count())

    def test_a_failure_part_way_keeps_the_batches_already_imported_and_the_next_run_finishes(self):
        from dojo.importers.services import reimport_scan as real_reimport  # noqa: PLC0415
        FakeClient.records = [tenable_record(i) for i in range(5)]
        calls = []

        def fail_on_second(**kwargs):
            calls.append(1)
            if len(calls) == 1:
                msg = "boom"
                raise RuntimeError(msg)
            return real_reimport(**kwargs)

        with patch("dojo.importers.services.reimport_scan", side_effect=fail_on_second):
            run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_FAILED, run.status)
        self.assertEqual((1, 3), (run.batches_done, run.batches_total))
        self.assertIn("1 of 3 batches had been imported", run.error)
        self.connector.refresh_from_db()
        self.assertIsNotNone(self.connector.test_id, "the first batch created the test, so the next run reimports into it")
        self.assertIsNone(self.connector.running_since)

        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_SUCCESS, run.status, run.error)
        self.connector.refresh_from_db()
        self.assertEqual(5, self.active().count())

    def test_a_run_left_running_by_a_dead_worker_is_marked_failed_when_the_claim_goes_stale(self):
        stale = ConnectorRun.objects.create(connector=self.connector)
        Connector.objects.filter(pk=self.connector.pk).update(running_since=timezone.now() - timedelta(hours=7))
        FakeClient.records = [tenable_record(1)]
        run = run_connector(self.connector.pk)
        self.assertEqual(ConnectorRun.STATUS_SUCCESS, run.status)
        stale.refresh_from_db()
        self.assertEqual(ConnectorRun.STATUS_FAILED, stale.status)
        self.assertIn("worker stopped", stale.error)
        self.assertIsNotNone(stale.finished)

    def test_a_run_that_is_still_alive_is_not_taken_over(self):
        alive = ConnectorRun.objects.create(connector=self.connector)
        Connector.objects.filter(pk=self.connector.pk).update(running_since=timezone.now() - timedelta(hours=1))
        self.assertIsNone(run_connector(self.connector.pk))
        alive.refresh_from_db()
        self.assertEqual(ConnectorRun.STATUS_RUNNING, alive.status)

    def test_the_same_key_always_goes_to_the_same_batch_and_nothing_is_lost(self):
        import io  # noqa: PLC0415
        import json  # noqa: PLC0415
        lines = b"".join(json.dumps({"id": i}).encode() + b"\n" for i in range(200))
        key = lambda record: str(record["id"])  # noqa: E731
        first = split_into_batches(io.BytesIO(lines), 7, key)
        second = split_into_batches(io.BytesIO(lines), 7, key)
        self.assertEqual([b.read() for b in first], [b.read() for b in second])
        sizes = []
        for batch in first:
            batch.seek(0)
            sizes.append([json.loads(line)["id"] for line in batch])
        self.assertEqual(list(range(200)), sorted(i for ids in sizes for i in ids), "nothing lost or duplicated")
        self.assertGreater(min(len(ids) for ids in sizes), 0, "200 keys spread over 7 batches")
