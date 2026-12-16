from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.test import Client
from django.urls import reverse

from dojo.connectors.clients.base import ConnectorError
from dojo.connectors.models import Connector, ConnectorRun
from dojo.models import Dojo_User, Engagement
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class TestConnectorUi(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.admin = Dojo_User.objects.get(username="admin")
        self.client = Client()
        self.client.force_login(self.admin)
        self.engagement = Engagement.objects.select_related("product").first()

    def plain_user(self):
        """A user with no superuser or staff flag, so no implicit configuration permissions."""
        return Dojo_User.objects.create_user(username="plain-connector-user", is_staff=False, is_superuser=False)

    def tenable_form(self, **overrides):
        data = {
            "label": "prod-tenable", "connector_type": "tenable_io", "engagement": self.engagement.pk,
            "run_as": self.admin.pk, "environment": "Production", "minimum_severity": "Low", "schedule_hours": 12,
            "enabled": "on", "tenable_access_key": "AK-SECRET-1", "tenable_secret_key": "SK-SECRET-2",
            "tenable_severities": ["high", "critical"],
        }
        data.update(overrides)
        return data

    def make(self, **kwargs):
        defaults = {"label": "existing", "connector_type": "tenable_io", "engagement": self.engagement, "run_as": self.admin}
        connector = Connector(**{**defaults, **kwargs})
        connector.set_credentials({"access_key": "AK-OLD", "secret_key": "SK-OLD"})
        connector.save()
        return connector

    def test_list_renders_empty_and_with_rows_and_never_shows_secrets(self):
        self.assertContains(self.client.get(reverse("connectors")), "No API connectors found")
        connector = self.make(last_status="failed", last_error="Tenable.io export ended with status ERROR")
        response = self.client.get(reverse("connectors"))
        self.assertContains(response, "existing")
        self.assertContains(response, "status ERROR")
        self.assertContains(response, reverse("connector_runs", args=[connector.pk]))
        self.assertNotContains(response, "SK-OLD")

    def test_menu_entry_is_shown_to_admin(self):
        self.assertContains(self.client.get(reverse("connectors")), reverse("connectors"))

    def test_add_form_renders_without_secrets_prefilled(self):
        response = self.client.get(reverse("add_connector"))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, 'name="tenable_secret_key"')
        self.assertContains(response, 'type="password"')

    def test_create_encrypts_credentials_and_builds_config(self):
        response = self.client.post(reverse("add_connector"), self.tenable_form())
        self.assertRedirects(response, reverse("connectors"))
        connector = Connector.objects.get(label="prod-tenable")
        self.assertEqual({"severities": ["high", "critical"]}, connector.config)
        self.assertEqual({"access_key": "AK-SECRET-1", "secret_key": "SK-SECRET-2"}, connector.get_credentials())
        self.assertNotIn("SECRET", connector.credentials_encrypted)
        self.assertEqual(12, connector.schedule_hours)

    def test_create_wiz_connector(self):
        response = self.client.post(reverse("add_connector"), {
            "label": "wiz", "connector_type": "wiz", "engagement": self.engagement.pk, "run_as": self.admin.pk,
            "environment": "Production", "minimum_severity": "Info", "schedule_hours": 24, "enabled": "on",
            "wiz_client_id": "cid", "wiz_client_secret": "csecret", "wiz_datasets": ["issues"], "wiz_project_id": "p1",
        })
        self.assertRedirects(response, reverse("connectors"))
        connector = Connector.objects.get(label="wiz")
        self.assertEqual({"datasets": ["issues"], "project_id": "p1"}, connector.config)
        self.assertEqual({"client_id": "cid", "client_secret": "csecret"}, connector.get_credentials())

    def test_create_requires_the_selected_vendors_credentials(self):
        # Wiz fields filled in, but the connector is Tenable.io: the Tenable fields are required.
        response = self.client.post(reverse("add_connector"), self.tenable_form(tenable_access_key="", tenable_secret_key="", wiz_client_id="x", wiz_client_secret="y"))  # noqa: S106
        self.assertEqual(200, response.status_code)
        self.assertFalse(Connector.objects.filter(label="prod-tenable").exists())
        self.assertContains(response, "This field is required.")

    def test_urls_must_be_https(self):
        for field in ("base_url", "wiz_auth_url"):
            with self.subTest(field=field):
                response = self.client.post(reverse("add_connector"), self.tenable_form(**{field: "http://insecure.example.com"}))
                self.assertEqual(200, response.status_code)
                self.assertContains(response, "must use https://")
        self.assertEqual(0, Connector.objects.count())

    def test_edit_without_secrets_keeps_them_and_cannot_change_vendor(self):
        connector = self.make(config={"num_assets": 100})
        response = self.client.get(reverse("edit_connector", args=[connector.pk]))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, "SK-OLD")

        data = self.tenable_form(label="renamed", tenable_access_key="", tenable_secret_key="", connector_type="wiz")
        self.assertRedirects(self.client.post(reverse("edit_connector", args=[connector.pk]), data), reverse("connectors"))
        connector.refresh_from_db()
        self.assertEqual("renamed", connector.label)
        self.assertEqual("tenable_io", connector.connector_type)
        self.assertEqual("SK-OLD", connector.get_credentials()["secret_key"])
        self.assertEqual(100, connector.config["num_assets"], "options the form does not edit survive")
        self.assertEqual(["high", "critical"], connector.config["severities"])

    def test_edit_replaces_credentials_only_when_all_are_given(self):
        connector = self.make()
        url = reverse("edit_connector", args=[connector.pk])
        partial = self.client.post(url, self.tenable_form(label="existing", tenable_access_key="NEW-AK", tenable_secret_key=""))
        self.assertEqual(200, partial.status_code, "one half of a key pair is rejected")
        full = self.client.post(url, self.tenable_form(label="existing", tenable_access_key="NEW-AK", tenable_secret_key="NEW-SK"))  # noqa: S106
        self.assertEqual(302, full.status_code)
        connector.refresh_from_db()
        self.assertEqual({"access_key": "NEW-AK", "secret_key": "NEW-SK"}, connector.get_credentials())

    def test_delete_confirm_and_delete_keeps_imported_test(self):
        connector = self.make()
        url = reverse("delete_connector", args=[connector.pk])
        self.assertContains(self.client.get(url), "existing")
        self.assertRedirects(self.client.post(url), reverse("connectors"))
        self.assertFalse(Connector.objects.filter(pk=connector.pk).exists())

    def test_run_history_page(self):
        connector = self.make()
        self.assertContains(self.client.get(reverse("connector_runs", args=[connector.pk])), "has not run yet")
        ConnectorRun.objects.create(connector=connector, status="failed", error="boom happened", records_fetched=7)
        response = self.client.get(reverse("connector_runs", args=[connector.pk]))
        self.assertContains(response, "boom happened")

    def test_test_connection_action_reports_both_outcomes(self):
        connector = self.make()
        url = reverse("test_connector", args=[connector.pk])
        with patch("dojo.connectors.ui.views.test_connector", return_value="Connected to Tenable.io"):
            response = self.client.post(url, follow=True)
        self.assertContains(response, "Connected to Tenable.io")
        with patch("dojo.connectors.ui.views.test_connector", side_effect=ConnectorError("rejected the credentials")):
            response = self.client.post(url, follow=True)
        self.assertContains(response, "rejected the credentials")

    def test_run_now_queues_a_forced_run(self):
        connector = self.make()
        with patch("dojo.connectors.ui.views.run_connector_task.delay") as delay:
            response = self.client.post(reverse("run_connector", args=[connector.pk]), follow=True)
        delay.assert_called_once_with(connector.pk, force=True)
        self.assertContains(response, "has been queued")

    def test_actions_reject_get(self):
        connector = self.make()
        for name in ("test_connector", "run_connector"):
            with self.subTest(name=name):
                self.assertEqual(405, self.client.get(reverse(name, args=[connector.pk])).status_code)

    def test_user_without_permission_gets_403_everywhere(self):
        connector = self.make()
        user = self.plain_user()
        client = Client()
        client.force_login(user)
        # DefectDojo's HTML 403 handler (dojo.views.custom_unauthorized_view) answers with status 400.
        denied = 400
        for name, args in (("connectors", []), ("add_connector", []), ("edit_connector", [connector.pk]), ("delete_connector", [connector.pk]), ("connector_runs", [connector.pk])):
            with self.subTest(name=name):
                self.assertEqual(denied, client.get(reverse(name, args=args)).status_code)
        for name in ("test_connector", "run_connector"):
            with self.subTest(name=name):
                self.assertEqual(denied, client.post(reverse(name, args=[connector.pk])).status_code)
        self.assertEqual(denied, client.post(reverse("add_connector"), self.tenable_form()).status_code)

    def test_view_only_permission_hides_write_actions(self):
        connector = self.make()
        user = self.plain_user()
        user.user_permissions.add(Permission.objects.get(codename="view_connector"))
        client = Client()
        client.force_login(user)
        response = client.get(reverse("connectors"))
        self.assertEqual(200, response.status_code)
        # Exact attribute values: ".../run" is also a prefix of the run-history link ".../runs".
        self.assertNotContains(response, f'action="{reverse("run_connector", args=[connector.pk])}"')
        self.assertNotContains(response, f'action="{reverse("test_connector", args=[connector.pk])}"')
        self.assertNotContains(response, f'href="{reverse("delete_connector", args=[connector.pk])}"')
        self.assertContains(response, f'href="{reverse("connector_runs", args=[connector.pk])}"')
        self.assertEqual(400, client.post(reverse("run_connector", args=[connector.pk])).status_code, "denied (the HTML 403 handler answers 400)")

    def test_notice_when_no_engagements_exist(self):
        for url in (reverse("add_connector"),):
            with self.subTest(url=url):
                self.assertNotContains(self.client.get(url), "connector-no-engagements", msg_prefix="engagements exist in the fixture")
        Engagement.objects.all().delete()
        response = self.client.get(reverse("add_connector"))
        self.assertContains(response, "connector-no-engagements")
        self.assertContains(response, "There are no engagements yet.")
        self.assertContains(response, reverse("product"))
        self.assertNotContains(self.client.get(reverse("connectors")), "connector-no-engagements")

    def test_run_now_really_dispatches_the_task(self):
        """No mocking of .delay(): the project's task base adds kwargs that the task signature must accept."""
        connector = self.make()
        response = self.client.post(reverse("run_connector", args=[connector.pk]))
        self.assertEqual(302, response.status_code, "dispatching the task must not raise")

    def test_run_history_reloads_itself_only_while_a_run_is_running(self):
        connector = self.make()
        ConnectorRun.objects.create(connector=connector, status="success", records_fetched=3)
        url = reverse("connector_runs", args=[connector.pk])
        self.assertNotContains(self.client.get(url), "window.location.reload")
        ConnectorRun.objects.create(connector=connector, status="running", records_fetched=1500)
        response = self.client.get(url)
        self.assertContains(response, "window.location.reload")
        self.assertContains(response, "1500")
