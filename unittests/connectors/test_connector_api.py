from unittest.mock import patch

from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.connectors.clients.base import ConnectorError
from dojo.connectors.models import Connector
from dojo.models import Dojo_User, Engagement
from unittests.dojo_test_case import DojoAPITestCase, versioned_fixtures


@versioned_fixtures
class TestConnectorApi(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.login_as_admin()
        self.engagement = Engagement.objects.first()
        self.payload = {
            "label": "prod-tenable", "connector_type": "tenable_io", "engagement": self.engagement.pk,
            "credentials": {"access_key": "AK-SECRET-1", "secret_key": "SK-SECRET-2"},
        }

    def create(self, **overrides):
        return self.client.post(reverse("connector-list"), {**self.payload, **overrides}, format="json")

    def test_create_never_echoes_credentials_and_encrypts_them(self):
        response = self.create()
        self.assertEqual(201, response.status_code, response.content)
        self.assertNotIn("SECRET", response.content.decode())
        self.assertTrue(response.data["credentials_set"])
        self.assertEqual(self.get_test_admin().pk, response.data["run_as"], "defaults to the creating user")

        stored = Connector.objects.get(pk=response.data["id"])
        self.assertNotIn("SECRET", stored.credentials_encrypted)
        self.assertEqual("SK-SECRET-2", stored.get_credentials()["secret_key"])

        listing = self.client.get(reverse("connector-list"))
        self.assertNotIn("SECRET", listing.content.decode())

    def test_missing_vendor_credentials_rejected(self):
        response = self.create(credentials={"access_key": "only-one"})
        self.assertEqual(400, response.status_code)
        self.assertIn("secret_key", str(response.data))

    def test_wiz_requires_its_own_credential_names(self):
        self.assertEqual(400, self.create(connector_type="wiz").status_code)
        self.assertEqual(201, self.create(connector_type="wiz", credentials={"client_id": "i", "client_secret": "s"}).status_code)

    def test_unknown_connector_type_rejected(self):
        self.assertEqual(400, self.create(connector_type="nope").status_code)

    def test_duplicate_label_per_type_rejected(self):
        self.assertEqual(201, self.create().status_code)
        self.assertEqual(400, self.create().status_code)

    def test_update_without_credentials_keeps_them_and_type_is_immutable(self):
        pk = self.create().data["id"]
        response = self.client.patch(reverse("connector-detail", args=[pk]), {"enabled": False, "connector_type": "wiz"}, format="json")
        self.assertEqual(200, response.status_code, response.content)
        stored = Connector.objects.get(pk=pk)
        self.assertFalse(stored.enabled)
        self.assertEqual("tenable_io", stored.connector_type)
        self.assertEqual("AK-SECRET-1", stored.get_credentials()["access_key"])

        self.client.patch(reverse("connector-detail", args=[pk]), {"credentials": {"access_key": "new", "secret_key": "new2"}}, format="json")
        self.assertEqual("new2", Connector.objects.get(pk=pk).get_credentials()["secret_key"])

    def test_non_superuser_cannot_read_or_write(self):
        user = Dojo_User.objects.create_user(username="plain-connector-user", is_staff=False, is_superuser=False)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + Token.objects.get_or_create(user=user)[0].key)
        self.assertEqual(403, client.get(reverse("connector-list")).status_code)
        self.assertEqual(403, client.post(reverse("connector-list"), {**self.payload}, format="json").status_code)
        pk = self.create().data["id"]
        self.assertEqual(403, client.post(reverse("connector-test-connection", args=[pk])).status_code)
        self.assertEqual(403, client.post(reverse("connector-run", args=[pk])).status_code)

    def test_test_connection_reports_success_and_failure(self):
        pk = self.create().data["id"]
        url = reverse("connector-test-connection", args=[pk])
        with patch("dojo.connectors.api.views.test_connector", return_value="Connected"):
            response = self.client.post(url)
        self.assertEqual((200, True), (response.status_code, response.data["ok"]))
        with patch("dojo.connectors.api.views.test_connector", side_effect=ConnectorError("bad keys")):
            response = self.client.post(url)
        self.assertEqual((400, False, "bad keys"), (response.status_code, response.data["ok"], response.data["message"]))

    def test_run_queues_a_forced_run(self):
        pk = self.create().data["id"]
        with patch("dojo.connectors.api.views.run_connector_task.delay") as delay:
            response = self.client.post(reverse("connector-run", args=[pk]))
        self.assertEqual(202, response.status_code)
        delay.assert_called_once_with(pk, force=True)
