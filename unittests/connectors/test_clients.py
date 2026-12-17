from unittest import TestCase
from unittest.mock import MagicMock, patch

import requests

from dojo.connectors.clients.base import ConnectorError
from dojo.connectors.clients.tenable_io import TenableIOClient
from dojo.connectors.clients.wiz import WizClient


def response(status=200, payload=None, headers=None):
    r = MagicMock(spec=requests.Response)
    r.status_code = status
    r.ok = status < 400
    r.headers = headers or {}
    r.json.return_value = payload if payload is not None else {}
    return r


def session_returning(*responses):
    session = MagicMock()
    session.request.side_effect = list(responses)
    return session


class TestBaseClientRules(TestCase):
    def test_missing_credentials_rejected(self):
        with self.assertRaisesRegex(ConnectorError, "access_key"):
            TenableIOClient(base_url="", credentials={"secret_key": "x"})

    def test_plain_http_rejected(self):
        with self.assertRaisesRegex(ConnectorError, "https"):
            TenableIOClient(base_url="http://example.com", credentials={"access_key": "a", "secret_key": "b"})

    @patch("dojo.connectors.clients.base.time.sleep")
    def test_retries_then_gives_up_without_leaking_secrets(self, sleep):
        session = session_returning(*[response(503)] * 5)
        client = TenableIOClient(base_url="", credentials={"access_key": "AKEY", "secret_key": "SKEY"}, session=session)
        with self.assertRaises(ConnectorError) as ctx:
            client.test_connection()
        self.assertEqual(5, session.request.call_count)
        self.assertNotIn("SKEY", str(ctx.exception))
        self.assertTrue(sleep.called)

    @patch("dojo.connectors.clients.base.time.sleep")
    def test_rate_limit_honours_retry_after(self, sleep):
        session = session_returning(response(429, headers={"Retry-After": "7"}), response(200, {"exports": []}))
        client = TenableIOClient(base_url="", credentials={"access_key": "a", "secret_key": "b"}, session=session)
        client.test_connection()
        sleep.assert_called_once_with(7.0)

    def test_rejected_credentials_do_not_retry(self):
        session = session_returning(response(401))
        client = TenableIOClient(base_url="", credentials={"access_key": "a", "secret_key": "b"}, session=session)
        with self.assertRaisesRegex(ConnectorError, "rejected the credentials"):
            client.test_connection()
        self.assertEqual(1, session.request.call_count)


class TestTenableIOClient(TestCase):
    def make(self, *responses, **config):
        session = session_returning(*responses)
        client = TenableIOClient(base_url="", credentials={"access_key": "a", "secret_key": "b"}, config=config, session=session)
        client.poll_interval = 0
        return client, session

    def test_export_flow(self):
        client, session = self.make(
            response(200, {"export_uuid": "u1"}),
            response(200, {"status": "PROCESSING"}),
            response(200, {"status": "FINISHED", "chunks_available": [1, 2]}),
            response(200, [{"plugin": {"id": 1}}]),
            response(200, [{"plugin": {"id": 2}}, {"plugin": {"id": 3}}]),
            severities=["High", "bogus"],
        )
        with patch("dojo.connectors.clients.tenable_io.time.sleep"):
            records = list(client.iter_records())
        self.assertEqual([1, 2, 3], [r["plugin"]["id"] for r in records])
        post = session.request.call_args_list[0]
        self.assertEqual("POST", post.args[0])
        self.assertEqual({"state": ["OPEN", "REOPENED"], "severity": ["high"]}, post.kwargs["json"]["filters"])
        self.assertIn("accessKey=a;secretKey=b;", post.kwargs["headers"]["X-ApiKeys"])

    def test_failed_export_raises(self):
        client, _ = self.make(response(200, {"export_uuid": "u1"}), response(200, {"status": "ERROR"}))
        with self.assertRaisesRegex(ConnectorError, "ERROR"):
            list(client.iter_records())

    def test_timeout_raises(self):
        client, _ = self.make(response(200, {"export_uuid": "u1"}), response(200, {"status": "QUEUED"}))
        client.export_timeout = -1
        with self.assertRaisesRegex(ConnectorError, "Timed out"):
            list(client.iter_records())

    def test_non_list_chunk_raises(self):
        client, _ = self.make(
            response(200, {"export_uuid": "u1"}), response(200, {"status": "FINISHED", "chunks_available": [1]}), response(200, {"oops": 1}),
        )
        with self.assertRaisesRegex(ConnectorError, "not a list"):
            list(client.iter_records())


class TestWizClient(TestCase):
    def make(self, *responses, **config):
        session = session_returning(*responses)
        client = WizClient(base_url="", credentials={"client_id": "id", "client_secret": "SECRET"}, config=config, session=session)
        return client, session

    def page(self, root, nodes, cursor=None):
        return response(200, {"data": {root: {"nodes": nodes, "pageInfo": {"hasNextPage": bool(cursor), "endCursor": cursor}}}})

    def test_pagination_and_kinds(self):
        client, session = self.make(
            response(200, {"access_token": "tok"}),
            self.page("issues", [{"id": "i1"}], cursor="c1"),
            self.page("issues", [{"id": "i2"}]),
            self.page("vulnerabilityFindings", [{"id": "v1"}]),
        )
        records = list(client.iter_records())
        self.assertEqual([("issue", "i1"), ("issue", "i2"), ("vulnerability", "v1")], [(r["_kind"], r["id"]) for r in records])
        calls = session.request.call_args_list
        self.assertEqual("https://auth.app.wiz.io/oauth/token", calls[0].args[1])
        self.assertEqual("Bearer tok", calls[1].kwargs["headers"]["Authorization"])
        self.assertEqual("c1", calls[2].kwargs["json"]["variables"]["after"])

    def test_dataset_selection_and_project_filter(self):
        client, session = self.make(
            response(200, {"access_token": "tok"}), self.page("vulnerabilityFindings", []),
            datasets=["vulnerabilities"], project_id="proj-1",
        )
        self.assertEqual([], list(client.iter_records()))
        variables = session.request.call_args_list[1].kwargs["json"]["variables"]
        self.assertEqual({"status": ["OPEN"], "projectId": "proj-1"}, variables["filterBy"])

    def test_unknown_dataset_rejected(self):
        client, _ = self.make(response(200, {"access_token": "tok"}), datasets=["nope"])
        with self.assertRaisesRegex(ConnectorError, "Unknown Wiz datasets"):
            list(client.iter_records())

    def test_graphql_error_surfaced(self):
        client, _ = self.make(response(200, {"access_token": "tok"}), response(200, {"errors": [{"message": "Cannot query field x"}]}))
        with self.assertRaisesRegex(ConnectorError, "Cannot query field x"):
            list(client.iter_records())

    def test_connection_runs_every_query_for_one_row(self):
        client, session = self.make(
            response(200, {"access_token": "tok"}), response(200, {"data": {"__typename": "Query"}}),
            self.page("issues", []), self.page("vulnerabilityFindings", []),
        )
        message = client.test_connection()
        self.assertIn("issues and vulnerabilities", message)
        checks = [c.kwargs["json"] for c in session.request.call_args_list[2:]]
        self.assertEqual([1, 1], [c["variables"]["first"] for c in checks])
        self.assertIn("vulnerabilityFindings", checks[1]["query"])

    def test_connection_reports_a_field_wiz_rejects(self):
        client, _ = self.make(
            response(200, {"access_token": "tok"}), response(200, {"data": {"__typename": "Query"}}),
            self.page("issues", []),
            response(400, {"errors": [{"message": 'Cannot query field "foo" on type "VulnerabilityFinding".'}, {"message": 'Cannot query field "bar" on type "VulnerabilityFinding".'}]}),
        )
        with self.assertRaises(ConnectorError) as ctx:
            client.test_connection()
        text = str(ctx.exception)
        self.assertIn("vulnerabilities query check", text)
        self.assertIn('"foo"', text)
        self.assertIn('"bar"', text, "every rejected field is listed, not only the first")

    def test_queries_do_not_request_fields_wiz_does_not_have(self):
        from dojo.connectors.clients.wiz import ISSUES_QUERY, VULNERABILITIES_QUERY  # noqa: PLC0415
        # Rejected by a real tenant: "Cannot query field detectedAt on type VulnerabilityFinding".
        self.assertNotIn("detectedAt ", VULNERABILITIES_QUERY.replace("firstDetectedAt", "").replace("lastDetectedAt", ""))
        self.assertNotIn("detectedAt", ISSUES_QUERY.replace("firstDetectedAt", "").replace("lastDetectedAt", ""))

    def test_missing_token_raises(self):
        client, _ = self.make(response(200, {}))
        with self.assertRaisesRegex(ConnectorError, "no access token"):
            client.test_connection()

    def test_auth_url_must_be_https(self):
        client, _ = self.make(auth_url="http://evil.example.com")
        with self.assertRaisesRegex(ConnectorError, "https"):
            client.test_connection()

    def test_secret_never_in_errors(self):
        client, _ = self.make(response(401))
        with self.assertRaises(ConnectorError) as ctx:
            client.test_connection()
        self.assertNotIn("SECRET", str(ctx.exception))


class TestVendorErrorDetail(TestCase):
    def wiz(self, *responses):
        return WizClient(base_url="", credentials={"client_id": "id", "client_secret": "SECRET"}, session=session_returning(*responses))

    def test_graphql_400_shows_the_vendors_message(self):
        client = self.wiz(response(200, {"access_token": "tok"}), response(400, {"errors": [{"message": 'Cannot query field "foo" on type "Issue".'}]}))
        with self.assertRaises(ConnectorError) as ctx:
            list(client.iter_records())
        self.assertIn("HTTP 400", str(ctx.exception))
        self.assertIn('Cannot query field "foo"', str(ctx.exception))
        self.assertIn("Wiz issues query", str(ctx.exception))

    def test_oauth_400_shows_error_description_but_never_the_secret(self):
        client = self.wiz(response(400, {"error": "invalid_request", "error_description": "audience is not valid"}))
        with self.assertRaises(ConnectorError) as ctx:
            client.test_connection()
        self.assertIn("audience is not valid", str(ctx.exception))
        self.assertNotIn("SECRET", str(ctx.exception))

    def test_non_json_or_odd_bodies_give_just_the_status(self):
        for body in (None, ["a list"], {"errors": "not a list of dicts"}):
            with self.subTest(body=body):
                bad = response(400)
                if body is None:
                    bad.json.side_effect = ValueError
                else:
                    bad.json.return_value = body
                client = self.wiz(response(200, {"access_token": "tok"}), bad)
                with self.assertRaises(ConnectorError) as ctx:
                    list(client.iter_records())
                self.assertTrue(str(ctx.exception).endswith("HTTP 400"), str(ctx.exception))

    def test_long_detail_is_truncated(self):
        client = self.wiz(response(200, {"access_token": "tok"}), response(400, {"errors": [{"message": "x" * 5000}]}))
        with self.assertRaises(ConnectorError) as ctx:
            list(client.iter_records())
        self.assertLess(len(str(ctx.exception)), 700)


@patch("dojo.connectors.clients.wiz.time.sleep")
class TestWizTransientErrors(TestCase):
    def make(self, *responses):
        session = session_returning(*responses)
        return WizClient(base_url="", credentials={"client_id": "id", "client_secret": "SECRET"}, config={"datasets": ["issues"]}, session=session), session

    @staticmethod
    def ok(nodes, next_cursor=None):
        info = {"hasNextPage": bool(next_cursor), "endCursor": next_cursor}
        return response(200, {"data": {"issues": {"nodes": nodes, "pageInfo": info}}})

    @staticmethod
    def internal_error():
        return response(200, {"errors": [{"message": "internal server error"}]})

    @staticmethod
    def sent(session):
        return [c.kwargs["json"]["variables"] for c in session.request.call_args_list[1:]]

    def test_a_transient_error_mid_pagination_is_retried_on_the_same_cursor(self, sleep):
        client, session = self.make(
            response(200, {"access_token": "tok"}),
            self.ok([{"id": "1"}], next_cursor="c1"),
            self.internal_error(),
            self.ok([{"id": "2"}]),
        )
        records = list(client.iter_records())
        self.assertEqual(["1", "2"], [r["id"] for r in records], "the first page is kept and the second is fetched after the retry")
        variables = self.sent(session)
        self.assertEqual(["c1", "c1"], [v["after"] for v in variables[1:]], "the retry reuses the cursor")
        self.assertTrue(sleep.called)

    def test_page_size_is_halved_when_wiz_keeps_failing(self, sleep):
        client, session = self.make(
            response(200, {"access_token": "tok"}),
            self.internal_error(), self.internal_error(), self.internal_error(), self.ok([{"id": "1"}]),
        )
        list(client.iter_records())
        self.assertEqual([500, 500, 250, 125], [v["first"] for v in self.sent(session)])

    def test_gives_up_after_the_attempts_with_a_clear_message(self, sleep):
        from dojo.connectors.clients.wiz import PAGE_ATTEMPTS  # noqa: PLC0415
        client, session = self.make(response(200, {"access_token": "tok"}), *[self.internal_error() for _ in range(PAGE_ATTEMPTS)])
        with self.assertRaises(ConnectorError) as ctx:
            list(client.iter_records())
        self.assertIn(f"kept failing after {PAGE_ATTEMPTS} attempts", str(ctx.exception))
        self.assertIn("internal server error", str(ctx.exception))
        self.assertEqual(PAGE_ATTEMPTS, len(self.sent(session)))

    def test_a_schema_error_is_not_retried(self, sleep):
        client, session = self.make(response(200, {"access_token": "tok"}), response(200, {"errors": [{"message": 'Cannot query field "x" on type "Issue".'}]}))
        with self.assertRaises(ConnectorError):
            list(client.iter_records())
        self.assertEqual(1, len(self.sent(session)))
        sleep.assert_not_called()


class TestSeverityFilter(TestCase):
    def wiz(self, minimum, *responses):
        session = session_returning(*responses)
        client = WizClient(base_url="", credentials={"client_id": "id", "client_secret": "s"}, config={"minimum_severity": minimum}, session=session)
        return client, session

    @staticmethod
    def page(root, nodes):
        return response(200, {"data": {root: {"nodes": nodes, "pageInfo": {"hasNextPage": False, "endCursor": None}}}})

    def test_wiz_asks_for_medium_and_above_on_the_server(self):
        client, session = self.wiz("Medium", response(200, {"access_token": "t"}), self.page("issues", []), self.page("vulnerabilityFindings", []))
        list(client.iter_records())
        issues, vulns = (c.kwargs["json"]["variables"]["filterBy"] for c in session.request.call_args_list[1:])
        self.assertEqual(["MEDIUM", "HIGH", "CRITICAL"], issues["severity"])
        self.assertEqual(["MEDIUM", "HIGH", "CRITICAL"], vulns["vendorSeverity"])
        self.assertEqual(["OPEN"], vulns["status"], "the unresolved-only filter is kept")

    def test_wiz_sends_no_severity_filter_for_info(self):
        client, session = self.wiz("Info", response(200, {"access_token": "t"}), self.page("issues", []), self.page("vulnerabilityFindings", []))
        list(client.iter_records())
        for call in session.request.call_args_list[1:]:
            filter_by = call.kwargs["json"]["variables"]["filterBy"]
            self.assertNotIn("severity", filter_by)
            self.assertNotIn("vendorSeverity", filter_by)

    def test_test_connection_checks_the_same_filter_the_run_uses(self):
        client, session = self.wiz("High", response(200, {"access_token": "t"}), response(200, {"data": {}}), self.page("issues", []), self.page("vulnerabilityFindings", []))
        client.test_connection()
        self.assertEqual(["HIGH", "CRITICAL"], session.request.call_args_list[3].kwargs["json"]["variables"]["filterBy"]["vendorSeverity"])

    def test_wiz_drops_records_below_the_minimum_even_if_the_server_sends_them(self):
        nodes = [{"id": "a", "vendorSeverity": "LOW"}, {"id": "b", "vendorSeverity": "HIGH"}, {"id": "c"}]
        client, _ = self.wiz("Medium", response(200, {"access_token": "t"}), self.page("issues", []), self.page("vulnerabilityFindings", nodes))
        self.assertEqual(["b", "c"], [r["id"] for r in client.iter_records()], "unknown severity is kept, not silently lost")

    def test_wiz_record_key_is_the_kind_and_id(self):
        client, _ = self.wiz("Info")
        self.assertEqual("issue:7", client.record_key({"_kind": "issue", "id": "7", "status": "OPEN"}))
        self.assertEqual(client.record_key({"_kind": "vulnerability", "id": "7"}), client.record_key({"_kind": "vulnerability", "id": "7", "status": "RESOLVED"}))
        self.assertNotEqual(client.record_key({"_kind": "issue", "id": "7"}), client.record_key({"_kind": "vulnerability", "id": "7"}))

    def test_tenable_derives_severities_from_the_minimum(self):
        client = TenableIOClient(base_url="", credentials={"access_key": "a", "secret_key": "b"}, config={"minimum_severity": "Medium"}, session=MagicMock())
        self.assertEqual(["medium", "high", "critical"], client._export_filters()["severity"])
        explicit = TenableIOClient(base_url="", credentials={"access_key": "a", "secret_key": "b"}, config={"minimum_severity": "Medium", "severities": ["critical"]}, session=MagicMock())
        self.assertEqual(["critical"], explicit._export_filters()["severity"], "an explicit list wins")
        everything = TenableIOClient(base_url="", credentials={"access_key": "a", "secret_key": "b"}, config={"minimum_severity": "Info"}, session=MagicMock())
        self.assertNotIn("severity", everything._export_filters())

    def test_tenable_record_key_ignores_fields_that_change(self):
        client = TenableIOClient(base_url="", credentials={"access_key": "a", "secret_key": "b"}, session=MagicMock())
        record = {"asset": {"uuid": "u1"}, "plugin": {"id": 5}, "port": {"port": 443, "protocol": "TCP"}, "severity": "high"}
        self.assertEqual(client.record_key(record), client.record_key({**record, "severity": "critical", "last_found": "later"}))
        self.assertNotEqual(client.record_key(record), client.record_key({**record, "port": {"port": 80, "protocol": "TCP"}}))
