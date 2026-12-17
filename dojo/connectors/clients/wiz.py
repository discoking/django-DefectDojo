"""
Wiz client (GraphQL API, OAuth2 client credentials).

The GraphQL documents below follow Wiz's public schema documentation. Field availability can vary
by tenant and API version, so a schema error from Wiz is surfaced verbatim to the user.
"""
from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING, Any

from dojo.connectors.clients.base import BaseConnectorClient, ConnectorError, severities_from

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = logging.getLogger(__name__)

PAGE_SIZE = 500
MIN_PAGE_SIZE = 25
PAGE_ATTEMPTS = 6  # per page; from the third failed attempt on, the page size is halved each time
DATASETS = ("issues", "vulnerabilities")
# Wiz reports some server-side failures inside an HTTP 200 GraphQL response, so the status-code retry in
# the base client never sees them. These are worth retrying; anything else (an unknown field, missing
# permission) is a real error and fails straight away.
TRANSIENT_ERROR_MARKERS = ("internal server error", "internal_server_error", "timeout", "timed out", "temporarily unavailable", "rate limit", "rate_limit", "too many requests", "service unavailable")


class TransientWizError(ConnectorError):

    """Wiz failed on its side in a way that is likely to pass on a retry."""


ISSUES_QUERY = """
query Issues($first: Int, $after: String, $filterBy: IssueFilters) {
  issues(first: $first, after: $after, filterBy: $filterBy) {
    nodes {
      id type status severity createdAt updatedAt resolvedAt dueAt
      sourceRule {
        __typename
        ... on Control { id name description resolutionRecommendation }
        ... on CloudEventRule { id name description }
      }
      entitySnapshot { id type name cloudPlatform region subscriptionName subscriptionExternalId providerId }
      projects { id name }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

VULNERABILITIES_QUERY = """
query VulnerabilityFindings($first: Int, $after: String, $filterBy: VulnerabilityFindingFilters) {
  vulnerabilityFindings(first: $first, after: $after, filterBy: $filterBy) {
    nodes {
      id name CVEDescription description score exploitabilityScore hasExploit hasCisaKevExploit
      status vendorSeverity detectionMethod version fixedVersion locationPath remediation link
      firstDetectedAt lastDetectedAt resolvedAt
      vulnerableAsset { ... on VulnerableAssetBase { id type name cloudPlatform region subscriptionName subscriptionExternalId providerUniqueId } }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

# DefectDojo severity -> Wiz values, and the field that carries the severity in each kind of record.
WIZ_SEVERITIES = {"Info": ("INFORMATIONAL", "NONE"), "Low": ("LOW",), "Medium": ("MEDIUM",), "High": ("HIGH",), "Critical": ("CRITICAL",)}
WIZ_RANK = {value: rank for rank, values in enumerate(WIZ_SEVERITIES.values()) for value in values}
SEVERITY_FIELD = {"issue": "severity", "vulnerability": "vendorSeverity"}

# dataset -> (query, root field, record kind, filter selecting only unresolved items)
_DATASET_SPEC = {
    "issues": (ISSUES_QUERY, "issues", "issue", {"status": ["OPEN", "IN_PROGRESS"]}),
    "vulnerabilities": (VULNERABILITIES_QUERY, "vulnerabilityFindings", "vulnerability", {"status": ["OPEN"]}),
}


class WizClient(BaseConnectorClient):

    scan_type = "Wiz API Scan"
    required_credentials = ("client_id", "client_secret")
    default_base_url = "https://api.us1.app.wiz.io/graphql"
    default_auth_url = "https://auth.app.wiz.io/oauth/token"

    def _auth_url(self) -> str:
        url = self.config.get("auth_url") or self.default_auth_url
        if not url.startswith("https://"):
            msg = "The Wiz authentication URL must use https://"
            raise ConnectorError(msg)
        return url

    def _token(self) -> str:
        response = self._request(
            "POST", self._auth_url(), what="Wiz authentication",
            data={
                "grant_type": "client_credentials",
                "audience": self.config.get("audience") or "wiz-api",
                "client_id": self.credentials["client_id"],
                "client_secret": self.credentials["client_secret"],
            },
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
        token = self._json(response, "Wiz authentication").get("access_token")
        if not token:
            msg = "Wiz authentication returned no access token"
            raise ConnectorError(msg)
        return token

    def _graphql(self, token: str, query: str, variables: dict[str, Any], what: str) -> dict[str, Any]:
        response = self._request(
            "POST", self.base_url, what=what, json={"query": query, "variables": variables},
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", "User-Agent": "DefectDojo-Connector"},
        )
        data = self._json(response, what)
        if data.get("errors"):
            first = data["errors"][0].get("message", "unknown error")
            msg = f"{what}: Wiz returned an error: {first}"
            errors_text = " ".join(f"{e.get('message', '')} {(e.get('extensions') or {}).get('code', '')}" for e in data["errors"] if isinstance(e, dict)).lower()
            if any(marker in errors_text for marker in TRANSIENT_ERROR_MARKERS):
                raise TransientWizError(msg)
            raise ConnectorError(msg)
        return data.get("data") or {}

    def _graphql_page(self, token: str, query: str, variables: dict[str, Any], what: str) -> tuple[dict[str, Any], int]:
        """
        Fetch one page, retrying transient Wiz errors on the same cursor.

        A big tenant means hundreds of pages and a run of an hour or more, so one hiccup must not throw
        the whole fetch away. From the third failed attempt the page size is halved: smaller pages are
        cheaper for Wiz to build. Returns the data and the page size that worked.
        """
        size = variables["first"]
        for attempt in range(1, PAGE_ATTEMPTS + 1):
            try:
                return self._graphql(token, query, {**variables, "first": size}, what), size
            except TransientWizError as exc:
                if attempt == PAGE_ATTEMPTS:
                    msg = f"{what} kept failing after {PAGE_ATTEMPTS} attempts (page size {size}): {exc}"
                    raise ConnectorError(msg) from None
                if attempt >= 2:
                    size = max(MIN_PAGE_SIZE, size // 2)
                delay = min(2 ** attempt * 5, 120)
                logger.warning("%s: transient Wiz error (attempt %d/%d), retrying in %ds with page size %d: %s", what, attempt, PAGE_ATTEMPTS, delay, size, exc)
                time.sleep(delay)
        msg = f"{what} failed"  # unreachable: the loop returns or raises
        raise ConnectorError(msg)

    def record_key(self, record: dict[str, Any]) -> str:
        return f"{record.get('_kind')}:{record.get('id')}"

    def _minimum_severity(self) -> str:
        return self.config.get("minimum_severity") or "Info"

    def _filters(self, dataset: str) -> dict[str, Any]:
        """Server-side filter for one dataset: unresolved items at or above the minimum severity."""
        filter_by = dict(_DATASET_SPEC[dataset][3])
        if self._minimum_severity() != "Info":
            wanted = [value for name in severities_from(self._minimum_severity()) for value in WIZ_SEVERITIES[name]]
            filter_by["severity" if dataset == "issues" else "vendorSeverity"] = wanted
        return filter_by

    def _severe_enough(self, record: dict[str, Any]) -> bool:
        """The same cut as the server-side filter, applied again here so a tenant that ignores it still gives the right set."""
        minimum_rank = WIZ_RANK[WIZ_SEVERITIES[self._minimum_severity()][0]] if self._minimum_severity() in WIZ_SEVERITIES else 0
        value = str(record.get(SEVERITY_FIELD.get(record.get("_kind"), "severity")) or "").upper()
        return WIZ_RANK.get(value, minimum_rank) >= minimum_rank

    def test_connection(self) -> str:
        """
        Authenticate, then run each configured query for a single row.

        Wiz validates the whole selection set before it runs a query, so this reports every field the
        tenant's schema rejects (or a permission it lacks) in seconds, without a full import.
        """
        token = self._token()
        self._graphql(token, "query { __typename }", {}, "Wiz connection test")
        datasets = self._datasets()
        for dataset in datasets:
            query = _DATASET_SPEC[dataset][0]
            self._graphql(token, query, {"first": 1, "after": None, "filterBy": self._filters(dataset)}, f"Wiz {dataset} query check")
        return f"Connected to Wiz; the {' and '.join(datasets)} queries are accepted"

    def _datasets(self) -> list[str]:
        requested = self.config.get("datasets") or list(DATASETS)
        unknown = [d for d in requested if d not in DATASETS]
        if unknown:
            msg = f"Unknown Wiz datasets: {', '.join(unknown)}"
            raise ConnectorError(msg)
        return list(requested)

    def iter_records(self) -> Iterator[dict[str, Any]]:
        token = self._token()
        for dataset in self._datasets():
            query, root, kind, _base_filter = _DATASET_SPEC[dataset]
            filter_by = self._filters(dataset)
            if self.config.get("project_id"):
                filter_by["projectId"] = [self.config["project_id"]] if dataset == "issues" else self.config["project_id"]
            after = None
            page_size = PAGE_SIZE
            while True:
                data, page_size = self._graphql_page(token, query, {"first": page_size, "after": after, "filterBy": filter_by}, f"Wiz {dataset} query")
                page = data.get(root) or {}
                for node in page.get("nodes") or []:
                    record = {"_kind": kind, **node}
                    if self._severe_enough(record):
                        yield record
                info = page.get("pageInfo") or {}
                if not info.get("hasNextPage"):
                    break
                after = info.get("endCursor")
                if not after:
                    break
