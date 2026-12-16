"""
Wiz client (GraphQL API, OAuth2 client credentials).

The GraphQL documents below follow Wiz's public schema documentation. Field availability can vary
by tenant and API version, so a schema error from Wiz is surfaced verbatim to the user.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from dojo.connectors.clients.base import BaseConnectorClient, ConnectorError

if TYPE_CHECKING:
    from collections.abc import Iterator

PAGE_SIZE = 500
DATASETS = ("issues", "vulnerabilities")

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
            raise ConnectorError(msg)
        return data.get("data") or {}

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
            query, _root, _kind, base_filter = _DATASET_SPEC[dataset]
            self._graphql(token, query, {"first": 1, "after": None, "filterBy": dict(base_filter)}, f"Wiz {dataset} query check")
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
            query, root, kind, base_filter = _DATASET_SPEC[dataset]
            filter_by = dict(base_filter)
            if self.config.get("project_id"):
                filter_by["projectId"] = [self.config["project_id"]] if dataset == "issues" else self.config["project_id"]
            after = None
            while True:
                data = self._graphql(token, query, {"first": PAGE_SIZE, "after": after, "filterBy": filter_by}, f"Wiz {dataset} query")
                page = data.get(root) or {}
                for node in page.get("nodes") or []:
                    yield {"_kind": kind, **node}
                info = page.get("pageInfo") or {}
                if not info.get("hasNextPage"):
                    break
                after = info.get("endCursor")
                if not after:
                    break
