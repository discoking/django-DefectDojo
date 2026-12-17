"""
Vendor API clients for connectors.

Deliberately free of Django imports so the clients can be unit-tested with plain mocks.
A client turns a vendor API into a stream of JSON-serializable dicts; the matching file
parser under ``dojo/tools`` turns that stream into findings.
"""
from __future__ import annotations

import json
import logging
import time
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

import requests

if TYPE_CHECKING:
    from collections.abc import Iterator

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = (10, 120)  # connect, read (seconds)
MAX_ATTEMPTS = 5
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_DETAIL_LENGTH = 500
SEVERITY_ORDER = ("Info", "Low", "Medium", "High", "Critical")


def severities_from(minimum: str) -> list[str]:
    """Severity names (DefectDojo spelling) at or above ``minimum``; every severity when it is unknown."""
    names = list(SEVERITY_ORDER)
    return names[names.index(minimum):] if minimum in names else names


class ConnectorError(Exception):

    """A failure talking to a vendor API. The message is safe to show to users: it never contains secrets."""


class BaseConnectorClient(ABC):

    """One vendor API. ``credentials`` holds secrets, ``config`` holds non-secret settings."""

    # Overridden by subclasses. Values must match the scan type of the paired parser.
    scan_type: str = ""
    required_credentials: tuple[str, ...] = ()
    default_base_url: str = ""

    def __init__(self, *, base_url: str, credentials: dict[str, str], config: dict[str, Any] | None = None, session: requests.Session | None = None):
        missing = [name for name in self.required_credentials if not credentials.get(name)]
        if missing:
            msg = f"Missing credentials: {', '.join(missing)}"
            raise ConnectorError(msg)
        self.base_url = (base_url or self.default_base_url).rstrip("/")
        if not self.base_url.startswith("https://") and not self.base_url.startswith("http://localhost"):
            msg = "The API URL must use https://"
            raise ConnectorError(msg)
        self.credentials = credentials
        self.config = config or {}
        self.session = session or requests.Session()

    @abstractmethod
    def test_connection(self) -> str:
        """Verify the credentials. Return a short human readable summary, raise ConnectorError on failure."""

    @abstractmethod
    def iter_records(self) -> Iterator[dict[str, Any]]:
        """Yield every record the paired parser needs, as JSON-serializable dicts."""

    def record_key(self, record: dict[str, Any]) -> str:
        """
        A string that identifies one finding and never changes while it stays open.

        It decides which batch a record is imported in, so the same finding must give the same key on every
        run. The default hashes the whole record, which only suits records that do not change; vendors
        override it with their own stable identifier.
        """
        return json.dumps(record, sort_keys=True)

    def _request(self, method: str, url: str, *, what: str, **kwargs) -> requests.Response:
        """Send a request, retrying rate limits and transient server errors with backoff."""
        kwargs.setdefault("timeout", DEFAULT_TIMEOUT)
        last = "no response"
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                response = self.session.request(method, url, **kwargs)
            except requests.RequestException as exc:
                # type name only: the exception text can echo the URL and headers
                last = type(exc).__name__
                logger.warning("%s: %s (attempt %d/%d)", what, last, attempt, MAX_ATTEMPTS)
            else:
                if response.status_code not in RETRY_STATUSES:
                    return self._checked(response, what)
                last = f"HTTP {response.status_code}"
                if attempt < MAX_ATTEMPTS:
                    time.sleep(self._retry_delay(response, attempt))
                    continue
            if attempt < MAX_ATTEMPTS:
                time.sleep(min(2 ** attempt, 30))
        msg = f"{what} failed after {MAX_ATTEMPTS} attempts ({last})"
        raise ConnectorError(msg)

    @staticmethod
    def _retry_delay(response: requests.Response, attempt: int) -> float:
        try:
            return min(float(response.headers.get("Retry-After", "")), 120.0)
        except ValueError:
            return min(2 ** attempt, 30)

    @staticmethod
    def _checked(response: requests.Response, what: str) -> requests.Response:
        if response.status_code in {401, 403}:
            msg = f"{what}: the vendor rejected the credentials (HTTP {response.status_code})"
            raise ConnectorError(msg)
        if not response.ok:
            detail = BaseConnectorClient._error_detail(response)
            msg = f"{what}: HTTP {response.status_code}" + (f" ({detail})" if detail else "")
            raise ConnectorError(msg)
        return response

    @staticmethod
    def _error_detail(response: requests.Response) -> str:
        """
        The vendor's own explanation of a failed request, when its body is JSON with one.

        Wiz answers an invalid GraphQL query with HTTP 400 and ``{"errors": [{"message": ...}]}``, and
        its OAuth endpoint with ``{"error_description": ...}``. Only those message fields are read, never
        the raw body, and the text is cut short.
        """
        try:
            body = response.json()
        except ValueError:
            return ""
        if not isinstance(body, dict):
            return ""
        errors = body.get("errors")
        messages = [str(e["message"]) for e in (errors if isinstance(errors, list) else []) if isinstance(e, dict) and e.get("message")]
        messages.extend(body[key] for key in ("error_description", "message", "error") if isinstance(body.get(key), str))
        return "; ".join(messages[:10])[:MAX_DETAIL_LENGTH]

    @staticmethod
    def _json(response: requests.Response, what: str) -> Any:
        try:
            return response.json()
        except ValueError as exc:
            msg = f"{what}: the response was not valid JSON"
            raise ConnectorError(msg) from exc
