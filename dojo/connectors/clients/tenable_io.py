"""Tenable.io client, using the asynchronous vulnerability export (``/vulns/export``)."""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from dojo.connectors.clients.base import BaseConnectorClient, ConnectorError, severities_from

if TYPE_CHECKING:
    from collections.abc import Iterator

SEVERITIES = ("info", "low", "medium", "high", "critical")


class TenableIOClient(BaseConnectorClient):

    scan_type = "Tenable.io API Scan"
    required_credentials = ("access_key", "secret_key")
    default_base_url = "https://cloud.tenable.com"

    # Seconds between status polls and the longest we wait for an export to finish.
    poll_interval = 10
    export_timeout = 3 * 60 * 60

    @property
    def _headers(self) -> dict[str, str]:
        return {
            "X-ApiKeys": f"accessKey={self.credentials['access_key']};secretKey={self.credentials['secret_key']};",
            "Accept": "application/json",
            "User-Agent": "DefectDojo-Connector",
        }

    def test_connection(self) -> str:
        response = self._request("GET", f"{self.base_url}/vulns/export/status", what="Tenable.io connection test", headers=self._headers)
        data = self._json(response, "Tenable.io connection test")
        count = len(data.get("exports", [])) if isinstance(data, dict) else 0
        return f"Connected to Tenable.io ({count} recent exports visible)"

    def record_key(self, record: dict[str, Any]) -> str:
        asset, plugin, port = record.get("asset") or {}, record.get("plugin") or {}, record.get("port") or {}
        host = asset.get("uuid") or asset.get("fqdn") or asset.get("ipv4") or asset.get("ipv6") or ""
        return "|".join(str(part) for part in (host, plugin.get("id", ""), port.get("port", ""), str(port.get("protocol") or "").lower()))

    def _export_filters(self) -> dict[str, Any]:
        # Only open findings are exported: reimport closes whatever is no longer reported.
        filters: dict[str, Any] = {"state": ["OPEN", "REOPENED"]}
        severities = [s.lower() for s in self.config.get("severities", []) if str(s).lower() in SEVERITIES]
        minimum = self.config.get("minimum_severity") or "Info"
        if not severities and minimum != "Info":
            severities = [s.lower() for s in severities_from(minimum)]
        if severities:
            filters["severity"] = severities
        return filters

    def iter_records(self) -> Iterator[dict[str, Any]]:
        body = {"num_assets": int(self.config.get("num_assets", 500)), "filters": self._export_filters()}
        response = self._request("POST", f"{self.base_url}/vulns/export", what="Tenable.io export request", headers=self._headers, json=body)
        export_uuid = self._json(response, "Tenable.io export request").get("export_uuid")
        if not export_uuid:
            msg = "Tenable.io did not return an export id"
            raise ConnectorError(msg)

        chunks = self._wait_for_export(export_uuid)
        for chunk_id in chunks:
            response = self._request(
                "GET", f"{self.base_url}/vulns/export/{export_uuid}/chunks/{chunk_id}",
                what=f"Tenable.io export chunk {chunk_id}", headers=self._headers,
            )
            data = self._json(response, f"Tenable.io export chunk {chunk_id}")
            if not isinstance(data, list):
                msg = f"Tenable.io export chunk {chunk_id} was not a list"
                raise ConnectorError(msg)
            yield from data

    def _wait_for_export(self, export_uuid: str) -> list[int]:
        deadline = time.monotonic() + self.export_timeout
        while True:
            response = self._request("GET", f"{self.base_url}/vulns/export/{export_uuid}/status", what="Tenable.io export status", headers=self._headers)
            data = self._json(response, "Tenable.io export status")
            status = data.get("status")
            if status == "FINISHED":
                return list(data.get("chunks_available", []))
            if status in {"CANCELLED", "ERROR"}:
                msg = f"Tenable.io export ended with status {status}"
                raise ConnectorError(msg)
            if time.monotonic() > deadline:
                msg = "Timed out waiting for the Tenable.io export"
                raise ConnectorError(msg)
            time.sleep(self.poll_interval)
