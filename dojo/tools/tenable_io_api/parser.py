import json
import logging

from dateutil import parser as date_parser

from dojo.location.feature import locations_enabled
from dojo.models import Endpoint, Finding
from dojo.tools.locations import LocationData

logger = logging.getLogger(__name__)

SEVERITY_MAPPING = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "informational": "Info",
}


def _date(value):
    if not value:
        return None
    try:
        return date_parser.parse(value).date()
    except (ValueError, OverflowError):
        return None


class TenableIoApiParser:

    """Parses the vulnerability records the Tenable.io connector fetches from the Tenable.io export API."""

    def get_scan_types(self):
        return ["Tenable.io API Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Tenable.io API Scan"

    def get_description_for_scan_types(self, scan_type):
        return "JSON array of Tenable.io exported vulnerabilities, as fetched by the Tenable.io connector."

    def get_findings(self, file, test):
        content = file.read()
        if isinstance(content, bytes):
            content = content.decode("utf-8")
        try:
            records = json.loads(content)
        except ValueError as exc:
            msg = "The file is not valid JSON. Expected the array of records written by the Tenable.io connector."
            raise ValueError(msg) from exc
        if not isinstance(records, list):
            msg = "Expected a JSON array of Tenable.io vulnerability records."
            raise ValueError(msg)  # noqa: TRY004
        if not records:
            logger.info("Tenable.io API scan contains no records")
            return []

        findings = []
        for record in records:
            if not isinstance(record, dict) or not isinstance(record.get("plugin"), dict):
                msg = "A record has no 'plugin' object; this does not look like a Tenable.io vulnerability export."
                raise ValueError(msg)  # noqa: TRY004
            findings.append(self._finding(record, test))
        return findings

    def _finding(self, record, test):
        plugin = record["plugin"]
        asset = record.get("asset") or {}
        port = record.get("port") or {}
        host = asset.get("fqdn") or asset.get("hostname") or asset.get("ipv4") or asset.get("ipv6") or None
        host_label = host or asset.get("uuid") or "unknown host"
        plugin_id = plugin.get("id")
        severity = SEVERITY_MAPPING.get(str(record.get("severity", "")).lower(), "Info")
        # The port goes in the title, not in Finding.service: the reimporter treats service as an
        # import-level scope, and a finding with one set is invisible to a reimport without it.
        # Keeping the port in the title also keeps one plugin on two ports of a host distinct.
        port_suffix = f":{port['port']}/{str(port.get('protocol') or 'tcp').lower()}" if port.get("port") else ""

        description = "\n\n".join(p for p in (plugin.get("synopsis"), record.get("output")) if p) or plugin.get("name", "")
        finding = Finding(
            test=test,
            title=f"{plugin.get('name') or 'Tenable plugin ' + str(plugin_id)} ({host_label}{port_suffix})",
            description=description,
            severity=severity,
            impact=plugin.get("description"),
            mitigation=plugin.get("solution"),
            vuln_id_from_tool=str(plugin_id) if plugin_id is not None else None,
            static_finding=False,
            dynamic_finding=True,
        )
        state = str(record.get("state", "OPEN")).upper()
        finding.active = state in {"OPEN", "REOPENED"}
        finding.is_mitigated = state == "FIXED"
        finding.date = _date(record.get("first_found"))

        cves = [c for c in plugin.get("cve") or [] if c]
        finding.unsaved_vulnerability_ids = cves
        score = plugin.get("cvss3_base_score")
        if isinstance(score, (int, float)):
            finding.cvssv3_score = float(score)
        vector = (plugin.get("cvss3_vector") or {}).get("raw") if isinstance(plugin.get("cvss3_vector"), dict) else None
        if vector:
            finding.cvssv3 = vector if vector.startswith("CVSS:") else f"CVSS:3.0/{vector}"
        vpr = (record.get("vpr") or {}).get("score")
        if vpr is not None:
            finding.severity_justification = f"Tenable VPR score: {vpr}"

        refs = [f"Tenable Plugin ID: {plugin_id}"]
        if plugin.get("see_also"):
            refs.extend(plugin["see_also"] if isinstance(plugin["see_also"], list) else [str(plugin["see_also"])])
        finding.references = "\n".join(refs)

        protocol = str(port.get("protocol") or "").lower() or None
        port_number = port.get("port") or None
        if host and locations_enabled():
            finding.unsaved_locations.append(LocationData.url(protocol=protocol, host=host, port=port_number))
        elif host:
            finding.unsaved_endpoints.append(Endpoint(protocol=protocol, host=host, port=port_number))
        return finding
