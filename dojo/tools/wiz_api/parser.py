import json
import logging

from dateutil import parser as date_parser

from dojo.models import Finding

logger = logging.getLogger(__name__)

SEVERITY_MAPPING = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFORMATIONAL": "Info",
    "NONE": "Info",
}
INACTIVE_STATUSES = {"RESOLVED", "REJECTED"}


def _date(value):
    if not value:
        return None
    try:
        return date_parser.parse(value).date()
    except (ValueError, OverflowError):
        return None


def _asset_text(asset):
    if not asset:
        return ""
    lines = [f"**{label}:** {asset[key]}" for label, key in (
        ("Resource", "name"), ("Type", "type"), ("Cloud platform", "cloudPlatform"), ("Region", "region"),
        ("Subscription", "subscriptionName"), ("Subscription ID", "subscriptionExternalId"),
    ) if asset.get(key)]
    return "\n".join(lines)


def _asset_tags(asset):
    return [str(asset[key]) for key in ("cloudPlatform", "region") if asset and asset.get(key)]


class WizApiParser:

    """Parses the records the Wiz connector fetches from the Wiz GraphQL API (issues and vulnerability findings)."""

    def get_scan_types(self):
        return ["Wiz API Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Wiz API Scan"

    def get_description_for_scan_types(self, scan_type):
        return "JSON array of Wiz issues and vulnerability findings, as fetched by the Wiz connector."

    def get_findings(self, file, test):
        content = file.read()
        if isinstance(content, bytes):
            content = content.decode("utf-8")
        try:
            records = json.loads(content)
        except ValueError as exc:
            msg = "The file is not valid JSON. Expected the array of records written by the Wiz connector."
            raise ValueError(msg) from exc
        if not isinstance(records, list):
            msg = "Expected a JSON array of Wiz records."
            raise ValueError(msg)  # noqa: TRY004
        if not records:
            logger.info("Wiz API scan contains no records")
            return []

        findings = []
        for record in records:
            kind = record.get("_kind") if isinstance(record, dict) else None
            if kind == "issue":
                findings.append(self._issue(record, test))
            elif kind == "vulnerability":
                findings.append(self._vulnerability(record, test))
            else:
                msg = "A record has no recognised '_kind' (expected 'issue' or 'vulnerability')."
                raise ValueError(msg)
        return findings

    def _common(self, record, test, *, title, description, severity, asset):
        finding = Finding(
            test=test,
            title=title,
            description=description,
            severity=severity,
            unique_id_from_tool=record.get("id"),
            static_finding=False,
            dynamic_finding=False,
        )
        status = (record.get("status") or "").upper()
        finding.active = status not in INACTIVE_STATUSES
        finding.is_mitigated = status == "RESOLVED"
        finding.unsaved_tags = _asset_tags(asset)
        return finding

    def _issue(self, record, test):
        rule = record.get("sourceRule") or {}
        asset = record.get("entitySnapshot") or {}
        name = rule.get("name") or "Wiz issue"
        title = f"{name} - {asset['name']}" if asset.get("name") else name
        description = "\n\n".join(part for part in (rule.get("description"), _asset_text(asset)) if part) or name
        finding = self._common(
            record, test, title=title, description=description,
            severity=SEVERITY_MAPPING.get((record.get("severity") or "").upper(), "Info"), asset=asset,
        )
        finding.mitigation = rule.get("resolutionRecommendation")
        finding.date = _date(record.get("createdAt"))
        projects = [p["name"] for p in record.get("projects") or [] if p.get("name")]
        if projects:
            finding.unsaved_tags.extend(projects)
        return finding

    def _vulnerability(self, record, test):
        asset = record.get("vulnerableAsset") or {}
        name = record.get("name") or "Wiz vulnerability"
        title = f"{name} - {asset['name']}" if asset.get("name") else name
        parts = [record.get("CVEDescription") or record.get("description"), _asset_text(asset)]
        if record.get("detectionMethod"):
            parts.append(f"**Detection method:** {record['detectionMethod']}")
        if record.get("locationPath"):
            parts.append(f"**Location:** {record['locationPath']}")
        finding = self._common(
            record, test, title=title, description="\n\n".join(p for p in parts if p) or name,
            severity=SEVERITY_MAPPING.get((record.get("vendorSeverity") or "").upper(), "Info"), asset=asset,
        )
        if name.upper().startswith("CVE-"):
            finding.unsaved_vulnerability_ids = [name.upper()]
        finding.component_version = record.get("version")
        fixed = record.get("fixedVersion")
        finding.fix_available = bool(fixed) if fixed is not None else None
        mitigation = record.get("remediation") or (f"Upgrade to {fixed}" if fixed else None)
        finding.mitigation = mitigation
        finding.references = record.get("link")
        finding.known_exploited = bool(record.get("hasCisaKevExploit"))
        score = record.get("score")
        if isinstance(score, (int, float)):
            finding.cvssv3_score = float(score)
        finding.date = _date(record.get("firstDetectedAt") or record.get("detectedAt"))
        return finding
