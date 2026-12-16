---
title: "Tenable.io API Scan"
description: "Import Tenable.io vulnerability export data fetched from the Tenable.io API into DefectDojo"
toc_hide: true
---

The Tenable.io API Scan parser reads the JSON the [Tenable.io connector](/get_started/open_source/api_connectors/) fetches from the Tenable.io vulnerability export API (`/vulns/export`). To import a Tenable CSV or Nessus file instead, use the [Tenable Scan](/supported_tools/parsers/file/tenable/) parser.

## Link To Tool

- [Tenable.io](https://www.tenable.com/products/tenable-io)
- [Export vulnerabilities API](https://developer.tenable.com/reference/exports-vulns-request-export)

## Supported File Types

A JSON array of vulnerability objects, each with at least a `plugin` object. A file that is not a JSON array, or that has records without `plugin`, is rejected with an error. An empty array imports zero findings.

### Sample Scan Data

Sample scans can be found in the [sample scan data folder](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/tenable_io_api).

### Default Deduplication Hashcode Fields

By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- title
- vuln_id_from_tool

The title carries the plugin name, the host and the port, so the same plugin on two hosts, or on two ports of one host, stays two Findings. Severity is not hashed because Tenable can change it between exports.

## Field Mapping

| Tenable.io field | Finding field | Notes |
| --- | --- | --- |
| `plugin.name`, `asset.fqdn` / `hostname` / `ipv4` / `ipv6`, `port` | title | `<plugin name> (<host>:<port>/<protocol>)`; the port is omitted when it is 0 or absent |
| `plugin.id` | vuln_id_from_tool | Verbatim |
| `plugin.synopsis`, `output` | description | |
| `plugin.description` | impact | |
| `plugin.solution` | mitigation | |
| `severity` | severity | `critical`, `high`, `medium`, `low`, `info`; any other value maps to `Info` |
| `state` | active, is_mitigated | `OPEN` and `REOPENED` are active; `FIXED` is mitigated |
| `plugin.cve` | vulnerability_ids | |
| `plugin.cvss3_base_score`, `plugin.cvss3_vector.raw` | cvssv3_score, cvssv3 | |
| `vpr.score` | severity_justification | |
| `plugin.see_also`, `plugin.id` | references | |
| `first_found` | date | |
| host and port | endpoint or location | Only when the record has a host |

The default severity is `Info` when Tenable reports none. `Finding.service` is deliberately left unset, because the reimporter treats it as an import-level scope.
