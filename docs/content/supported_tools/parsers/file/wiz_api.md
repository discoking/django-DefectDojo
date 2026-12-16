---
title: "Wiz API Scan"
description: "Import Wiz issues and vulnerability findings fetched from the Wiz GraphQL API into DefectDojo"
toc_hide: true
---

The Wiz API Scan parser reads the JSON the [Wiz connector](/get_started/open_source/api_connectors/) fetches from the Wiz GraphQL API. It is meant to be fed by the connector, not exported by hand.

## Link To Tool

- [Wiz](https://www.wiz.io/)
- [Wiz API documentation](https://docs.wiz.io/)

## Supported File Types

A JSON array. Each element has a `_kind` of `issue` (a Wiz issue) or `vulnerability` (a Wiz vulnerability finding), followed by the fields of the GraphQL node. A file with an unknown `_kind`, or one that is not a JSON array, is rejected with an error. An empty array imports zero findings.

### Sample Scan Data

Sample scans can be found in the [sample scan data folder](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/wiz_api).

### Default Deduplication Algorithm

`unique_id_from_tool`, taken from the Wiz `id` of each issue or vulnerability finding.

## Field Mapping

| Wiz field | Finding field | Notes |
| --- | --- | --- |
| `id` | unique_id_from_tool | Verbatim |
| issue `sourceRule.name` / vulnerability `name` | title | Followed by ` - <asset name>` when the asset is known |
| issue `sourceRule.description` / vulnerability `CVEDescription` | description | Followed by a summary of the asset (name, type, platform, region, subscription) |
| issue `severity` / vulnerability `vendorSeverity` | severity | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`; `INFORMATIONAL` and any other value map to `Info` |
| `status` | active, is_mitigated | `RESOLVED` and `REJECTED` are inactive; `RESOLVED` is also mitigated |
| issue `sourceRule.resolutionRecommendation` / vulnerability `remediation` | mitigation | Vulnerabilities without `remediation` use `Upgrade to <fixedVersion>` |
| vulnerability `name` | vulnerability_ids | Only when it starts with `CVE-` |
| vulnerability `version` | component_version | |
| vulnerability `fixedVersion` | fix_available | |
| vulnerability `hasCisaKevExploit` | known_exploited | |
| vulnerability `score` | cvssv3_score | |
| vulnerability `link` | references | |
| issue `createdAt` / vulnerability `firstDetectedAt` | date | |
| asset cloud platform, region; issue project names | tags | |

The default severity is `Info` when Wiz reports none.
