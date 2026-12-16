---
title: "API connectors (Wiz, Tenable.io)"
description: "Pull findings from the Wiz and Tenable.io APIs into DefectDojo on a schedule, without exporting files by hand"
draft: false
weight: 5
audience: opensource
---

Connectors fetch findings from a vendor's API on a schedule and import them through the normal importer. The first run creates a Test in the connector's Engagement. Every later run reimports into that Test, so findings the vendor no longer reports are closed and findings that return are reactivated.

If a run fails, for example because the vendor is unreachable or rejects the credentials, nothing is closed: the previous findings stay as they are and the failure is recorded on the connector.

## Supported tools

| Connector type | Scan type | Credentials | Default API URL |
| --- | --- | --- | --- |
| `wiz` | [Wiz API Scan](/supported_tools/parsers/file/wiz_api/) | `client_id`, `client_secret` | `https://api.us1.app.wiz.io/graphql` |
| `tenable_io` | [Tenable.io API Scan](/supported_tools/parsers/file/tenable_io_api/) | `access_key`, `secret_key` | `https://cloud.tenable.com` |

All vendor URLs must use `https://`.

## Settings

| Field | Meaning |
| --- | --- |
| `label` | A name for the connection. Unique per connector type. |
| `engagement` | Engagement the Test is created in. |
| `run_as` | User the imports are attributed to. Defaults to the user creating the connector. |
| `environment` | Environment name, created if missing. Default `Production`. |
| `minimum_severity` | Findings below this severity are not imported. |
| `schedule_hours` | 6, 12 or 24. A task checks every 15 minutes which connectors are due. |
| `enabled` | Disabled connectors are skipped by the schedule. |
| `config` | Vendor options, below. |

Credentials are accepted on create and update only. They are stored encrypted and are never returned by the API.

### `config` options

Wiz: `datasets` (`["issues", "vulnerabilities"]`, both by default), `project_id`, `auth_url` (default `https://auth.app.wiz.io/oauth/token`; use your tenant's identity provider URL if different), `audience` (default `wiz-api`).

Tenable.io: `severities` (a list of `info`, `low`, `medium`, `high`, `critical`), `num_assets` (assets per export chunk, default 500). Only `OPEN` and `REOPENED` findings are exported.

## UI

Open **API Connectors** in the configuration section of the sidebar (`/connectors`). From there you can add and edit connectors, test the connection, run one now, see the run history of each connector, and jump to the Test it imports into. Secret fields are never filled in on the edit page: leave them empty to keep the stored credentials, or enter the whole key pair to replace them.

## REST API

Connectors are managed with API v2. Every action, reads included, needs a superuser or staff user, or a user who has been granted the matching `view_connector`, `add_connector`, `change_connector` or `delete_connector` permission, because connectors hold vendor credentials. The same permissions control the UI page.

```bash
curl -X POST https://dojo.example.com/api/v2/connectors/ \
  -H "Authorization: Token $TOKEN" -H "Content-Type: application/json" \
  -d '{"label": "prod", "connector_type": "tenable_io", "engagement": 1,
       "credentials": {"access_key": "...", "secret_key": "..."}}'
```

- `POST /api/v2/connectors/{id}/test_connection/` checks the credentials without importing anything.
- `POST /api/v2/connectors/{id}/run/` queues a run now, ignoring the schedule and the `enabled` flag.
- `GET /api/v2/connector_runs/?connector={id}` lists past runs with their counts and errors.

## Operations

- Celery beat and a Celery worker must be running; the schedule is the `run-due-connectors` beat entry.
- A run that has not finished after 6 hours is considered dead and can be claimed again. Two workers never run the same connector at once.
- Fetched records are written to a temporary file rather than held in memory.

## Limitations

- The Wiz GraphQL documents follow Wiz's public schema documentation and have not been run against a live tenant here; a schema error from Wiz is shown as the run's error.
- Locations of cloud resources are recorded in the description and tags, not as Locations.
