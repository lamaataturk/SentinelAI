# Normalized telemetry evidence contract (schema 1.0)

Telemetry records are append-only rows in the same SQLite file as SentinelAI's agent messages. They are not `Alert` messages and do not change the Detection, Investigation, Response, or Orchestrator message contracts. `IncidentUpdate` remains immutable and versioned.

## Available source data

The repository currently contains AIT TCP and UDP NetFlow archives and processed feature tables for eight networks. The archives contain only `tcp_complete.csv`, `tcp_nocomplete.csv`, and `udp_complete.csv`. No DNS resolver, web/WAF, endpoint, authentication, or firewall/proxy logs are present. `fox-reviewed` is a synthetic demonstration; its `review-*` references do not identify supplied log artifacts.

`NetflowFeatureAdapter` reads only the feature contract's identifier, flow, and window columns. It explicitly excludes `label` and `label_raw`. By default the CLI imports only flows cited by existing alerts. Other source types can be submitted using the normalized JSONL input contract below; vendor-specific parsers are not claimed or included.

## What the available NetFlow can establish

The supplied features establish that a flow was recorded between two IP/port endpoints at a time, with a transport protocol, duration, byte/packet counts, and five-minute source-host connection/port/host/DNS aggregates. Correlated flows can improve chronology and entity context. The current O-1/O-3 mapping may produce only the already-defined scanning or DNS-exfiltration hypotheses when their alert and evidence conditions are met; generic flow records do not create techniques or stages.

Flow metadata does not show HTTP request content, resolver answer semantics, process execution, file writes, login outcomes, privilege changes, or the content/value of transferred data. It therefore cannot establish exploitation, persistence/web-shell installation, command execution, credential use, lateral movement, or successful Actions on Objectives by itself. Those gaps need corresponding web/WAF, DNS resolver, endpoint, authentication, or firewall/proxy source records and source-specific reviewed mappings. None of those source-native log sets is present in the repository today.

## Common fields

Every JSONL line is one object with:

| Field | Meaning |
|---|---|
| `schema_version` | `"1.0"` |
| `event_id` | Stable ID unique within `provenance.source_id` |
| `source_type` | `netflow`, `dns_resolver`, `web_waf`, `endpoint`, `authentication`, `firewall_proxy` |
| `event_type` | One of the source's namespaced event types defined in `sentinelai/contracts/evidence.py` |
| `observed_at` | Source event time as UTC ISO 8601 ending in `Z` |
| `network` | SentinelAI network key |
| `host_id`, `hostname` | Host identifiers when the source has them |
| `src_ip`, `dst_ip`, `src_port`, `dst_port` | Normalized network endpoints when available |
| `identifiers` | String IDs such as `alert_id`, `flow_id`, `session_id`, `request_id` |
| `attributes` | Allowlisted, source-specific fields; label/ground-truth fields are rejected |
| `provenance` | Required `origin`, `source_id`, `record_id`, `verification_status`; optional artifact reference and SHA-256 |
| `ingested_at` | Set by the ingestor if omitted |

Source-specific normalized `attributes` fields:

* NetFlow: `duration_s`, `bytes`, `packets`, `bytes_per_packet`, `protocol`, and the five `win5_*` features.
* DNS resolver: `query_name`, `query_type`, `response_code`, `answers`, query/response byte counts, resolver, client process, transaction ID.
* Web/WAF: method, request host/path, status, WAF rule/action, request ID, byte counts, user agent, content type.
* Endpoint: action, process/parent, file path/hash, user, command line/hash.
* Authentication: user, action/result, auth method, session, interface, privilege.
* Firewall/proxy: action, policy, hostname/URL, byte counts, session, direction, application.

`origin` is `raw_telemetry`, `source_alert`, `analyst_observation`, `synthetic_demo`, or `unverified_legacy`. `verification_status` is `verified` or `unverified`. Runtime ingestion rejects `synthetic_demo`. The mapper excludes synthetic and unverified observations. Existing IDS alert messages are cited as `alert:<message_id>` with `source_alert` provenance; they are never mislabeled as raw log artifacts. Raw generic events are correlated as context only; no generic event automatically maps to ATT&CK. Strong findings still require analyst-reviewed, verified observations and the existing O-1 evidence requirements.

## Correlation and idempotency

Correlation uses exact `alert_id`/`flow_id` identifiers first. Otherwise it requires same network, a shared host/IP, and event time within 15 minutes of an incident interval. A late event is retained and marked `delayed_match`; matches to multiple incidents are `ambiguous`. Neither outcome merges incidents or changes an agent message. Repeated identical `(source_id, event_id)` content is idempotent; conflicting content for that key is rejected.

CLI: `python scripts/ingest_telemetry.py --db <shared.db> --jsonl <normalized.jsonl>` or `--netflow-features <features.csv.gz> --network fox`.
