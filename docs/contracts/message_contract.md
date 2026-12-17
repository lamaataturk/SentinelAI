# ALL-1 (b) · Message contract

**Code:** `sentinelai/contracts/messages.py` · **Examples:** `fixtures/*.json` · **Store:** Lama's SQLite shared memory (L-2)

Agents never call each other. Each one writes its own message type to shared memory and reads the types it needs.

```
Detection Agent (Malak)       --Alert-------------> shared memory
Investigation Agent (Reem)    --IncidentUpdate----> shared memory
Response Agent (Omar)         --Assessment--------> shared memory
Orchestrator / analyst (Lama) --ReportRequest-----> shared memory --> Reporting Agent (Lama)
Response Agent / analyst      --ContainmentAction-> shared memory --> simulated enforcement layer
```

## Envelope (every message)

| Field | Type | Rule |
|---|---|---|
| `message_id` | str | Prefix by type: `alert-`, `incupd-`, `assess-`, `repreq-`, `contain-` |
| `message_type` | str | `Alert`, `IncidentUpdate`, `Assessment`, `ReportRequest` or `ContainmentAction` |
| `schema_version` | str | `"1.0"` |
| `created_at` | str | ISO 8601 UTC ending in `Z` |
| `producer` | str | Only the allowed writer for that type (see `PRODUCERS`) |
| `evidence_refs` | list[str] | `kind:id`, kind ∈ flow, alert, incident, assessment, rule, raw_log, technique, containment |

## Alert (Detection Agent; `ait_ids_loader` for AIT-ADS alerts)

`network`, `detector` (rf / rules / hybrid / ids), `first_seen`, `last_seen`, `host_ip`, **`src_ip`, `dst_ip`**, `src_port`, `dst_port`, `protocol`, `rf_score` (0–1 or null; the Detection Agent scores every flow, so its alerts always carry one, also when only a rule fired; IDS alerts have null), `rule_hits` (list), `ids_source` (wazuh / suricata / aminer, for ids only), `signature`, `user`, `hostname`, `summary`.

IP rule (v1.0, amended 23 Nov): Detection Agent alerts always need `src_ip` and `dst_ip`. IDS alerts from AIT-ADS keep every IP their source record has; the authors' CSV export has only the IP of the host that raised the alert, so for those `host_ip` is required and `src_ip`/`dst_ip` may be null. No IP present in the input is ever dropped.

Other rules: rf and hybrid alerts need a score; rules and hybrid alerts need a rule hit; every alert cites at least one flow, raw log or rule.

Optional, added 13 Dec 2026 (older alerts stay valid): `context` {score 0–1, threshold 0–1, model, factors [{feature, description, value, effect}]}, written by the opt-in contextual alert policy (`docs/research/agent_intelligence_upgrade.md`). Detector `context` = raised by host/DNS context only (neither the RF threshold nor a rule fired); such alerts need `rf_score` and `context`.

Optional, added 14 Dec 2026 (older alerts stay valid): `rules` {version (int ≥ 1), set_id, adaptive (bool), thresholds {rule ID: value}, values {rule feature: the flow's value}}: the rule-threshold version that was in force when the alert was raised, written by the streaming Detection Agent (`sentinelai/detection/adaptive.py`). The version points into the threshold log (`rule_threshold_log` table, `GET /api/rules/history`).

## IncidentUpdate (Investigation Agent)

`incident_id` (`inc-…`), `version` (goes up with each update), `status`, `network`, `alert_ids`, `entities` {ips, hosts, users}, `start_time`, `end_time`, `link_reasons` [{alert_id, linked_to, shared_entity, gap_seconds, strength}], `candidate_techniques` [{technique_id, name, support, evidence_refs}], `stage_hypotheses` [{stage, support, evidence_refs}], `confidence`, `uncertainty_notes`.

Rules: support is strong / weak / unmapped. Any technique that is not unmapped needs evidence. Stages are the seven Kill Chain stages in `KILL_CHAIN_STAGES`.

## Assessment (Response Agent)

`incident_id`, `incident_version` (the version it judged), `severity` (Low / Medium / High / Critical), `policy_rule_id`, `severity_reasons`, `recommendations` [{action, reason, technique_id, requires_human_approval}], `review_status` (pending / approved / rejected).

Rule: `requires_human_approval` is always `true`. The system only advises. The Response Agent also refuses, in code, any recommendation that would change systems (block, isolate, delete, disable …).

Optional, added 13 Dec 2026: `triage` {kind `model_estimate`, priority 1–3, assessment likely_attack / uncertain / likely_benign_noise / not_estimated, expected_attack_share {estimate, low, high}, reasons [{kind, text, evidence_refs}], …}. Advisory only: it never changes `severity`.

Optional, added 13 Dec 2026: `risk` {kind `evidence_assessment`, category confirmed_malicious / high_confidence_suspicious / insufficient_evidence / unclassified, evidence_confidence, potential_impact, missing_telemetry, reasons [{kind, text, evidence_refs}], …}. `confirmed_malicious` needs analyst-reviewed (strong) evidence. It never changes `severity`.

## ReportRequest (orchestrator or analyst)

`incident_id`, `assessment_id`, `requested_by_reason`, `format` (markdown / html).

## ContainmentAction (Response Agent; analyst for undo / confirmation), added 14 Dec 2026

Backward-compatible: a bundle without ContainmentAction messages is still valid, and no older message changed.

`network`, `incident_id`, `incident_version`, `assessment_id` (the Assessment it acts on), `action_id` (`act-…`, stable per incident, action and target), `action` (log_only / raise_monitoring / rate_limit_dns / block_ip / isolate_host / alert_immediately), `operation` (apply / hold / revert), `target` {kind host / ip / none, value IP or null}, `severity` (copied from the Assessment), `catalogue_rule` (e.g. `CONTAIN-HIGH-BLOCK-SOURCE`), `technique_ids`, `reason`, `undo` (how to undo it), `simulated` (**always true**), `reversible` (**always true**), `requires_confirmation`, `analyst` (null for the Response Agent), `responds_to` (the `contain-` message an analyst message undoes or confirms; null for the Response Agent).

Rules:
* Only the **simulated** enforcement layer is changed (tables in the shared-memory file). The validator refuses `simulated: false` and `reversible: false`.
* An automatic action (`producer` response_agent, operation apply or hold) cites its `assessment:` and at least one `alert:`, `flow:` or `raw_log:`.
* `hold` = waiting for the analyst (isolating a critical asset); it must have `requires_confirmation: true`. Only the Response Agent holds.
* `revert` (undo or decline) is written only by an `analyst`. An analyst message names the message it answers in `responds_to` and cites it as `containment:<id>`.
* Bundle checks: the assessment exists and is for the same incident and version; the severity equals the assessment's; `responds_to` exists and is about the same `action_id`.

## Checking your output

```
python scripts/check_contracts.py --messages my_output.json
```

It prints every problem, including references that point to messages that don't exist.
