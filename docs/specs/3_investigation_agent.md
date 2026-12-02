# Spec · Investigation Agent (knowledge-based)

**Owner:** Reem (correlation) with Omar (framework mapper) · **Tasks:** R-1 to R-6, O-1, O-3, O-7 · **Slides:** 12–15

> Built and evaluated (24 Nov). Code: `sentinelai/investigation/`. Results and decisions: `docs/investigation/results.md`.

| | |
|---|---|
| **Goal** | Group related alerts into one possible incident and say what it may mean |
| **Observes** | Alerts: IPs, hosts, users, times, rule hits; ATT&CK subset and Kill Chain table |
| **State** | Open incidents with their alerts, entities, link reasons, versions |
| **Decision policy** | Link a new alert to an open incident only if (1) it shares an IP, host or user, (2) the gap is ≤ 45 minutes, and (3) the order makes sense. Otherwise start a new incident. Being close in time alone is never enough. |
| **Actions** | Writes a new `IncidentUpdate` version with candidate techniques, stage guesses and uncertainty |
| **Reads** | `Alert` |
| **Writes** | `IncidentUpdate` |
| **Autonomy limit** | Says "possible", never "confirmed"; takes no action |

## Rules (in order)
1. **Merge bursts:** same alert type on the same host, < 60 s apart → one group (capped at 10 min). Groups keep every IP.
2. **Routine filter:** an alert type seen in ≥ 6 of the 10-minute slots of the first 24 h is routine, unless > 3× its busiest normal slot (a spike). Routine groups never start or extend incidents.
   **Exception (2 Dec 2026):** a Detection Agent alert type whose rule hits are O-1 evidence for an ATT&CK technique (`R-MANY-PORTS-5MIN` → T1595, `R-DNS-*` → T1048) is never routine on the baseline alone. Such groups stay in incidents, marked `baseline_persistent`, and the IncidentUpdate says so in `uncertainty_notes`. RF-only detector alerts and all IDS alerts are filtered exactly as before. `CorrelationConfig(keep_detector_technique_evidence=False)` restores the old behaviour.
3. **Link on shared evidence:** shared host or IP, gap ≤ 45 min.
4. **Order check:** a step whose Kill Chain stage comes before a stage the incident already reached is still linked, but weak and marked `out_of_order`.
5. **Long-gap joins:** shared host or IP, gap > 45 min and ≤ 24 h, and the later incident's earliest stage comes strictly after the earlier one's latest stage. Always weak, marked `long_gap`.

## Link strength
- **strong**: shared host or IP and a gap of 5 minutes or less, in Kill Chain order (or stage unknown)
- **weak**: a gap over 5 minutes, an out-of-order step (Rule 4), or a long-gap join (Rule 5)

Incident confidence: **low** = one alert group (or routine), **medium** = has a weak link, **high** = only strong links.

## Framework mapping (Omar's mapper)
- Evidence → candidate technique, support strong / weak / unmapped
- Technique → possible Kill Chain stages (not one-to-one)
- ATT&CK subset: T1595, T1190, T1505.003, T1059, T1048, T1548.003 (added for privilege escalation; Omar to review)
- The agent hands the mapper "suspected" (weak) observations from a fixed table of IDS alert names (`sentinelai/investigation/knowledge.py`), chosen by meaning, never by which alerts fire during attacks. A stage observation is given only when a second, different alert type in the same incident supports the same technique.

## Evaluation
- Grouping against the AIT-ADS answers (exact attack labels inside attack-phase windows). Tuned on russellmitchell, santos, shaw; final test once on fox, harrison, wardbeck, wheeler, wilson.
- Final test: 100% of attack alerts kept, 1.4% of normal-time alerts kept, 99.9% of the attack in one incident, purity 0.998, 0 contract problems.
- Mapping agreement on the demo scenarios (small set, not a general accuracy claim): scenario 1 and 2 meet all their written predictions.

## Why Rule 2 has an exception (evidence, 2 Dec 2026)
Rule 2 assumes the first 24 h of a capture are normal. On the AIT Netflow data that is false: on **all 8 networks** the DNS exfiltration starts inside the first 24 h (on six of them within the first 8 seconds) and runs for 2–4 days before the other attack steps. With version 2 of Rule 2, every exfiltration alert of the Detection Agent was "routine" (fox: 14,663 attack alerts silently dropped; santos: 12,861).

Why not a smarter baseline: on santos (validation), the exfiltration host and two hosts labelled benign produce the same detector alert type with identical behaviour (about 550 bytes and 2 packets per DNS flow, about 19 DNS flows per 5 minutes, active for the same 55 h from the start). On the test networks, 50–88% of the "benign DNS" flows the model flags go to the exfiltrating host and have the same size as the exfiltration (`docs/specs/2_detection_agent.md`). No time or volume rule can separate them, and a rule tuned to do so would be tuned to labels, not evidence.

The exception therefore uses what an alert type *means*: Rule 2 was designed and evaluated (R-6) for recurring IDS signature noise, and that behaviour is unchanged (scenario 2's hourly monitoring scan stays routine). A detector alert that is evidence for a technique is not silenced because it was already happening when monitoring started; that is exactly the low-and-slow case.

Measured on santos (validation, used to design this): attack alerts routine-filtered 12,861 → 0; non-routine incidents 7 → 25; all 25 rated Low. Cost: benign alerts kept 49 → 30,789, because `R-DNS-LARGE-QUERY` has low precision (0.295 on validation) and its false positives are now visible as Low incidents instead of being dropped. Regression tests: `tests/test_r2_routine_baseline.py`.

On the five test networks (evaluated once, after the design; final run with the size rule tuned across the non-test networks): alerted attack flows in an incident fox 99.997%, wardbeck 99.99%, wheeler 100%, wilson 99.8%, harrison 74.6%; over all five 93.2% (318,433 of 341,638), against 81.2% before. **Harrison is not solved**: its exfiltration averages 397 bytes, under the size rule (450), so only the Random Forest flags it and 23,104 attack alerts stay routine-filtered. Extending the exception to RF-only alerts was rejected because it would also keep thousands of benign RF alerts (wheeler: 21,537). Full table: `docs/integration_checklist.md`.

## Live mode (ALL-3): `InvestigationAgent.run(message, memory)`
`sentinelai/investigation/live.py` is the orchestrator adapter. The correlation rules above are unchanged; the adapter feeds them from shared memory.

| Step | What happens |
|---|---|
| Input | One `Alert` from the orchestrator. Non-Alert or contract-invalid messages raise `ValueError` (the orchestrator logs them and retries). |
| Table | `alerts_frame()` turns every stored Alert of that network into the correlation table. Detection Agent alerts (`rf` / `rules` / `hybrid`): machine = flow `src_ip`, alert type = `Detection Agent: <rule IDs>` or `Detection Agent: Random Forest`, `src_ip`/`dst_ip` kept. IDS alerts (`ait_ids_loader`): read back exactly as `alert_message()` wrote them. |
| Stage order | Detection alert types get their Kill Chain position from the same O-1 table (`detection_rule_ids`): `R-MANY-PORTS-5MIN` → reconnaissance, `R-DNS-*` → actions on objectives. Rules 4 and 5 therefore also work on detector alerts. |
| Mapping | The O-3 mapper receives the **original** Alert messages (`incident_updates(..., alert_messages=...)`), so detector `rule_hits`, `rf_score` and `flow:` references reach it. Rebuilding them as IDS alerts (the batch path) would drop that evidence. |
| T1048 from detector rules | `dns_rule_match="any"` (default, decided 2 Dec 2026: one DNS rule gives **weak** T1048) or `"all"` (the original O-3 rule, both DNS rules). See `docs/frameworks/o3-mapper.md`. |
| Reviewed evidence | `reviewed_observations` / `add_reviewed_observations()` take analyst-reviewed `EvidenceObservation`s (e.g. `alternative_exfiltration_verified`). IDS signatures and detector hits alone never produce them. |
| Output | Incident ID `inc-<network>-<12 hex of SHA-256 of the earliest alert ID>`. A new `IncidentUpdate` is written only when an incident is new or its content changed (`version + 1`, message ID `incupd-<network>-<hex>-v<version>`). An incident that disappears on re-investigation (e.g. merged by Rule 5) gets a final `closed` version naming where its alerts went. |
| Idempotence | Re-running on the same alerts writes nothing, so a restarted orchestrator never duplicates messages. Within one orchestrator pass the network is investigated once; later Alerts of the same pass are skipped as already included. |

Real-data run: `python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model outputs/malak_random_forest.joblib` (results in `docs/integration_checklist.md`).

## Tests
`tests/test_h7_end_to_end.py` runs this adapter with the real Detection, Response and Reporting agents (H-7); `tests/test_r2_routine_baseline.py` covers attacks from the first second, low-and-slow exfiltration, normal DNS/IDS noise, warm-up, empty and incomplete captures, and mixed traffic.
`tests/test_r1_loader.py`, `test_r3_correlation.py`, `test_r4_scenarios.py`, `test_r5_incident_updates.py`: loader keeps answers out; repeats within 60 s merge, longer gaps split, endless streams capped; routine type filtered, spike kept; same host close → linked strong; different hosts close → separate; gap > 45 min → separate; 10-min gap → weak; shared attacker IP links two hosts; wrong order → kept but weak; long-gap join only to a later stage with a shared host/IP within 24 h; messages follow the contract; both demo scenarios.
