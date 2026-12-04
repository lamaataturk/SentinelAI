# Research Phase 3: evidence correlation, four-agent integration and validation

Phase 2 results and definitions are kept unchanged in the three Phase 2 documents; where Phase 3
changes how a Phase 2 number should be read, that document has a "Phase 3 update" section pointing here.
Each section separates **verified** results (measured, with the command that reproduces them) from
**hypotheses** (not tested).

All outputs are under `outputs/phase3/` (git-ignored). Data: AIT NetFlow (Zenodo 13168643), split
H-6: train russellmitchell + shaw, validation santos, test fox, harrison, wardbeck, wheeler, wilson.

## 0. Architecture after Phase 3

```
features_<net>.csv.gz ──(labels dropped)──► Detection Agent (RF + 3 rules) ──Alert──► SharedMemory (SQLite, append-only)
                                                                                         │
                     Orchestrator ── Alert ──► Investigation Agent ── IncidentUpdate ────┤
                                  ── IncidentUpdate ──► Response Agent ── Assessment ────┤
                                  ── Assessment ──► ReportRequest ──► Reporting Agent ───┘
                                                                                         │ read-only (mode=ro)
build_live_findings.py: window LOF (fit on train, no labels) + STORED alerts/incidents ──► behavioral_findings.json
                                                                                         │
evidence_links.py: alert ↔ finding links (direct / same_host_time / target_host_time, strength, reasons)
workflow.py v2: 10-step investigation record (typed statements, timeline, conflicts, conclusion+uncertainty)
                                                                                         │
API (FastAPI, read-only) ──► Dashboard (Streamlit): Findings page, Investigation tab
```

No agent was added. Findings are a read-only evidence layer: they write no message and never change
an incident, severity or assessment.

## 1. Reproduction of Phase 2 (verified)

| Check | Result |
|---|---|
| Tests before any Phase 3 change | 367 passed (`outputs/phase3/tests_before.log`) |
| `research_robust_baselines.py` | every CSV byte-identical except the fit-time column of `flow_validation.csv`; `decision.json` identical except `decided_at` |
| `evaluate_investigation_findings.py` | `metrics.csv`, `category_quality.csv`, `attack_coverage.csv`, `lead_time.csv`, `category_summary.csv` and all six `findings_<net>.json` byte-identical |
| `compare_model_families.py` | RF F1 0.8645 (P 0.786, R 0.960, PR-AUC 0.743), IF F1 0.504, as documented |
| Findings built from the **stored** alerts of the live runs | identical to Phase 2 findings (same 178 IDs on fox, same alert refs, categories, evidence) |

## 2. Four-agent integration on real data (3C, verified)

`run_live_pipeline.py` ran all four agents on each test network and santos (labels removed before
the Detection Agent). Then `build_live_findings.py` built findings from the stored alerts and incidents,
and `verify_four_agent_integration.py` checked 20 properties per run.

| network | flows | alerts | incidents | attack flows alerted | benign flows alerted | alerts in no incident | findings (with incident) | contract errors | checks |
|---|---|---|---|---|---|---|---|---|---|
| fox | 351,908 | 107,775 | 36 | 66,723 / 71,173 | 41,052 | 7,130 | 178 (4) | 0 | 20/20 |
| harrison | 437,659 | 114,201 | 15 | 91,111 / 100,352 | 23,090 | 24,302 | 114 (1) | 0 | 20/20 |
| wardbeck | 390,224 | 72,847 | 27 | 19,550 / 20,175 | 53,297 | 7,746 | 114 (2) | 0 | 20/20 |
| wheeler | 536,206 | 177,717 | 23 | 109,043 / 112,570 | 68,674 | 11,636 | 133 (23) | 0 | 20/20 |
| wilson | 629,553 | 139,624 | 32 | 54,950 / 61,540 | 84,674 | 2,191 | 276 (18) | 0 | 20/20 |
| santos (val.) | 288,537 | 53,029 | 23 | 18,782 / 18,785 | 34,247 | 0 | 121 (10) | 0 | 20/20 |

All incidents are Low severity (as the severity audit already documented).

What the 20 checks verify (all passed on every network checked):

* **Alert IDs preserved**: each alert ID is `alert-<sha256(flow_id)[:16]>` of its own flow reference;
  every flow reference exists in the feature file; `rule:` references equal `rule_hits`.
* **ML scores preserved**: the stored `rf_score` equals the bundle's probability recomputed for that
  flow (max abs difference 3.3e-16 on fox). Rules-only alerts carry the RF score too.
* **Incident links valid**: every incident alert ID resolves, versions are 1..n, every Assessment points
  at a stored (incident, version), every ReportRequest at an Assessment.
* **Finding IDs and refs**: unique IDs; every `alert_ref` is a stored alert of the same network, every
  `incident_ref` a stored incident, every `evidence_ref` a flow; `alert_refs` equal the stored alerts on
  the finding's flows.
* **Sources distinguishable**: one ID prefix and one producer per message type (`alert`/detection_agent,
  `incupd`/investigation_agent, `assess`/response_agent, `repreq`/orchestrator); findings are `fnd-`,
  kind `behavioral_anomaly`, and never stored as messages.
* **Idempotent**: on a disposable copy, a restarted Detection Agent wrote 0 alerts and a restarted
  Orchestrator 0 messages (107,883 → 107,883 on fox). Linking is identical under input reordering.
* **Agent failure**: on a new disposable database (first 20,000 fox flows) a Response Agent that fails
  once is reported per message (1 error, type IncidentUpdate); the other incidents are assessed; the next
  run completes it; a restart adds nothing; no duplicate assessment.
* **Missing evidence**: the workflow on the largest incident with half its alerts and no findings file
  reports 26,466 missing alerts and "findings unavailable", and raises uncertainty to high.
* **Read-only**: every database is byte-identical (SHA-256) after the checks, after the API/dashboard
  session and after the findings build.

Process note: while snapshotting databases I once passed the fresh fox database as the snapshot
script's output path, overwriting that just-created run file. It was my own run output; I deleted it
and re-ran the pipeline, which produced the same 107,775 alerts and the same incident IDs (deterministic).

## 3. Alert ↔ finding correlation model (3D, verified)

`sentinelai/investigation/evidence_links.py`, label-free. Relations, strongest first:

* `direct`: the finding's supporting flows contain the alert's flow (strength 1.0).
* `same_host_time`: alert source = finding host, alert time within the finding span ± 15 min. Base 0.40,
  +0.25 inside the span (+0.10 only within the margin), +0.15 same service group (−0.15 mismatch),
  +0.10 alert destination among the finding's top destinations, −0.05 hub destination.
* `target_host_time`: finding host = alert destination, in time. Base 0.20, capped below "moderate".

Conflicts lower strength: peer-wide finding (−0.20), single-window few-flow finding (−0.10). Rejected:
other network (IPs are per network), outside the time span, through a hub (a host contacted by ≥ 25% of
the sources and ≥ 5 hosts, computed network-wide), below 0.25. Every link carries its supporting and
conflicting reasons; rejections are counted by reason. Evidence types stay apart: `direct_evidence`,
`correlated_evidence`, `model_observation`, `hypothesis`, `analyst_conclusion`.

**Design decision made on santos (validation) before judging test networks.** On santos, `target_host_time`
links were 99% "mixed" (alert flow attack, finding benign or the reverse). AIT labels mark attacker-side
flows only, so a victim's own reaction is labelled benign and this relation cannot be validated with these
labels; it was capped at "weak" on santos. Test networks were then evaluated once.

Evaluation (`scripts/evaluate_evidence_links.py`, labels joined after linking). A link is *consistent*
when both sides are attack with the same attack label, or both benign.

| relation / level (5 test networks pooled) | links | consistent |
|---|---|---|
| direct / strong | 297,065 | 99.7% |
| same_host_time / strong | 18,836 | 96.2% |
| same_host_time / moderate | 285 | 67.0% |
| same_host_time / weak | 782 | 12.7% |
| target_host_time / weak | 45,863 | 5.3% |

Strength is ordered as intended: strong ≫ moderate ≫ weak. Per network (accepted links): fox 90.9%,
harrison 97.8%, wardbeck 54.9%, wheeler 83.6%, wilson 99.4% consistent; wardbeck is low because of
victim-side weak links. Baselines: "same host, any time" makes 2,235,413 links (6× more, 46% of them
benign-benign noise); "same host ± margin" is 99.3% consistent but gives no strength, no reasons and
no service/hub checks. Rejected candidates are 6% consistent (mostly hub links), so the rejections
remove noise rather than signal. A real bug was found by the tests and fixed: direct links by flow ID
ignored the network.

## 4. LOF across network-level configurations (3A, verified)

`scripts/research_lof_network_validation.py`: 3 rotations of the non-test networks (fit on two without
labels, threshold on the third by F1), 6 flow variants and 4 window variants, scored on the 5 test
networks; also a fully label-free threshold (99th percentile of fit-network scores). Rotation
"fit russellmitchell+shaw / threshold santos" is the Phase 2 configuration and **reproduces it exactly**
(window F1 0.529, flow P 0.976 R 0.538 F1 0.694).

Means over 3 rotations × 5 networks (std across networks; 95% t-interval over the 5 network means):

| variant (validation-F1 threshold) | P | R | F1 (std, CI) | PR-AUC (std) | FPR |
|---|---|---|---|---|---|
| flow LOF by service, k=35 (Phase 2) | 0.760 | 0.680 | 0.650 (0.144, 0.47–0.83) | 0.851 (0.148) | 0.059 |
| flow LOF global, k=35 | 0.773 | 0.683 | 0.638 (0.135) | 0.879 (0.086) | 0.072 |
| flow LOF by service, k=60 | 0.790 | 0.721 | 0.686 (0.103) | 0.881 (0.086) | 0.066 |
| flow LOF by service, k=20 | 0.684 | 0.719 | 0.656 (0.174) | 0.806 (0.232) | 0.074 |
| flow LOF by service, 50k sample | 0.694 | 0.724 | 0.652 (0.173) | 0.812 (0.234) | 0.085 |
| flow LOF by service, benign-only reference | 0.499 | 0.805 | 0.586 (0.191) | 0.629 (0.250) | 0.151 |
| window LOF k=35 (Phase 2) | 0.234 | 0.708 | 0.306 (0.071) | 0.355 (0.096) | 0.155 |
| window LOF k=20 / k=60 | 0.25 / 0.27 | 0.71 | 0.32 / 0.33 | 0.40 / 0.39 | 0.15 |

Per test network, flow LOF by service (mean over rotations): fox F1 0.686 / PR-AUC 0.922, harrison
0.790 / 0.947, wardbeck 0.444 / 0.600, wheeler 0.763 / 0.950, wilson 0.566 / 0.836.

Verified conclusions:

1. **Ranking is stable, thresholds are not.** Flow PR-AUC stays 0.81–0.90 in every rotation, but a
   threshold chosen on shaw gives FPR 0.15 (flow) and 0.41 (window) on the test networks, versus 0.002
   when chosen on santos. Phase 2's precision of 0.976 depends on the santos threshold.
2. **Service stratification is not supported under rotation**: global LOF has equal or higher PR-AUC
   (0.879 vs 0.851) with lower spread. This corrects Phase 2's "service stratification is justified"
   for LOF ranking (it still holds for MAD/quantile scorers, Phase 2 §4.6).
3. **A benign-only reference is worse** (PR-AUC 0.629) than the contaminated fit. Not explained;
   *hypothesis:* attack modes in the fit set raise LOF density near attack-like benign traffic of
   other networks less than expected. Needs a dedicated experiment before any claim.
4. **Window LOF is weak as a detector** (F1 0.31 ± 0.07, PR-AUC 0.36), as Phase 2 already said; it is
   kept only as the source of investigation findings, where its value is measured below.
5. Label-free p99 threshold: flow F1 0.76 (better than the validation threshold on average) but the
   benign-only variant collapses to F1 0.23, so it is not a safe default either.

## 5. Finding quality on the real runs (3B, verified)

`scripts/evaluate_finding_quality.py` on the five test runs (labels for evaluation only).

| metric | fox | harrison | wardbeck | wheeler | wilson |
|---|---|---|---|---|---|
| findings / sustained | 178 / 21 | 114 / 26 | 114 / 21 | 133 / 50 | 276 / 28 |
| precision (any attack flow) | 1.7% | 10.5% | 1.8% | 17.3% | 0.7% |
| precision, sustained | 14.3% | 7.7% | 4.8% | 40.0% | 3.6% |
| attack-flow coverage | 95.2% | 67.7% | 94.8% | 85.0% | 77.6% |
| attack hosts whose attack flows are in a finding | 3/7 | 2/7 | 2/5 | 3/4 | 2/5 |
| attack hosts with any finding (Phase 2 definition) | 7/7 | 6/7 | 5/5 | 4/4 | 5/5 |
| evidence complete / refs resolve | 100% / 100% | 100% / 100% | 100% / 100% | 100% / 100% | 100% / 100% |
| flows in two findings; same-host overlaps | 0; 0 | 0; 0 | 0; 0 | 0; 0 | 0; 0 |
| redundant (host, top deviation) repeats | 63% | 75% | 75% | 74% | 70% |
| host attribution / temporal consistency | 100% / 100% | 100% / 100% | 100% / 100% | 100% / 100% | 100% / 100% |
| service consistency (dominant service share) | 0.91 | 0.90 | 0.91 | 0.94 | 0.90 |
| fragmentation: findings per covered (host, attack) | 1.0 | 2.25 (max 11) | 1.0 | 2.82 (max 21) | 1.0 |
| incident links whose label matches the incident's | 2/4 | 1/1 | 3/3 | 24/24 | 4/18 |

Readings: provenance is complete and exact; there is no duplication of flows, but most findings repeat
an earlier (host, deviation) pair, so a per-host roll-up would cut the list by ~70%. **Correction to
Phase 2:** "27 of 28 attack hosts" counts hosts that have *any* finding; only 12 of 28 attack hosts have
their *attack* flows inside a finding. Coverage per attack step (pooled): host_discover_local 100%,
dns_brute_force 100%, host_discover_dmz 99.7%, service_scan 81.9%, data exfiltration 68.9%,
wpscan 43.9%, dirb_scan 24.9%, online_cracking 2.2%, single-command steps mostly 2 of 4–15 flows.
Wilson's incident links are mostly to benign-dominated incidents (4/18 label match).

## 6. The "14-minute delay" (3E, verified decomposition; no predictive claim)

`scripts/research_window_delay.py`: window length 5/10/15/30 min × boundary offset 0 / half a window;
same LOF (k=35, fit on train without labels), threshold re-chosen on santos per configuration; delays
per attack host from its first attack flow (onset). Alerts are available at the end of the first alerted
flow; a finding when its window closes.

| window | offset | window F1 | benign anomalous windows / network-day | median finding delay after onset | median alert delay | unalerted attack flows covered | findings (sustained) |
|---|---|---|---|---|---|---|---|
| 5 min | 0 | 0.379 | 238 | 3.8 min | 0.0 min | 21,516 | 3,080 (660) |
| 5 min | 2.5 | 0.329 | 166 | 2.4 min | 0.0 min | 184 | 2,370 (472) |
| 10 min | 0 | 0.505 | 55 | 7.3 min | 0.0 min | 370 | 1,186 (215) |
| 10 min | 5 | 0.472 | 73 | 5.4 min | 0.0 min | 1,741 | 1,354 (302) |
| 15 min | 0 (Phase 2) | 0.529 | 45 | 11.2 min | 0.0 min | 3,809 | 815 (146) |
| 15 min | 7.5 | 0.539 | 38 | 7.4 min | 0.0 min | 4,328 | 638 (132) |
| 30 min | 0 | 0.582 | 19 | 27.8 min | 0.0 min | 7,083 | 438 (69) |
| 30 min | 15 | 0.429 | 45 | 14.9 min | 0.0 min | 10,095 | 786 (269) |

Verified:

1. **Phase 2's "median −14.3 min" is a measurement artefact.** It is the median over 24 attack hosts of
   (first alert of any kind) − (first finding of any kind), whose values range from −117 h to +102 h:
   the two "first" events are usually unrelated. It is not a delay of findings behind the same activity.
2. **Measured from the attack onset**, alerts are effectively immediate (median 0.0 min: per-flow
   detection), while a finding is available only when its window closes: median delay ≈ 0.75 × window
   length (3.8 / 7.3 / 11.2 / 27.8 min). In 11 of the 12 attack hosts that get a finding at 15 min, the
   first attack window itself is anomalous; the delay is aggregation, not late detection.
3. **Why 16 of 28 attack hosts get no finding**: their first attack window is diluted (median 14% attack
   flows, score 0.38 × threshold); these are the few-flow command steps.
4. **Trade-off**: shorter windows cut the delay but raise false-positive windows 5× (5 min) and the
   counts are boundary-sensitive (5-min unalerted coverage 21,516 at offset 0 vs 184 at offset 2.5).
   Flagged attack hosts are stable across offsets (Jaccard 0.96–1.00).

*Hypothesis (not tested):* sliding windows evaluated every 5 minutes over a 15-minute span would keep the
15-minute false-positive burden with ~5-minute availability; this needs its own validation run.

## 7. Investigation workflow v2 (3F, verified on real incidents)

`investigate_incident` now runs the ten requested steps: receive incident; retrieve linked alerts;
retrieve linked findings (explicit alert-finding links with strength); identify missing evidence
(including each unavailable telemetry source); chronological timeline (alerts grouped per 15 min above
200 alerts; findings as `model_observation` events); repeated behaviour; conflicting evidence (peer-wide
findings, conflicting link reasons, detector disagreement, stored benign explanations, thin findings);
attack-indicator summary (from detections and the incident's own mapper output, labelled with source);
evidence-supported hypotheses with counter-evidence; and a workflow summary with an uncertainty level.

The six statement kinds are unchanged. The summary is kind `hypothesis`, status `workflow_summary`;
`analyst_conclusion` stays reserved for human decisions. Uncertainty is never "low" on NetFlow alone;
"medium" needs two independent sources agreeing on the same flows (hybrid alerts, or the baseline
flagging alerted flows) and no missing alerts. Duplicate alerts or findings give byte-identical output.

Real examples (fox):

* `inc-fox-77b7075fdda3` (52,931 alerts, 4 hosts): 6 findings on incident hosts; 50,138 direct links,
  2,091 same-host links, 6,548 weak victim-side links; repeated pattern "172.17.130.196 →
  R-MANY-PORTS-5MIN (port 443): 18,333 alerts in 3 periods"; hypothesis "behaviour started before the
  first alert" with counter-evidence that those findings are insufficient-evidence; summary uncertainty
  medium (hybrid alerts and direct behavioural corroboration).
* `inc-fox-7069eb174c71` (676 rules-only alerts, all benign by label): no finding, no corroboration;
  summary uncertainty **high** ("one detector only"). An earlier draft of the rule rated this medium; the
  corroboration requirement was a design principle, not tuned on labels.
* `inc-fox-14c5e37235ea` (1 RF alert): empty sections render as "Nothing here", uncertainty high.

Observation from the real data (not changed): `R-DNS-LARGE-QUERY` fires on ports 443 and 80 (633 and 43
alerts in the largest fox incident); the rule is not restricted to DNS ports.

## 8. Telemetry gaps (3H, verified)

The workflow carries an explicit `telemetry` map: `netflow` available; `dns_query_logs`, `http_logs`,
`process_telemetry`, `user_identity`, `endpoint_logs`, `file_activity`, `authentication_logs`,
`packet_payloads` unavailable, each listed in missing evidence as "unknown, not assumed". A test checks
that no user, process, URL or file value appears anywhere in the output. Adding a source later means
passing `available_telemetry=(...)` and a step that reads it; nothing else changes.

## 9. API and dashboard on real data (3G, verified in a browser)

API additions: `GET /api/findings` gains `sort=start|score|flows|unalerted`, `sustained`, `incident_id`;
`GET /api/findings/{id}` gains `max_refs`/`refs_offset` paging (the largest fox finding is 2.9 MB in full,
31 KB with 500 refs); new `GET /api/findings/{id}/alerts` (links with relation, strength, reasons,
rejections, missing refs). A corrupt or malformed findings file is reported (`error`), never served.

Browser test (built-in browser, fox live database, 1440×1000): Findings page (category counts, filters,
sort, page 2 of 4 "showing 51-100", empty state "No finding matches these filters", finding card,
linked-alerts table with direct/strong rows); Investigation tab on a 1-alert and on the 52,931-alert
incident (summary card, linked counts, all sections, grouped 22-event timeline, indicators, telemetry
badges). Findings stay visually distinct (dashed violet frame, "not an alert" badge, `model_observation`
evidence type in the timeline). Two bugs found this way and fixed: string `uncertainty_notes` were split
into characters (a Phase 2 bug on real data), and hub hosts were computed per request instead of
network-wide. All databases were byte-identical before and after the session.

## 10. Performance (3I, measured on an 8-CPU / 8 GB MacBook Air, other jobs running)

| step | fox | largest (wilson / wheeler) |
|---|---|---|
| four-agent pipeline, wall | 46 s, 1.25 GB RSS | 104 s (wilson), 1.98 GB RSS (wheeler) |
| detection / orchestrator / one report | 6.0 / 9.5 / 19.4 s | 18.3 / 29.2 / 42.0 s |
| findings build (fit + read store + build) | 1.5 + 2.8 + 16.6 s, 581 MB Python peak | 34.5 s build (wilson), 937 MB peak (wheeler) |
| alert-finding linking, whole network | 3.1 s (107,775 alerts) | |
| API: list findings / one finding (paged) | 6–33 ms / 29 ms | |
| API: investigation of the 52,931-alert incident | 3.8 s first, 0.05 s cached | |
| API: finding links (14,670-alert finding) | 4.8 s first, 6 ms cached | |
| integration checks (incl. restart re-run) | ~18 s re-run | |

No N+1 queries: alerts are read once per message count and cached; investigations, hubs and finding
links are cached per (message count, findings file). The remaining cost is Python per-alert work in
linking (~20 µs per candidate) and the pandas Arrow-string conversion of the alert table. Everything
reads the database through `mode=ro` connections.

## 11. Tests (3J)

* Before: 367 passed.
* After: **385 passed, 4 skipped, 0 failed** (default suite, synthetic), `outputs/phase3/tests_after.log`.
  New synthetic tests (`tests/test_phase3_evidence.py`, 18): direct vs correlated links, duplicate
  evidence, cross-network rejection, hubs (including subset linking with network-wide hubs), missing
  referenced alerts, label-free linking, detection context and latest incident versions, window offsets,
  10 workflow steps and kinds, duplicate-invariance, missing evidence, telemetry, string notes, large
  incident bounds, findings sort/filter/pagination, links endpoint, corrupt findings file.
* Real data (`tests/test_phase3_real_data.py`, 4, run with `SENTINELAI_REAL_DATA=1`): **4 passed**: refs
  resolve, strong links are never victim-side, large-incident investigation bounded, findings API on real
  data, and the database is unchanged after serving.
* No test was removed or weakened. The 4 skipped tests are the real-data tests in the default run.

## 12. Limitations

* One labelled dataset with scripted, repeating attacks; three non-test networks for rotation.
* AIT labels mark attacker-side flows only; victim-side relations cannot be validated.
* Window LOF findings have low precision (0.7–17% per network); their value is context (coverage,
  time extent, linkage), not discovery.
* Timings were measured with other experiments running; treat them as upper bounds.
* No analyst study; "usefulness" is measured by coverage and linkage, not time saved.

## 13. Reproduce

```bash
.venv/bin/python -m pytest -q
.venv/bin/python scripts/research_robust_baselines.py --out outputs/phase3/repro/baselines
.venv/bin/python scripts/evaluate_investigation_findings.py --baselines outputs/phase3/repro/baselines --out outputs/phase3/repro/findings
.venv/bin/python scripts/compare_model_families.py --out outputs/phase3/repro/model_families
.venv/bin/python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model outputs/detection_run/malak_random_forest.joblib --out outputs/phase3/live_fox
.venv/bin/python scripts/build_live_findings.py --db outputs/phase3/live_fox/sentinelai_live.db --features data/processed/features_fox.csv.gz
.venv/bin/python scripts/verify_four_agent_integration.py --run outputs/phase3/live_fox --features data/processed/features_fox.csv.gz
.venv/bin/python scripts/evaluate_evidence_links.py --networks santos --out outputs/phase3/links_santos
.venv/bin/python scripts/evaluate_evidence_links.py --out outputs/phase3/links
.venv/bin/python scripts/evaluate_finding_quality.py
.venv/bin/python scripts/research_lof_network_validation.py
.venv/bin/python scripts/research_window_delay.py
SENTINELAI_REAL_DATA=1 .venv/bin/python -m pytest -q tests/test_phase3_real_data.py
```

(The pipeline, findings and verification commands are repeated per network with its feature file.)

## Phase 4 update (4 Dec 2026): re-run counts

The chain was re-run on all six networks on another machine (`docs/evaluation/investigation_agent_evaluation.md`). All 20 checks pass on every network and every database stays byte-identical. The alert and incident counts differ slightly from the table in section 2: for example fox has 107,778 alerts and 35 incidents (here 107,775 / 36), and the test networks have 612,459 alerts in total (here 612,164). The re-run reproduces the M-6 confusion counts and the 2 Dec published integration run exactly. The runs in this document used a Detection bundle retrained on a different machine. The numbers above are kept as they were measured.
