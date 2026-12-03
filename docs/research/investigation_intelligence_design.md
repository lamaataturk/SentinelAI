# Investigation intelligence layer: design (Research Phase 2)

Date: 3 Dec 2026. Branch: `reem/dashboard-original` (uncommitted). Companion documents:
[robust_behavioral_baselines.md](robust_behavioral_baselines.md) (Phase 1, which baseline and why) and
[../evaluation/investigation_quality_evaluation.md](../evaluation/investigation_quality_evaluation.md)
(Phase 4, whether the findings help).

## 0. Starting point (what was actually in the repository)

The research brief listed earlier results: a flow-level Isolation Forest at F1 0.509 / recall 0.369 /
FPR 0.015, mDNS making up 71% of its false positives, a 15-minute host-window model (window F1 0.109,
flow F1 0.365), and 38,449 anomaly signals grouped into 34 behavioural findings on fox.
**None of this exists in the repository or on any branch of `lamaataturk/SentinelAI`** (checked on
3 Dec 2026: every branch fetched and searched for the numbers, for `IsolationForest`, `mDNS`, host
windows and finding grouping). There was no finding-grouping implementation and no findings endpoint
to inspect. Those numbers are therefore treated as unverified and are **not** used anywhere below.

What could be verified:

| Brief statement | Source in the repository | Verified |
|---|---|---|
| Random Forest F1 0.864, recall 0.960, PR-AUC 0.743 | `docs/evaluation/model_comparison.md` (test networks) | yes |
| Tuned rules F1 0.645 | `docs/specs/2_detection_agent.md` | yes |
| ~28% attacks in training data | recomputed: russellmitchell + shaw = 28.2% of 830,303 flows | yes |
| ~87 training hosts | recomputed: 40 + 47 source IPs | yes |
| An Isolation Forest exists | only the benign-trained one in `compare_model_families.py` (test F1 0.504, recall 0.814, FPR 0.261) | different numbers |
| Opening a database creates empty tables | `SharedMemory`, `ReviewStore`, `metadata._connect` all ran `CREATE TABLE` on open | yes, now fixed |

Everything in this phase was rebuilt from the AIT NetFlow archives (Zenodo 13168643, MD5s checked).

## 1. Goal and principle

The detection layer (Random Forest + three rules) already finds most labelled attack flows on unseen
networks. The investigation layer should not add a second stream of alerts. It should tell an analyst:
what else is unusual around an incident, whether existing detections already explain it, and what
remains uncertain. Every output therefore carries its evidence and says what kind of knowledge it is.

## 2. Components

```
features_<net>.csv.gz ──► behavior.host_windows ──► window scorer (label-free, trained on train nets)
          │                                               │ score + robust z per feature
          │                                               ▼
          ├──► Detection Agent decision (RF ∨ rules) ──► findings.build_findings ──► findings_<net>.json
          │         (alert IDs per flow)                  (runs of anomalous windows per host,
          │                                                overlap with alerts, category)
          ▼                                               ▼
   IncidentUpdate + Alerts (shared memory, read-only) ──► workflow.investigate_incident ──► API / dashboard
```

| Module | Role | Reads labels? |
|---|---|---|
| `sentinelai/investigation/behavior.py` | service groups, flow and 15-min host-window features (incl. two past-only graph features), five robust scorers, label-free iterative trimming | never |
| `sentinelai/investigation/findings.py` | groups anomalous windows into findings, links alerts/incidents, assigns a category | refuses a frame with label columns |
| `sentinelai/investigation/workflow.py` | ten-step investigation record for one incident version | never |
| `scripts/research_robust_baselines.py` | Phase 1/5 experiments | evaluation and contamination conditions only |
| `scripts/evaluate_investigation_findings.py` | Phase 4 metrics | joined after the findings are built |
| `sentinelai/platform/service.py`, `api.py` | `GET /api/findings`, `GET /api/findings/{id}`, `GET /api/incidents/{id}/investigation` | never |
| `sentinelai/dashboard/views/findings.py`, `incidents.py` | "Behavioural Findings" page; "Investigation" tab | never |

## 3. Behavioural pattern discovery (Phase 2A)

Only NetFlow-supported features are used. Per source host and 15-minute window:

| Feature | Pattern it captures |
|---|---|
| `flows` | abnormal communication frequency |
| `distinct_dst_ports` | destination-port diversity, repeated scanning |
| `distinct_dst_hosts` | fan-out, host discovery |
| `bytes_total`, `packets_total`, `mean_bytes_per_flow` | volume changes |
| `mean_duration_s` | short probing vs long sessions |
| `dns_flows`, `local_discovery_flows`, `udp_share` | protocol mix (DNS bursts, discovery chatter) |
| `new_dst_host_share`, `new_dst_port_share` | repeated connections to new destinations; change in communication neighbourhood (graph, past-only) |

Sustained deviations come from grouping consecutive anomalous windows (Section 5). "Behaviour before an
alert" is measured as the lead time between a host's first anomalous window and its first alert
(evaluation document, Section 6).

## 4. Temporal and graph analysis (Phase 2B/C)

* **Sliding/adjacent windows:** findings bridge one quiet window, so a run of activity split by a lull
  stays one finding. Persistence = number of windows; recurrence = several findings on the same host
  with the same top deviation (counted as redundancy in the evaluation).
* **Before/after alerts:** the workflow states, as a hypothesis, when unusual behaviour on incident
  hosts starts before the first alert or continues after the last one. It never states causality.
* **Across hosts:** "peer prevalence" counts how many active hosts show the same deviation signature
  (dominant service, top feature, direction) in the same window. A pattern on many hosts at once is
  more likely routine; one on a single host is more specific.
* **Graph:** a full communication graph per network was examined in a lightweight way: per-host
  fan-out and port diversity ranks over the capture, and the past-only "new destination" shares above.
  A GNN was **not** built: there are 40–65 hosts per network, no labels for edges or subgraphs, no
  sequence labels, and host identities do not transfer between networks, so there is no defensible
  supervised graph task. The evaluation reports whether the simple graph features add anything.

## 5. Findings and novelty categories (Phase 2D, Phase 3)

A finding = one host's run of windows whose score is at or above the threshold chosen on santos.
Fields (all filled from data; none invented):

| Field | Content |
|---|---|
| `finding_id` | `fnd-` + 12 hex of SHA-256(network, host, start) — stable across runs |
| `kind` | always `behavioral_anomaly` (never an alert) |
| `source_host`, `destinations`, `services` | top destination hosts/ports with flow counts, service-group mix |
| `time_window` | start, end, number of windows, `sustained` (≥ 2 windows) |
| `supporting_flows`, `evidence_refs` | every flow of the host in those windows, as `flow:<flow_id>` |
| `behavior` | the peak window's features and its top three robust deviations (feature, robust z, direction) |
| `anomaly_score` | peak score and the threshold |
| `alert_refs`, `detection_overlap` | IDs of Detection Agent alerts on supporting flows, share alerted, by detector and rule |
| `incident_refs` | incidents containing those alerts (empty when none; never guessed) |
| `category`, `category_reason` | see below |
| `confidence`, `uncertainty` | derived from persistence, peer prevalence, score margin; NetFlow-only caveat always present |
| `investigation_status` | `unreviewed` (analyst review stays in the separate review store) |
| `model` | behaviour version, scorer name, findings-config fingerprint, training networks, detection bundle |

Not included on purpose: severity, ATT&CK technique, kill-chain stage, attack name. The brief asks for
an incident ID and version per finding; a finding can relate to zero or several incidents, so it keeps
`incident_refs` and the workflow gives the version-specific view.

Categories (rules fixed in `FindingsConfig` before evaluation; based on evidence relationships only):

| Category | Rule |
|---|---|
| `explained_by_alerts` | ≥ 80% of supporting flows already alerted |
| `overlaps_alerts` | > 5% and < 80% alerted |
| `insufficient_evidence` | ≤ 5% alerted, one window, < 20 flows |
| `unusual_likely_benign` | ≤ 5% alerted, same signature on ≥ 25% of the active hosts in that window |
| `unexplained_suspicious` | ≤ 5% alerted, otherwise |

"Unexplained suspicious" means *no detection covers it*, not *attack*.

## 6. Investigation workflow (Phase 6)

`investigate_incident(incident_version, its_alerts, findings, reviews)` runs the ten steps of the brief
and returns statements, each typed as one of: `observed_fact`, `verified_detection`,
`model_observation`, `statistical_deviation`, `hypothesis`, `analyst_conclusion`. Hypotheses are
template sentences with `status: to_check` and a concrete check; they never name a technique or attack.
The workflow writes nothing: the message log stays append-only and incident versions are untouched. No
language model is used, so nothing can be invented; if an LLM is added later it should only rephrase
these typed statements and must keep their evidence references.

## 7. API and dashboard (Phase 7)

New, additive endpoints (existing ones unchanged):

* `GET /api/findings?network=&category=&host=&limit=&offset=`: findings with 50-item reference previews,
  totals, counts per category and a notice that findings are not alerts.
* `GET /api/findings/{finding_id}`: one finding with every evidence and alert reference.
* `GET /api/incidents/{incident_id}/investigation?version=`: the workflow record.

Findings are read from `behavioral_findings.json` next to the database, or from `SENTINELAI_FINDINGS`.

Dashboard: a **Behavioural Findings** page (dashed violet frame and a "Behavioural finding (not an
alert)" badge, distinct from alert colours) answering what/host/when/why/which flows/already
explained/uncertain/next step, with the full flow list one click away; and an **Investigation** tab on
the incident page listing each statement with its kind badge.

## 8. Database safety (brief Section 10)

Root cause: constructors ran `CREATE TABLE IF NOT EXISTS`, and `sqlite3.connect` creates missing files.
Fix (`sentinelai/platform/sqlite_access.py`): reads use SQLite's read-only URI mode and return "nothing
stored" for a missing file or table; schema is created only by `initialize()` or the first write.
`scripts/init_demo.py` now calls `ReviewStore(...).initialize()` explicitly. Tests in
`tests/test_db_read_safety.py` check that reads create no file, add no table and change neither the
bytes nor the modification time of an existing database.

## 9. Phase 3 additions

Details and measurements: `docs/evaluation/phase3_evaluation.md`. Everything in §1–§8 still holds.

* **Findings on real agent output.** `scripts/build_live_findings.py` builds findings from the Alert
  messages and IncidentUpdates a four-agent run actually stored (read-only), so `alert_refs` and
  `incident_refs` are real IDs; `detection_context()` aligns stored alerts to flows and uses the latest
  version of each incident. On the test networks the result is identical to Phase 2's recomputed findings.
* **Alert ↔ finding correlation** (`sentinelai/investigation/evidence_links.py`): relations `direct`
  (shared flow), `same_host_time`, `target_host_time`; strength with supporting and conflicting reasons;
  rejections counted by reason (other network, outside time span, hub host computed network-wide, too
  weak). Victim-side `target_host_time` links are capped at "weak" (decided on santos). Evidence types:
  `direct_evidence`, `correlated_evidence`, `model_observation`, `hypothesis`, `analyst_conclusion`.
* **Workflow v2** (`investigation-workflow-2.0`): the ten steps are now receive incident, linked alerts,
  linked findings, missing evidence, timeline, repeated behaviour, conflicting evidence, attack
  indicators, hypotheses with counter-evidence, and a workflow summary with an uncertainty level. The six
  statement kinds are unchanged; the summary is a `hypothesis` (status `workflow_summary`), never an
  `analyst_conclusion`. Duplicate evidence is counted once; missing alerts, a missing findings file and
  unavailable telemetry are reported. All Phase 2 output keys are kept.
* **Telemetry registry**: `TELEMETRY_SOURCES` lists NetFlow (available) and eight sources AIT does not
  have; each unavailable one is stated as unknown. A new source is enabled with `available_telemetry`.
* **API**: `/api/findings` sorting (`start|score|flows|unalerted`), `sustained` and `incident_id`
  filters; `/api/findings/{id}?max_refs=&refs_offset=` paging; `/api/findings/{id}/alerts` (links).
  Malformed findings files are reported as an error, never served. Investigations, hubs and links are
  cached per message count.
* **Dashboard**: findings pagination, sort and filters, a linked-alerts table per finding; the
  Investigation tab shows the summary card, linked counts, repeated/conflicting evidence, the timeline,
  attack indicators and telemetry availability.
* **No LLM.** A possible later use is described in `docs/research/llm_assistant_proposal.md`; nothing
  of it is implemented.
