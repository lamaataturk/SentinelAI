# SentinelAI: final system architecture

The diagram, the message table and the storage table are in **`docs/architecture.md`**, which is drawn from the code and is not repeated here. This page adds what the final validation established about the **boundaries** between components: who may change what, and which test enforces it.

## 1. Pipeline

```
AIT NetFlow → features (past 5-min host windows) → Detection Agent ─Alert─▶ Investigation Agent ─IncidentUpdate─▶ Response Agent ─Assessment─▶ Orchestrator ─ReportRequest─▶ Reporting Agent → Markdown report
                                                     │                                          
                        behavioural findings (offline, read-only on the stored alerts) ──▶ investigation workflow (per incident, on demand) ──▶ API (read-only) ──▶ dashboard
```

* The agents communicate only through one SQLite message table (`platform/shared_memory.py`).
* The Orchestrator delivers each message.
* A handler that raises is recorded and retried; this is shown by the integrity check `agent_failure_reported_and_recovered`.

## 2. Boundaries (what each part may and may not do)

| Component | May | May not | Enforced by |
|---|---|---|---|
| Detection Agent | write `Alert` with RF score and rule hits | read labels; see IP addresses as model inputs | label columns dropped before scoring (`run_live_pipeline.py`); feature contract |
| Investigation correlation (`investigation/correlation.py`) | group alerts into incidents, suggest techniques as **weak** hypotheses | read findings, links or labels | it takes only the alert table; `test_agent_boundaries.py` |
| Behavioural findings (`build_live_findings.py`) | describe deviations, cite alerts on their own flows | raise alerts, change incidents or severity | separate JSON file; integrity checks `finding_*` |
| Alert-to-finding links (`investigation/evidence_links.py`) | propose links with a level (strong, moderate or weak) | link through hub hosts; reach "moderate" by target host alone | `test_phase3_evidence.py` (hub hosts); `test_phase3_real_data.py` (target-host links are always weak on the real runs) |
| Investigation workflow (`investigation/workflow.py`) | quote the incident, label every statement by kind, cite evidence | change the incident, alerts or findings; add techniques; treat weak links as support; write analyst conclusions | `test_agent_boundaries.py`, `test_investigation_agent_eval.py` |
| Response Agent | assign severity by policy O-4; recommend, advice only | act on hosts; reach High without reviewed evidence | `severity_audit.md`; policy tests |
| Reporting Agent | write reports whose claims are tagged `[Incident:]` / `[Assessment:]` | make claims that are not tagged | report consistency check (6 of 6) |
| Human analyst (API review endpoints) | record decisions, which become `analyst_conclusion` | — | `test_only_recorded_human_reviews_become_analyst_conclusions` |
| API and dashboard | read databases with `mode=ro` | create tables on read | `test_db_read_safety.py`; integrity check `original_database_unchanged` |

## 3. Evidence classes

The six statement kinds are `observed_fact`, `verified_detection`, `model_observation`, `statistical_deviation`, `hypothesis` and `analyst_conclusion`. They are defined in `architecture.md` ("Evidence the platform keeps apart").

The final validation added one rule. A finding reached only through weak links is named as such ("weak link(s) only … a lead to check"), and it never counts as behavioural support (`investigation_agent_evaluation.md` §12.2).

## 4. Confidence fields (two different meanings)

| Field | Meaning | Dashboard label |
|---|---|---|
| `incident.confidence` | how firmly the alerts are linked to each other | "Link confidence", explained as "not whether it is an attack" |
| `finding.confidence` | how unusual the behaviour is | "Anomaly confidence" |

Neither field is the probability of an attack: 19 of the 22 high-link-confidence incidents are benign (`investigation_agent_evaluation.md`).

## 5. Reproduction

`scripts/reproduce_final_validation.py` runs the whole chain into a new folder. It refuses `outputs/final_live`, `outputs/phase3` and any folder that is not empty. Its docstring explains why databases differ byte-wise between runs while the IDs and metrics do not.
