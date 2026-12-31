# SentinelAI

A hybrid Random Forest + four-agent prototype for cyber threat detection and explainable incident analysis (Intelligent Agents course project).

Team: Reem Abubakr · Habiba Hashem · Omar Akram · Lama Hassan · Malak Elaidi

SentinelAI is an **academic, defensive decision-support prototype**. It never changes a real network: it never blocks real traffic, changes a real firewall or carries out a recommendation by itself.

**Changed on 14 Dec 2026:** the system was advice only. Now, after the Response Agent rates an incident's severity, it also **acts automatically on a simulated enforcement layer** (a containment table, mock firewall and mock blocklist in the shared-memory file), with human override: every action is reversible, logged with its reason and evidence, undoable on the dashboard, and isolating a critical asset waits for the analyst. Recommendations are still advice that a human approves or rejects. See [Live mode](#live-mode-replay-adaptive-rules-containment-timing).

---

## Live presentation

Double-click `Start-SentinelAI.bat`. It offers to install missing packages, and the browser opens the sign-in page (the first time: the page that creates the administrator). Accounts in the cloud: [`docs/SUPABASE_SETUP.md`](docs/SUPABASE_SETUP.md). Steps, script and fallback: [`docs/PRESENTATION_GUIDE.md`](docs/PRESENTATION_GUIDE.md). How the login, Live Monitor and capture control work: [`docs/LIVE_PLATFORM.md`](docs/LIVE_PLATFORM.md). With `--respond firewall` on a lab network, the block of the one named device is real, on this laptop only.

---

## Run the dashboard on real data

After the live pipeline has run (`scripts/run_live_pipeline.py`, output in `outputs/final_live/<network>/`):

```
python scripts/run_platform.py --network fox
```

Any test network works (fox, harrison, wardbeck, wheeler, wilson). This is live mode on that network's real agent output, with `flow:` references checked against its feature file; no demo banner is shown. Stop any running copy first: the launcher refuses ports that are already in use.

## Live mode: replay, adaptive rules, containment, timing

Added 14 Dec 2026. **The AIT data are recorded Netflow records, not packets.** Live mode *replays* those recorded flows as a stream: one record at a time, in start-time order, with its event timestamp, at real speed or a speed-up. It is not live packet capture.

```
python scripts/run_live.py --network fox --speed 60          # one hour of capture per minute
python scripts/run_live.py --network fox --speed 60 --start 2022-01-18T00:00Z --end 2022-01-19T00:00Z
python scripts/run_live.py --synthetic --speed 600           # SYNTHETIC flows, no data needed
python scripts/run_platform.py --network fox --runs outputs/live_stream   # watch it (second terminal)
```

Flows come from `data/raw/ait/downloads/<network>_netflows.zip` (exact times) or, if absent, `data/processed/features_<network>.csv.gz`; the model from `--model` (default `outputs/malak_random_forest.joblib`). Output in `outputs/live_stream/<network>/`: `sentinelai_live.db`, `reports/` (incident and containment reports), `live_summary.json`, `latency_results.md`.

| Step | What happens | Code |
|---|---|---|
| Replay | `FlowReplayer` emits recorded flows in start-time order at `--speed` (1 = real time, 60, `max`) | `sentinelai/streaming/replay.py` |
| Detection, per flow | window features computed incrementally with the past-only `FlowFeatureExtractor` (identical to the batch build, tested), RF score, rules with the thresholds in force; the alert is written at once and records the rule version | `sentinelai/detection/stream.py` |
| Adaptive rules | thresholds follow clean per-host baselines and analyst feedback, inside hard bounds and step limits, never learning from flagged flows; every change is a logged version; reset on the dashboard. The RF is not retrained | `sentinelai/detection/adaptive.py`, `docs/specs/2_detection_agent.md` |
| Event-driven agents | a dispatcher woken by every new message carries it through Investigation, Response and Reporting without waiting for a batch | `sentinelai/platform/live.py` |
| Containment | after severity (unchanged policy), catalogue actions per severity and technique on the simulated layer; undo / confirm by the analyst; a short containment report per incident | `sentinelai/response/containment.py`, `docs/specs/4_response_agent.md` |
| Low → higher | Low incidents with a supported technique are watched (non-disruptive); an analyst who checked the real log confirms the technique (dashboard, API or `scripts/apply_reviewed_evidence.py`), the incident is re-investigated and re-rated by the unchanged policy, and containment escalates | `sentinelai/platform/review_escalation.py` |
| Timing | event, ingest, detection, alert, incident, assessment, containment and report times; latency per incident with mean, p50, p95 | `sentinelai/platform/timing.py` |

Disable parts with `--no-adaptive` or `--no-containment`. Critical assets: `--asset-inventory inventory.json` (`{"fox": {"ip:192.168.x.y": "critical"}}`).

Feature correlation of the 11 model features (Pearson, Spearman, label, heatmaps): `python scripts/feature_correlation.py --model outputs/malak_random_forest.joblib`, explained in `docs/evaluation/feature_correlation.md`.

Weighted voting and stacking against RF OR rules, training against test results, ROC curves, class distribution and time plots: `docs/evaluation/fusion.md`. OR stays the default; `--decision-policy fusion --fusion-model configs/fusion/vote.json` uses a weighted vote instead.

## Quick start (demo with fixtures)

```
pip install -r requirements.txt
python scripts/check_platform_env.py     # confirms packages + modules (prints READY)
python scripts/init_demo.py              # builds the demo database from fixtures/ (safe to repeat)
python scripts/run_platform.py           # starts API + dashboard; Ctrl+C stops both
```

| | Address |
|---|---|
| Dashboard | http://127.0.0.1:8501 |
| API | http://127.0.0.1:8000 |
| API docs (interactive) | http://127.0.0.1:8000/docs |

Both servers bind to `127.0.0.1` only. To start them separately (two terminals):

```
python -m sentinelai.platform.api
python -m streamlit run sentinelai/dashboard/app.py
```

Run the tests:

```
python -m pytest
```

> **Demo data is synthetic.** The demo database is built from `fixtures/*.json`. Every page of the dashboard shows a "DEMONSTRATION DATA" banner while this data is loaded. Fixture Random Forest scores are hand-written values, not measured model output.

---

## Shared project commands (ALL-1 to ALL-5, data pipeline)

```
python scripts/make_fixtures.py      # rebuild the example data
python scripts/check_contracts.py    # check data and messages against the contracts
python scripts/build_features.py --data-dir data/raw/ait/downloads --networks all   # H-5: AIT zips -> data/processed/
python scripts/run_malak_pipeline.py --data data/processed --train-networks russellmitchell,shaw --validation-networks santos --test-networks fox,harrison,wardbeck,wheeler,wilson   # M-1..M-6 (slide 17)
python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model outputs/malak_random_forest.joblib   # ALL-3 live run
python scripts/evaluate_detection.py      # confusion matrices per test network, recall per attack type (saved models, no refit)
python scripts/lono_model_selection.py   # validation-only model check, leave one non-test network out
```

| Task | Where |
|---|---|
| ALL-1 Contracts | `sentinelai/contracts/features.py`, `sentinelai/contracts/messages.py`, `docs/contracts/` |
| ALL-2 Fixtures | `fixtures/` (see `fixtures/README.md`), built by `scripts/make_fixtures.py` |
| ALL-3 Integration | `scripts/check_contracts.py`, `docs/integration_checklist.md` |
| ALL-4 Specs | `docs/specs/` (one per person) |
| ALL-5 Demo | `docs/demo_runbook.md` |
| Data pipeline (Habiba) | `sentinelai/data/`, `scripts/build_features.py`, `docs/data/` |

---

## Architecture

```
 Detection Agent ──Alert──────────┐
 Investigation Agent ──IncidentUpdate──┐      SQLite shared memory (one file)
 Response Agent ──Assessment──────────┼──►  ┌─────────────────────────────┐
 Orchestrator/analyst ──ReportRequest─┤      │ messages        (agents, L-2)│
 Response Agent/analyst ─ContainmentAction┘   │ sim_* tables (simulated layer)│
                                             │ human_reviews   (L-6)        │
 Reporting Agent ◄── ReportRequest           │ platform_meta   (L-6)        │
   └─► reports/<request_id>.md               └──────────────┬──────────────┘
                                                            │ SharedMemory / ReviewStore
                                       FastAPI backend (sentinelai/platform/api.py)
                                                            │ HTTP (JSON)
                                       Streamlit dashboard (sentinelai/dashboard/)
```

* Agents never call each other. They exchange the five message types of `sentinelai/contracts/messages.py` through shared memory (`ContainmentAction` added 14 Dec 2026).
* The dashboard talks **only** to the API; it never opens the SQLite file.
* The API reads agent messages through `SharedMemory`, generates reports only through the existing `ReportingAgent`, validates only through the existing `EvidenceValidator`, and writes nothing to the `messages` table except analyst `ReportRequest`s and analyst `ContainmentAction`s (undo / confirm on the simulated layer).

### The four agents

| Agent | Owner | Writes | Where | Status in this repo |
|---|---|---|---|---|
| Detection | Malak | `Alert` | `sentinelai/detection/` | Merged; evaluated on the real AIT feature files (H-6 split), results in `docs/specs/2_detection_agent.md` |
| Investigation | Reem | `IncidentUpdate` | `sentinelai/investigation/` | Merged; batch pipeline on AIT-ADS alerts and live adapter `InvestigationAgent.run(message, memory)` (`live.py`) |
| Response | Omar | `Assessment`, `ContainmentAction` | `sentinelai/response/` | Merged, has `run(message, memory)`; containment on the simulated layer with a `ContainmentEngine` |
| Reporting | Lama | report files | `sentinelai/reporting/` | Merged (L-4, L-5) |

ATT&CK / Kill Chain knowledge base and mapper (Omar): `sentinelai/frameworks/`.

## Ground rules
- **IP addresses are never dropped** from features, alerts or incidents. They are context (windows, linking, reports), **not model inputs** (`docs/contracts/feature_contract.md`).
- Agents talk only through shared memory, using the five message types.
- No agent reads `label`/`label_raw` at runtime.
- All recommendations are advice only (`requires_human_approval = true`).
- Containment acts only on the simulated layer: every `ContainmentAction` must be `simulated` and `reversible`, cite its evidence, and can be undone by the analyst.
- A contract changes only in a pull request that updates code, docs and fixtures together and is seen by all five.

---

## Lama's tasks (L-1 to L-6)

### L-1 Repository and project setup
Repository layout, `requirements.txt`, `pytest.ini` (`pythonpath = .`, `testpaths = tests`), `.gitignore`, contract checker (`scripts/check_contracts.py`).

### L-2 SQLite shared memory: `sentinelai/platform/shared_memory.py`

| Method | Description |
|---|---|
| `SharedMemory(db_path)` | Opens/creates the database (table `messages(message_id PK, message_type, created_at, producer, body JSON)`, index on `message_type`). |
| `write(message)` | Validates against the contract and stores. Invalid messages and duplicate IDs are rejected. |
| `read(message_type=None)` | All messages, or one type, in insertion order. |
| `get(message_id)` | One message or `None`. |
| `latest_incident(incident_id)` | The `IncidentUpdate` with the highest `version`. |

Messages are never updated or deleted.

### L-3 Orchestrator: `sentinelai/platform/orchestrator.py`
A scheduler, not an agent. `run_once()` routes new messages: `Alert` → Investigation, `IncidentUpdate` → Response, `Assessment` → creates one `ReportRequest` per assessment, `ReportRequest` → Reporting. Each agent implements `run(self, message, memory)`. Processed IDs are kept in memory (a restart reprocesses; agents are written to be idempotent). An agent passed as `None` is skipped and its messages wait for a later run. If an agent fails on a message, the error is logged and listed under `errors` in the result, the other messages carry on, and the failed message is retried on the next run.

### L-4 Reporting Agent: `sentinelai/reporting/reporting_agent.py`
`ReportingAgent(output_dir, flow_ids=None).run(report_request, memory)` writes `<output_dir>/<request_id>.md`. It refuses to write a report if evidence validation fails or if the assessment does not belong to the latest incident version. Sections: overview, timeline, detection evidence (IPs, RF score, rule hits), possible ATT&CK techniques, possible Kill Chain stages, severity, recommendations (advice only), uncertainty, benign explanations, human review, evidence validation. Every statement cites the message it comes from. An incident with more than `detail_limit` alerts (default 50) gets grouped sections (timeline per period, evidence per alert type, hosts) and every alert with all its references in `<request_id>.evidence.csv`; smaller incidents keep the per-alert format.

### L-5 Evidence traceability: `sentinelai/reporting/traceability.py`
`EvidenceValidator().validate(memory, flow_ids=None)` runs `validate_bundle` on every stored message, then checks incident alert references, finding evidence, human-approval flags and report request consistency. Returns `{"valid", "messages_checked", "errors", "flow_references_checked"}`.

### L-6 FastAPI backend + Streamlit dashboard

| File | Purpose |
|---|---|
| `sentinelai/platform/config.py` | Settings from environment variables; separate demo and live files |
| `sentinelai/platform/metadata.py` | `platform_meta` table: where the data came from (`fixtures` / `agents`) |
| `sentinelai/platform/reviews.py` | `ReviewStore`: append-only human review log |
| `sentinelai/platform/service.py` | Read model used by the API (reuses SharedMemory, ReportingAgent, EvidenceValidator, O-1 knowledge base) |
| `sentinelai/platform/api.py` | FastAPI app (`create_app(settings)`) |
| `sentinelai/dashboard/` | Streamlit app (`app.py`), HTTP client, theme, six pages in `views/` |
| `scripts/init_demo.py` | Builds the demo database from fixtures and generates demo reports |
| `scripts/run_platform.py` | Starts API + dashboard together |
| `scripts/check_platform_env.py` | Environment check |
| `.streamlit/config.toml` | Dark theme, `127.0.0.1` binding, usage statistics off |

---

## API reference

All responses are JSON. Lists are `{"items": [...], "total": n}`. Errors are `{"detail": "..."}` (422 adds `"errors"`). Unexpected errors return `500 {"detail": "internal server error"}` without stack traces.

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Liveness, mode, data source |
| GET | `/api/system` | Mode, data source, demo flag, message count, flow evidence, warnings |
| GET | `/api/stats` | Dashboard figures: alerts, distinct incidents, versions, severity (current assessments of latest versions), detectors, alert activity buckets, stage support, review counts, reports |
| GET | `/api/alerts` | Filters: `detector`, `network`, `ids_source`, `ip`, `rule`, `incident_id`, `min_score`, `max_score`, `has_score`, `q`, `limit`, `offset` |
| GET | `/api/alerts/{alert_id}` | One alert, its incidents and evidence status |
| GET | `/api/incidents` | Latest version of each incident with current severity and review summary |
| GET | `/api/incidents/{id}?version=` | Incident detail: uncertainty, missing alerts, assessments, benign explanations |
| GET | `/api/incidents/{id}/versions` | All versions |
| GET | `/api/incidents/{id}/alerts` | Alerts of the incident |
| GET | `/api/incidents/{id}/timeline` | Chronological events with link reasons |
| GET | `/api/incidents/{id}/frameworks` | Candidate techniques and all 7 Kill Chain stages with support and evidence status |
| GET | `/api/incidents/{id}/assessments` | Assessments of the incident (current and outdated) |
| GET | `/api/assessments?incident_id=&current_only=` | Assessments with per-recommendation review status |
| GET | `/api/assessments/{id}` | One assessment |
| GET | `/api/reviews?assessment_id=&incident_id=` | Review history (audit log) |
| GET | `/api/reviews/pending` | Recommendations of current assessments without a decision |
| POST | `/api/reviews` | Record a decision (201 new, 200 same decision already recorded, 404, 409 outdated, 422 invalid) |
| GET | `/api/reports` | Report requests and whether each report file exists |
| POST | `/api/reports` | `{"assessment_id"}`: generate with the Reporting Agent (201, 404, 409) |
| GET | `/api/reports/{request_id}` | Report metadata and Markdown content |
| GET | `/api/reports/{request_id}/download` | Markdown file download |
| GET | `/api/validation` | EvidenceValidator result + limitations |
| GET | `/api/run` | Which data is served: run, network(s), flows processed, model and feature files, pipeline timing, newest message |
| GET | `/api/flows/{flow_id}` | The original flow's feature row from the configured feature file (label columns removed); 404 if not there |
| GET | `/api/incidents/{id}/graph` | Hosts and the alert traffic between them (busiest 25 pairs) and the agents' link reasons per shared host |
| GET | `/api/detection` | RF score histogram by method, unscored alerts, busiest sources and destinations |
| GET | `/api/evaluation` | Saved offline evaluation results (they use ground truth; agents never read labels) |
| GET | `/api/reports/{request_id}/evidence` | The report's complete evidence CSV (large incidents) |
| GET | `/api/incidents/{id}/investigation` | Ten-step investigation record: statements typed as observed fact, verified detection, model observation, statistical deviation, hypothesis or analyst conclusion; timeline, conflicts, missing evidence, uncertainty |
| GET | `/api/incidents/{id}/findings` | Behavioural findings linked to the incident, with link relation and strength (paged) |
| GET | `/api/incidents/{id}/evidence`, `/api/incidents/{id}/signals` | Correlated telemetry records and flow anomaly signals stored for the incident (paged; empty when those stores are absent) |
| GET | `/api/findings` | Behavioural findings from `behavioral_findings.json` next to the database (`SENTINELAI_FINDINGS` overrides): filters `network`, `category`, `host`, `sustained`, `incident_id`; `sort` start/score/flows/unalerted; paged |
| GET | `/api/findings/rollup` | The same findings grouped by network, host, category and main deviation; every finding ID is listed under its group (a view: nothing is merged or hidden) |
| GET | `/api/findings/{finding_id}`, `/api/findings/{finding_id}/alerts` | One finding with its evidence references, and the stored alerts on its flows |
| GET | `/api/live` | Live replay status and the newest alerts and agent messages |
| GET | `/api/rules`, `/api/rules/history?network=` | Current rule thresholds per network (version, tuned start, bounds); the versioned change log, safety events and alert feedback |
| POST | `/api/rules/reset` | `{"network", "analyst"}`: new version with the tuned thresholds (201, 404) |
| POST | `/api/alerts/{alert_id}/feedback` | `{"verdict": "confirmed" \| "rejected", "analyst", "comment"}`: analyst feedback for the adaptive rules (201, 404, 422) |
| GET | `/api/containment?incident_id=`, `/api/incidents/{id}/containment` | Simulated containment actions with status and history, mock firewall rules, blocklist, pages; the incident's containment report |
| POST | `/api/containment/{action_id}/undo`, `/approve` | Undo an action / confirm a held one on the simulated layer (201, 404, 409) |
| GET | `/api/timing` | Stage latencies: summary (mean, p50, p95, max), per incident, definitions, slide table |
| GET | `/api/incidents/{id}/review-options` | Techniques of the incident with the alerts they cite, current severity, whether a confirmation can make each strong |
| POST | `/api/incidents/{id}/evidence` | `{"alert_id", "technique_id", "evidence_ref": "raw_log:…", "stage_evidence_ref", "analyst"}`: analyst-verified evidence; re-investigates and re-rates the incident (201, 404, 409 fixture incident, 422) |

Options for large incidents (a real AIT incident can hold 50,000+ alerts); without them the responses are unchanged:

| Endpoint | Option | Effect |
|---|---|---|
| `/api/alerts` | `kind`, `severity` (`Low`…`Critical`, `none`), `sort=score` | filter by alert type or by the alert's incident severity; highest RF score first. Every item has `kind` and `incident_severity`; `kind_counts` gives the types |
| `/api/incidents/{id}` | `compact=true` | lists cut to 50 items with their totals; `link_summary` and a sample of `weak_links` instead of every link |
| `/api/incidents/{id}/alerts` | `limit`, `offset`, `sort=score`, `detector`, `kind` | one page of alerts; `detector_counts` and `kind_counts` for the whole incident |
| `/api/incidents/{id}/timeline` | `max_events` | above that many alerts: `buckets` (alerts per period and type) and `story` (each alert type in order of first appearance) |
| `/api/incidents/{id}/frameworks` | `max_evidence` | at most that many references listed per technique or stage; every reference is still checked and counted in `evidence_total` / `evidence_status` |
| `/api/assessments`, `/api/incidents/{id}/assessments` | `max_refs` | evidence lists cut to that many references, with `evidence_refs_total` |

Example review:

```
POST /api/reviews
{"assessment_id": "assess-0001", "recommendation_index": 0, "incident_version": 2,
 "decision": "approved", "comment": "Evidence in alert-0005 supports this.", "analyst": "Lama"}
```

## Dashboard pages

Every number comes from the API, which reads the stored agent messages, the run's summary file, the feature file and the saved evaluation outputs. A bar at the top names the data on screen (demo fixtures or agent output, run, network, flows processed, last agent message); anything missing is shown as "Not available".

| Page | Shows |
|---|---|
| Overview | How the run moved through the six steps (flows → Detection → Investigation → Response → Reporting → analyst) with the count at each step and the orchestrator's dispatch counts, incidents to open first, severity, alert activity, most recent alerts, platform and evidence-validation status |
| Activity & Detection | Activity: RF score of every alert by detection method, alert activity over time, busiest sources and destinations. Alerts: filters (text, alert type, method, incident severity, IP, minimum score), 100 per page, details with evidence status and the **original flow** behind the alert. Model evaluation: detection approaches, model families, per-network and per-attack results and false-positive sources, marked as ground-truth evaluation |
| Incident Investigation | The five questions answered from the incident (what happened, when, which hosts, why the alerts are linked, what to check next), then: **Story** (alerts over time by type and the steps in the order they happened, each with its possible ATT&CK technique, support and stage; a warning where the real order differs from the Kill Chain), **Relationships** (graph of hosts and alert traffic, strong and weak link hosts marked, host inspector), **Reasoning** (every link with its shared host, time gap, strength and why; observed / inferred / confirmed; innocent explanations), **Investigation** (the ten-step record, each statement labelled by evidence kind in its own colour, timeline, conflicts, missing evidence, uncertainty), **Correlated telemetry** and **Behavioral signals** (stored telemetry records and anomaly signals for the incident, when present), **Alerts & evidence** (paged alerts and an explorer from incident → incident version → alert → original flow), **Assessment** (severity, policy rule, reasons, recommendations, links to review, ATT&CK view and report) |
| Behavioural Findings | Findings from the label-free baselines (model observations, not alerts): filters by category, host, incident; individual list or "Grouped by host and behaviour"; finding card with deviations, supporting flows, linked alerts and incidents |
| ATT&CK & Kill Chain | 7-stage Kill Chain strip (strongly supported, weakly supported, analyst-reviewed evidence, not observed, unknown), techniques by support with evidence counts and status |
| Incident Reports | Report viewer, Markdown and evidence-CSV download, link back to the incident, generate a report, evidence validation |
| Human Review | Recommendations of current assessments with justification and technique, approve/reject with comment (nothing is executed), decision history, link back to the incident |
| Live Feed | Replay status (refreshes every 2 s): progress, replay clock, flows per second, replay lag, newest alerts with their rule version and newest agent messages |
| Containment | Simulated actions per incident (active, waiting for confirmation, undone) with reason, evidence, history and Undo / Confirm / Decline; mock firewall, blocklist, simulated pages; containment report with download |
| Adaptive Rules | Current thresholds against their tuned start and bounds, threshold history chart, versioned change log, safety events, alert feedback form, reset button |
| Timing | Detection latency, time to incident / containment, end to end (mean and p95), all metrics with definitions, per-incident chart, slide table download |

Unavailable values are shown as "not available" / "not recorded", never as 0. Severity colours always come with a text label. All time axes are UTC.

## Human review workflow

* Stored in table `human_reviews` (same SQLite file, separate from `messages`). Agent messages are never changed.
* A recommendation is referenced as `<assessment_id>#rec-<index>`; a SHA-256 fingerprint and the action text are stored with each decision.
* Only `approved` and `rejected` are accepted.
* The analyst must send the incident version they looked at. It must equal the assessment's version, and that must be the incident's **latest** version, otherwise the API answers `409`. Decisions about older versions stay in the history and are marked "outdated".
* The log is append-only. Changing a decision adds a new row that points to the one it replaces. Sending the same decision and comment again adds nothing.
* Every page and API call needs a login with one of three roles (Viewer, Security Analyst, Administrator), and decisions are recorded under that name. It is plain HTTP, meant for `127.0.0.1` only.
* Recording a decision executes nothing.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SENTINELAI_MODE` | `demo` | `demo` or `live` |
| `SENTINELAI_DB` | demo: `data/platform/demo/sentinelai_demo.db`, live: `data/platform/live/sentinelai.db` | Shared-memory file |
| `SENTINELAI_REPORTS_DIR` | `data/platform/<mode>/reports` | Report folder |
| `SENTINELAI_FLOWS_CSV` | demo: `fixtures/features_sample.csv`, live: none | Feature file for `flow:` reference checks: a `.csv` or `.csv.gz` file, or a folder such as `data/processed` (every `features_<network>` file in it is read). `none` = do not check |
| `SENTINELAI_API_URL` | `http://127.0.0.1:8000` | Where the dashboard finds the API |
| `SENTINELAI_API_HOST` / `SENTINELAI_API_PORT` | `127.0.0.1` / `8000` | API binding |
| `SENTINELAI_ALLOWED_HOSTS` | `127.0.0.1,localhost` plus the API host | Host names the API answers to. Other `Host` headers get `400`, which stops a web page from reaching the API through DNS rebinding. `*` turns the check off |

PowerShell example:

```
$env:SENTINELAI_MODE = "live"
python scripts/run_platform.py --mode live
```

`data/platform/` is git-ignored. `init_demo.py` refuses to write into a database that holds non-fixture data and refuses the live database path.

## Moving from fixtures to real agents

1. Write real agent output to the live database (`SENTINELAI_DB`, default `data/platform/live/sentinelai.db`) with `SharedMemory.write()` or through the `Orchestrator`.
2. Optionally mark the source: `from sentinelai.platform.metadata import set_meta; set_meta(db, "data_source", "agents")` (live mode assumes `agents` when unset).
3. Point `SENTINELAI_FLOWS_CSV` at Habiba's feature files so `flow:` references are checked: one `features_<network>.csv.gz` file, or the `data/processed` folder for several networks.
4. Start with `python scripts/run_platform.py --mode live`. No API or dashboard code changes are needed.

`tests/test_platform_integration.py` already runs the real Response Agent and Reporting Agent through the orchestrator on fixture incidents and serves the result through the API in live mode.

All four agents run live on real data (ALL-3, 2 Dec 2026): `python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model outputs/malak_random_forest.joblib`. Evidence for the seven checklist items: `docs/integration_checklist.md`.

## Known limitations

* The full pipeline runs end to end on all 5 real test networks. Every real attack incident is rated Low: detector alerts alone give only weak technique support (`docs/integration_checklist.md`).
* DNS exfiltration that runs from the start of a capture is recovered on four of the five test networks; on harrison it is under the size rule (397 vs 450 bytes) and 23,104 attack alerts are filtered as routine (6.8% of alerted attack flows over all five).
* T1048 from detector alerts is weak only, and also appears on large-but-benign DNS incidents (`docs/frameworks/o3-mapper.md`).
* The Random Forest's decision threshold does not transfer across networks (leave-one-network-out: best 0.02–0.06 vs 0.40 tuned on santos).
* Evidence validation covers the whole database, not one incident. Reference checks show that cited items exist; they do not show that an attack happened. Rule definitions and `raw_log:` references are not verified.
* The generated Markdown is not re-checked against every source field.
* The Reporting Agent prints the `review_status` stored in the Assessment (always `pending`, because agent messages are immutable); the current decision is in the dashboard / `/api/reviews`.
* The report uses single line breaks between header fields; the dashboard adds display-only line breaks so they render on separate lines. The file itself is unchanged.
* The orchestrator keeps processed IDs in memory only.
* No authentication or user accounts; local use only.
* Live mode replays recorded Netflow records; it does not capture packets. A flow is emitted when the replay clock reaches its **start** (the window features are defined in start order); a real exporter sends a record when the flow ends or at its active timeout, which adds that time to every latency.
* In live mode the Investigation Agent re-investigates all alerts of the network on each wake-up and the Reporting Agent validates the whole database for each report (37 s on full fox), so incident and report latency grow with the number of stored alerts. See `docs/evaluation/live_latency.md`.
* Adaptive rules never go below the tuned thresholds (decision of 14 Dec 2026): with lower floors the baseline only added false alerts on santos, shaw, russellmitchell and fox (`docs/evaluation/adaptive_rules.md`). On AIT the adaptive and fixed thresholds therefore give the same alerts unless an analyst rejects alerts.
* Replay from the archive, not the feature file: the feature file rounds start times to the millisecond, which changes the window features of 43% of fox's 18 Jan flows.
* Containment follows the unchanged severity policy, so on the AIT test networks (all incidents Low from detector evidence) it only logs and watches until an analyst confirms evidence; then the incident is re-rated and containment escalates (`docs/specs/4_response_agent.md`, "From Low to higher").

## Testing

`python -m pytest` runs every test:

| File | Tests | Covers |
|---|---|---|
| `test_contracts.py` | 14 | Message and feature contracts |
| `test_shared_memory.py` | 7 | L-2 |
| `test_orchestrator.py` | 10 | L-3, including skipped agents and failed messages |
| `test_reporting_agent.py` | 13 | L-4 |
| `test_traceability.py` | 7 | L-5 |
| `test_platform_api.py` | 60 | L-6 API: health, stats, filters, incidents, versions, errors, reports, path safety, validation, Host check, ATT&CK links |
| `test_platform_reviews.py` | 20 | L-6 reviews: approve, reject, persistence, history, duplicates, invalid input, outdated versions |
| `test_platform_demo.py` | 14 | L-6 demo initialisation, no duplicates, demo/live separation, configuration, flow files |
| `test_platform_integration.py` | 11 | Orchestrator + real Response/Reporting agents → API; every dashboard page via Streamlit AppTest against a running API |
| `test_h7_end_to_end.py` | 15 | H-7: all four agents through the orchestrator (scenarios 1 and 2 with their agreed severities, Detection Agent → report, restart, batches, invalid/missing input, real AIT data when `data/processed/` exists; severity transitions Low→Medium, Medium→High→Critical, no inflation by repeats) |
| `test_r2_routine_baseline.py` | 15 | Rule 2: attacks from the first second, low-and-slow DNS exfiltration, normal DNS/IDS noise, warm-up, empty and incomplete captures, mixed traffic |
| `test_reporting_scale.py` | 4 | Grouped report and complete evidence export for a 20,000-alert incident; 100,000-message evidence validation |
| `test_contract_extensions.py` | 17 | ContainmentAction and the Alert `rules` block; backward compatibility |
| `test_streaming.py` | 12 | Streaming window features = batch build; streaming alerts = batch Detection Agent; rule version on alerts; replay clock and speed-up; event-driven dispatch through every agent; retries |
| `test_adaptive_rules.py` | 12 | Bounds, step limits, flagged flows never learned, one poisoning host, drift guard, feedback, reset, versioned log |
| `test_containment.py` | 14 | Catalogue, simulated tables only, critical-asset confirmation, undo, never re-applied, rebuild, severity unchanged, containment report |
| `test_timing.py` | 5 | Latency calculations from known timestamps, percentiles, `run_live.py` end to end |
| `test_live_api.py`, `test_live_dashboard.py` | 9 + 7 | New endpoints; the four new pages, Undo and Reset buttons |
| `test_feature_correlation.py` | 2 | Correlation matrices, sampling, output files |
| `test_review_escalation.py` | 6 | Low → Medium with reviewed evidence, containment escalation, pick-up by a running dispatcher, API, why a scan stays weak |
| others | rest | Data pipeline, detection, investigation, frameworks and Response Agent (teammates) |

## Folders

```
sentinelai/contracts/     message + feature contracts (ALL-1)
sentinelai/data/          Habiba  (features, split)
sentinelai/detection/     Malak   (training, rules, Detection Agent)
sentinelai/investigation/ Reem    (alert loading, correlation)
sentinelai/frameworks/    Omar    (ATT&CK subset, Kill Chain table, mapper)
sentinelai/response/      Omar    (severity policy, recommendations, containment, simulated enforcement layer)
sentinelai/streaming/     Omar    (replay of recorded flows, live pipeline, synthetic test flows)
sentinelai/reporting/     Lama    (Reporting Agent, evidence traceability)
sentinelai/platform/      Lama    (shared memory, orchestrator, API, reviews, config)
sentinelai/dashboard/     Lama    (Streamlit dashboard)
fixtures/                 invented example data (see fixtures/README.md)
docs/                     contracts, specs, runbooks
```

## Agent intelligence upgrade (13 Dec 2026, opt-in)

Measured in `docs/research/agent_intelligence_upgrade.md`; published results and default behaviour are unchanged.

* **Detection:** `--decision-policy contextual` adds a calibrated second stage that sees the RF score, the rule decisions and past-only host / DNS context (`sentinelai/detection/context.py`). Each alert explains its score.
* **Investigation:** incident triage (`sentinelai/investigation/triage.py`) estimates each incident's attack share from calibrated alert probabilities, with a bootstrap interval, and sets a P1-P3 queue priority.
* **Response:** advisory triage block plus a code-enforced action allow-list (advice only; severity untouched).
* **Reporting:** the triage section separates observed facts, model estimates and hypotheses.
* **Audit:** hash-chained message log (`SharedMemory.verify_chain()`, `GET /api/audit`).
* **Risk (separate from severity):** `--risk` adds evidence confidence, potential impact and the missing telemetry to each Assessment (`sentinelai/response/risk.py`). Lack of telemetry reads as "insufficient evidence", never as low risk. A second sensor (AIT-ADS host/network IDS alerts, `scripts/ingest_ait_ads.py`) is studied in `docs/research/severity_and_telemetry.md`. To see it in the dashboard: `python scripts/run_two_sensor_pipeline.py --netflow-runs outputs/final_live --ads data/processed/ads --labels data/raw/ait/ads/labels.csv --risk --platform-layout --out outputs/two_sensor_live`, then `python scripts/run_platform.py --network wardbeck --runs outputs/two_sensor_live`.

```
python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model <RF bundle> \
    --decision-policy contextual --context-model outputs/research_context/context_model.joblib --triage
```

