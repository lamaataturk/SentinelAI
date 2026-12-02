# Spec · Reporting Agent + platform

**Owner:** Lama · **Tasks:** L-1 to L-6 · **Slides:** 7, 12, 16

> ALL-4 spec. Updated after L-6 with what was built.

## Reporting Agent
| | |
|---|---|
| **Goal** | Write a clear incident report an analyst can check |
| **Observes** | Everything in shared memory for one incident |
| **State** | Report template, reports already written |
| **Decision policy** | Use only facts in shared memory. Point out gaps. Every statement cites an alert, flow or incident ID. |
| **Actions** | Writes a markdown report for each `ReportRequest` |
| **Reads** | `ReportRequest`, `IncidentUpdate` (latest version), `Assessment`, `Alert` |
| **Autonomy limit** | Says "possible", never "confirmed"; lists innocent explanations |

Report sections: timeline · evidence (with IPs) · ML scores and rule hits · possible techniques · attack stage · severity and why · advice · uncertainty · innocent explanations.

### Large incidents (2 Dec 2026)
An incident with more than `detail_limit` alerts (default 50, `ReportingAgent(..., detail_limit=…)`) gets grouped sections instead of one entry per alert (`sentinelai/reporting/summary.py`); smaller incidents keep the original format byte for byte.

* **Investigation conclusions**: alert, host and IP counts, techniques, stages, evidence-based severity, each with its source.
* **Event timeline (summary)**: alerts per period (10 min, 1 h or 1 day depending on the span), main alert types per period, first and last alert, busiest period.
* **Detection statistics**: alerts per detector; **rule contributions** (alerts each rule fired on, share); **Random Forest scores** (min, median, 90th percentile, max and a histogram).
* **Source and destination context**: top source IPs, destination IPs and destination ports.
* **Evidence grouped by alert type**: count, first and last time, distinct sources and destinations.
* **Representative alerts** in full (first and last of each type, highest scores).
* Technique and stage lines with more than 20 evidence references show counts per kind and the first 20.
* Every line cites example alert IDs; **every alert** with all its evidence references is written to `<request_id>.evidence.csv` next to the report. Nothing is dropped.

Measured on the real fox main incident (52,888 alerts; database of 106,155 messages): report **16.4 KB** (was 35 MB with one section per alert), evidence export 13.6 MB, Reporting Agent run 37.2 s including evidence validation of the whole database, peak Python memory 371 MB (`tracemalloc`). Evidence validation alone: 3.9 s (was over 10 minutes before the linear duplicate check). Tests: `tests/test_reporting_scale.py` (20,000-alert incident; 100,000-message validation).

**Format decision (Reem, 2 Dec 2026; for Lama to review as owner):** this is the report format for the project. It keeps L-4 (every statement cites an alert, flow or incident ID: the summary cites example alert IDs and the evidence export lists every alert with all its references) and L-5 (`EvidenceValidator` checks the whole database, and the export lets anyone trace any alert back to its flows). Small incidents are unchanged byte for byte, so existing report tests and examples still hold.

**Verification against L-4 and L-5 on the final run (2 Dec 2026)**, main incident of each test network:

| Network | Incident alerts | Evidence export rows | Same alert set | Every exported alert exists | Report | Evidence validation |
|---|---:|---:|---|---|---:|---|
| fox | 52,935 | 52,935 | yes | yes | 17.2 KB | valid |
| harrison | 70,945 | 70,945 | yes | yes | 19.0 KB | valid |
| wardbeck | 47,146 | 47,146 | yes | yes | 21.5 KB | valid |
| wheeler | 92,891 | 92,891 | yes | yes | 18.8 KB | valid |
| wilson | 94,848 | 94,848 | yes | yes | 14.8 KB | valid |

Every report cites its incident ID, uses "possible" wording and never states a confirmed attack. Each of the 133 assessments refers to its incident's latest version and all 127 recommendations require human approval. Reporting and platform tests: 168 passed (`test_reporting_agent`, `test_reporting_scale`, `test_traceability`, `test_shared_memory`, `test_orchestrator`, `test_platform_*`, `test_response_*`). **Owner sign-off: Lama** (one line in `docs/project_status.md` closes it).

## Shared memory (SQLite)
- Table `messages(message_id PK, message_type, created_at, producer, body JSON)`. `scripts/check_contracts.py --sqlite` reads this table.
- Index `idx_messages_type` on `message_type`. Incident versions: `latest_incident(id)` reads all `IncidentUpdate`s of that incident and returns the highest `version`.
- L-6 adds two tables to the same file, never touching `messages`: `human_reviews` (append-only review log) and `platform_meta` (data source: `fixtures` or `agents`).

## Orchestrator
Scheduler only, not an agent: new Alert → Investigation; new IncidentUpdate → Response; new Assessment → ReportRequest; new ReportRequest → Reporting. Triggered by calling `run_once()` (no background polling); processed IDs are kept in memory. An agent passed as `None` is skipped and its messages wait. A message whose agent fails is logged, listed under `errors` in the result and retried on the next run; the other messages carry on.

## API and dashboard
- FastAPI (`sentinelai/platform/api.py`, bound to 127.0.0.1): `/api/health`, `/api/system`, `/api/stats`, `/api/alerts[/{id}]`, `/api/incidents[/{id}[/versions|/alerts|/timeline|/frameworks|/assessments]]`, `/api/assessments[/{id}]`, `/api/reviews` (GET, POST), `/api/reviews/pending`, `/api/reports` (GET, POST), `/api/reports/{id}[/download]`, `/api/validation`. Full table in the README. Requests whose `Host` header is not in `SENTINELAI_ALLOWED_HOSTS` (default `127.0.0.1`, `localhost` and the API host) get `400`, which blocks DNS rebinding from a web page.
- Streamlit (`sentinelai/dashboard/`, talks to the API only): Overview, Alerts, Incident Investigation, ATT&CK & Kill Chain, Incident Reports, Human Review.
- Approve/reject is saved in shared memory's SQLite file, in a separate `human_reviews` table, so Assessment messages stay immutable. Decisions are only accepted for the assessment of an incident's latest version (409 otherwise) and execute nothing.
- Demo mode: `scripts/init_demo.py` loads the fixtures into `data/platform/demo/` (idempotent) and generates reports with the Reporting Agent. Live mode reads `data/platform/live/`.
