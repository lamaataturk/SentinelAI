# SentinelAI architecture (as implemented)

Drawn from the code on `reem/phase4-integration` (batch pipeline, first diagram). The live-mode part ([Live mode](#live-mode-replay-dispatcher-simulated-containment)) was added by Lama on 17 Dec 2026 from the code on `habiba/realtime-containment`. Each box names the module that implements it.

```mermaid
flowchart LR
  subgraph Data["Data pipeline (Habiba)"]
    RAW["AIT-LDSv2 NetFlow CSVs"] --> FEAT["sentinelai/data/features.py<br/>flow + past-5-min host features"]
    FEAT --> LAB["sentinelai/data/labeling.py<br/>labels (offline evaluation only)"]
    FEAT --> SPLIT["sentinelai/data/split.py<br/>train russellmitchell, shaw · val santos · test fox, harrison, wardbeck, wheeler, wilson"]
  end

  subgraph Det["Detection Agent (Malak)"]
    RF["detection/training.py<br/>Random Forest, no IP inputs, threshold 0.40"]
    RULES["detection/rules.py<br/>R-MANY-PORTS-5MIN · R-DNS-VOLUME-HIGH · R-DNS-LARGE-QUERY"]
    DA["detection/agent.py<br/>writes Alert"]
    RF --> DA
    RULES --> DA
  end

  SM[("SQLite shared memory<br/>platform/shared_memory.py<br/>messages table")]

  subgraph Inv["Investigation Agent (Reem)"]
    IA["investigation/live.py InvestigationAgent<br/>correlation.py: host + time links<br/>writes IncidentUpdate (versioned)"]
    FW["frameworks/mapper.py<br/>ATT&CK technique + Kill Chain stage"]
    BEH["investigation/behavior.py<br/>robust baselines, flow LOF, window LOF"]
    FND["investigation/findings.py<br/>behavioural findings (5 categories)"]
    LNK["investigation/evidence_links.py<br/>finding ↔ alert ↔ incident"]
    WF["investigation/workflow.py<br/>timeline, conflicts, indicators, questions"]
    BEH --> FND --> LNK --> WF
  end

  subgraph Resp["Response Agent (Omar)"]
    RA["response/response_agent.py<br/>severity policy O-4, advice-only recommendations<br/>writes Assessment"]
  end

  ORC["platform/orchestrator.py<br/>routes Alert → Investigation, IncidentUpdate → Response,<br/>Assessment → ReportRequest, ReportRequest → Reporting"]

  subgraph Rep["Reporting Agent (Lama)"]
    RP["reporting/reporting_agent.py<br/>Markdown report with evidence IDs"]
  end

  subgraph Plat["Platform (read-only)"]
    API["platform/api.py + service.py<br/>FastAPI on 127.0.0.1:8000"]
    DB2["platform/sqlite_access.py<br/>connect_readonly (mode=ro)"]
    DASH["dashboard/app.py<br/>Streamlit on 127.0.0.1:8501"]
  end

  SPLIT --> RF
  SPLIT --> DA
  DA -- Alert --> SM
  SM -- Alert --> ORC --> IA
  IA -- IncidentUpdate --> SM
  FW --> IA
  SM -- IncidentUpdate --> ORC --> RA
  RA -- Assessment --> SM
  SM -- Assessment --> ORC
  ORC -- ReportRequest --> SM
  SM -- ReportRequest --> ORC --> RP
  RP -- "reports/&lt;request&gt;.md" --> API
  FEAT --> BEH
  FND -- "behavioral_findings.json (beside the DB)" --> API
  SM --> DB2 --> API --> DASH
```

## How the agents communicate

The agents never call each other. Each one reads messages from and writes messages to one SQLite table (`messages`). Every message has a `message_id`, `message_type`, `schema_version`, `producer` and `evidence_refs`; the contracts are in `sentinelai/contracts/messages.py` and `docs/contracts/message_contract.md`. The Orchestrator (`run_once`) delivers each new message to the agent that handles it. A message whose handler raises is recorded and retried on the next run, so one bad message does not stop the rest.

| Message | Producer | Consumer | Main content |
|---|---|---|---|
| `Alert` | Detection | Investigation | flow reference, RF score, rules fired, source/destination hosts |
| `IncidentUpdate` (versions 1, 2, …) | Investigation | Response | linked alerts, link reasons and strength, ATT&CK/Kill Chain mapping |
| `Assessment` | Response | Orchestrator | severity, policy rule, reasons, advice-only recommendations |
| `ReportRequest` | Orchestrator | Reporting | which assessment to report |
| `ContainmentAction` (14 Dec 2026) | Response (operation `apply`, or `hold` for a critical asset); analyst through the API (`revert` = undo or decline, `apply` = confirm a held action) | simulated enforcement layer, Reporting (section 12), dashboard | action, target, catalogue rule, reason, evidence; always `simulated` and `reversible` |

The Reporting Agent does not write a message: it writes a Markdown report (`<reports dir>/<request id>.md`, plus an evidence CSV for large incidents) in which every claim cites alert, incident or flow IDs. The API serves those files.

## Evidence the platform keeps apart

| Class | Source | Example |
|---|---|---|
| Fact | NetFlow record | flow `fox:12345`: 10.0.0.5 → 10.0.0.53:53, 812 bytes |
| Detection | Detection Agent | `alert-…`: RF score 0.93, R-DNS-LARGE-QUERY |
| Model observation | behaviour models (findings) | window LOF 7.2, above the santos threshold |
| Deviation | robust baselines | `win5_dns_avg_bytes` 9.1 robust-z above the host's service group |
| Hypothesis | Investigation (mapping, links) | "possible T1071.004, Command and Control stage" |
| Analyst conclusion | human review only | an approved or rejected recommendation, a reviewed observation |

Labels are never read at runtime. They are used only by the offline evaluation scripts.

## Storage

| Store | Module | Written by | Read by |
|---|---|---|---|
| `messages` | `platform/shared_memory.py` | agents, Orchestrator / dispatcher; analyst `ReportRequest` and `ContainmentAction` via the API | API, Reporting, dispatcher |
| `investigation_observations`, `evidence_observations` | `platform/shared_memory.py` | analyst review via the API | Investigation, Response |
| `evidence_events`, `evidence_links` | `telemetry/store.py` | telemetry ingestion (`telemetry/ingest.py`) | incident evidence view |
| `investigation_signals` | `investigation/anomaly.py` | flow anomaly model (research path) | incident signals view |
| `behavioral_findings.json` | `scripts/build_live_findings.py` | offline build next to the DB | `/api/findings*`, findings page |
| `message_chain` | `platform/shared_memory.py` | every message write, same transaction | `verify_chain()`, `GET /api/audit` |
| `human_reviews`, `platform_meta` | `platform/reviews.py`, `platform/metadata.py` | analyst decisions via the API; run scripts | API (reviews, data source, live status) |
| `stage_timings` | `platform/timing.py` | live replay (`TimedMemory`, Detection Agent, dispatcher) | `/api/timing`, Timing page |
| `rule_threshold_log`, `rule_threshold_events`, `alert_feedback` | `detection/adaptive.py` | streaming Detection Agent; analyst reset and feedback via the API | `/api/rules*`, Adaptive Rules page |
| `sim_containment`, `sim_firewall_rules`, `sim_blocklist`, `sim_notifications`, `sim_containment_log` | `response/enforcement.py` | applying `ContainmentAction` messages (rebuildable from them) | `/api/containment`, Containment page |

Every store above except the findings JSON file is a table in the same SQLite file. Reads in the API use `sqlite_access.connect_readonly` (`mode=ro` URI), so serving data never creates or changes tables. Since 14 Dec 2026 the API also **writes**, but only analyst actions: `ReportRequest`s and `ContainmentAction`s (through `SharedMemory.write`, so they are contract-checked and hash-chained), review decisions, alert feedback, threshold resets and analyst-reviewed evidence. Both servers bind to `127.0.0.1`, and Host headers other than the allowed list get `400`.

## Live mode: replay, dispatcher, simulated containment

Added 14 Dec 2026 (`scripts/run_live.py`). The agents are the same; what changes is how flows arrive and how messages are routed. The diagrams below are also saved as images for slides in [`figures/`](figures/) (`architecture_live_mode.png`, `message_order_live.png`; the batch diagram above is `architecture_batch.png`), rendered from this file with Mermaid 11.

```mermaid
flowchart LR
  subgraph Src["Input (recorded, not captured)"]
    ZIP["AIT archive &lt;network&gt;_netflows.zip<br/>or features_&lt;network&gt;.csv.gz<br/>or --synthetic flows"]
    REP["streaming/replay.py FlowReplayer<br/>start-time order, --speed 1 / 60 / 600 / max"]
    ZIP --> REP
  end

  subgraph Det["Detection Agent, per flow"]
    SDA["detection/stream.py StreamingDetectionAgent<br/>past-only window features, RF score, 3 rules"]
    ADP["detection/adaptive.py<br/>thresholds: version, bounds, step limit, drift guard"]
    ADP --> SDA
  end

  SM[("SQLite shared memory, one file<br/>messages + message_chain (append-only, hash chain)<br/>stage_timings · rule_threshold_* · alert_feedback<br/>sim_* simulated enforcement · human_reviews · platform_meta")]

  subgraph Disp["platform/live.py EventDispatcher (background thread)"]
    CUR["cursor = last rowid seen<br/>read_since(cursor) on every wake-up"]
  end

  INV["Investigation Agent<br/>investigation/live.py"]
  RESP["Response Agent<br/>severity policy + ContainmentEngine"]
  ENF["response/enforcement.py<br/>SimulatedEnforcement (sim_* tables)"]
  REPT["Reporting Agent<br/>reports/&lt;request&gt;.md"]

  API["platform/api.py FastAPI<br/>127.0.0.1:8000"]
  DASH["dashboard/app.py Streamlit<br/>127.0.0.1:8501"]
  ANA(["Analyst"])

  REP -- flow --> SDA
  SDA -- "Alert (with rule version)" --> SM
  SDA -. "notify()" .-> CUR
  SM -- new messages --> CUR
  CUR -- Alert --> INV
  INV -- IncidentUpdate --> SM
  CUR -- IncidentUpdate --> RESP
  RESP -- "Assessment, ContainmentAction" --> SM
  RESP --> ENF
  CUR -- "Assessment → ReportRequest" --> SM
  CUR -- ReportRequest --> REPT
  SM --> API
  REPT -- report files --> API
  API -- "HTTP JSON" --> DASH
  ANA --> DASH
  DASH -- "undo / confirm, reset, feedback, reviewed evidence" --> API
  API -- "analyst ContainmentAction, threshold reset, feedback, evidence" --> SM
  SM -. "new threshold version, feedback" .-> ADP
```

### The agents (live mode)

| Agent | Module | Reads | Writes | What is new in live mode |
|---|---|---|---|---|
| Detection (Malak) | `detection/stream.py`, `detection/adaptive.py` | one recorded flow at a time | `Alert` | window features computed incrementally with the same past-only code as the batch build; the alert is written at once and records the threshold version in force; thresholds adapt inside hard bounds |
| Investigation (Reem) | `investigation/live.py` | `Alert` | `IncidentUpdate` (versioned) | unchanged rules; re-investigates the network on each wake-up and writes a new version only when an incident changed |
| Response (Omar) | `response/response_agent.py`, `response/containment.py` | latest `IncidentUpdate` | `Assessment`, `ContainmentAction` | after the unchanged severity policy, applies catalogue actions to the **simulated** layer; isolating a critical asset is held for the analyst |
| Reporting (Lama) | `reporting/reporting_agent.py` | `ReportRequest` and what it cites | report file | section 12 lists the incident's containment actions; at most one report per incident per `--report-interval` (default 30 s) |

The agents still never call each other: every hand-over is a message in shared memory.

### Shared memory: append-only and hash-chained

* **One SQLite file** per run (`outputs/live_stream/<network>/sentinelai_live.db`). `SharedMemory.write()` checks each message against the contract (`contracts/messages.py`) and rejects invalid messages and duplicate IDs; `write_many()` stores a batch all-or-nothing.
* **Append-only.** `SharedMemory` has no update or delete: a changed incident is a new `IncidentUpdate` version, an undo is a new `ContainmentAction` with operation `revert`, a human decision is a new row in `human_reviews`. Nothing is overwritten, so the history of every incident, action and decision can be read back.
* **Hash chain.** In the same transaction as each message, a row is added to `message_chain`: `chain_sha256 = SHA-256(previous chain_sha256 | message_id | SHA-256(body))`. `SharedMemory.verify_chain()` (and `GET /api/audit`) recomputes the chain read-only and reports a changed body, a missing or extra message, or a wrong order. In the synthetic run of 17 Dec 2026 it reported `intact` with 1,253 messages chained, and 1,254 after one analyst undo ([`platform_evidence/synthetic_run_2026-12-17.md`](platform_evidence/synthetic_run_2026-12-17.md)).
* **Limit:** the chain is tamper-*evident*, not tamper-proof. Someone who can rewrite the whole file can also rewrite the chain (stated in `verify_chain()`).
* The other tables (timings, thresholds, simulated layer) are written by their own modules. The simulated layer is a projection of the `ContainmentAction` messages: `SimulatedEnforcement.rebuild(memory)` recreates it, and applying the same message twice changes nothing.

### The live dispatcher (`platform/live.py`, `EventDispatcher`)

The batch `Orchestrator` reads every message of a type on each `run_once()`; after every flow that would mean re-reading the whole log. The dispatcher instead:

1. runs in a **background thread**, while the replay and the Detection Agent run in the main thread;
2. is **woken** by `notify()` whenever the Detection Agent wrote alerts (and at least every 0.5 s);
3. keeps a **cursor** (the last SQLite rowid it saw) and reads only newer messages with `SharedMemory.read_since(cursor)`;
4. routes them **downstream first**: `IncidentUpdate` → Response, `Assessment` → new `ReportRequest`, `ContainmentAction` → nothing (already applied), `ReportRequest` → Reporting, and `Alert` → Investigation last. This way the Response Agent always assesses the newest incident version before more alerts create another one;
5. picks up messages the agents wrote during the same wake-up, so one alert can travel all the way to a report without waiting for a batch;
6. marks a `ReportRequest` whose assessment is no longer the latest as **superseded** (the synthetic run: 2 reports written, 20 superseded);
7. **retries** a failing message up to 3 times and lists the error, so one bad message never stops the stream;
8. checks for new **analyst-reviewed evidence** on each wake-up and re-investigates that network, so a severity raise from the dashboard reaches Response and containment during a running replay.

### The order messages flow in

For one new alert during a replay:

```mermaid
sequenceDiagram
  participant R as Replay (main thread)
  participant D as Detection Agent
  participant M as Shared memory
  participant X as Dispatcher (thread)
  participant I as Investigation
  participant P as Response
  participant S as Simulated layer
  participant W as Reporting
  R->>D: recorded flow (event time reached)
  D->>M: Alert (+ chain row, stage timings)
  D-->>X: notify()
  X->>M: read_since(cursor)
  X->>I: Alert
  I->>M: IncidentUpdate vN
  X->>P: IncidentUpdate vN
  P->>M: Assessment for vN
  P->>M: ContainmentAction (apply or hold)
  P->>S: apply to sim_* tables
  X->>M: ReportRequest (producer orchestrator)
  X->>W: ReportRequest
  W-->>W: validate evidence, write the report file
```

So the message order is **Alert → IncidentUpdate → Assessment → ContainmentAction → ReportRequest**, and each later message cites the ones before it (the Assessment its incident version, the ContainmentAction its assessment and alerts, the ReportRequest its assessment). An analyst action goes the other way: dashboard → API → a new analyst `ContainmentAction` (or reviewed evidence, which leads to a new `IncidentUpdate` version and the same chain again).

### API and dashboard

* **API** (`platform/api.py`, `platform/service.py`): FastAPI on `127.0.0.1:8000`. Live endpoints: `GET /api/live`, `/api/rules`, `/api/rules/history`, `/api/containment`, `/api/incidents/{id}/containment`, `/api/timing`, `/api/incidents/{id}/review-options`, `/api/audit`; `POST /api/rules/reset`, `/api/alerts/{id}/feedback`, `/api/containment/{action_id}/undo`, `/api/containment/{action_id}/approve`, `/api/incidents/{id}/evidence`. Full table in the README.
* **Dashboard** (`dashboard/app.py`): Streamlit on `127.0.0.1:8501`, eleven pages. It talks **only** to the API over HTTP and never opens the SQLite file. The Live Feed page polls `/api/live` every 2 seconds. How to use each page: [`user_guide.md`](user_guide.md).
* `scripts/run_platform.py --network <name> --runs outputs/live_stream` starts both and points them at `<runs>/<name>/sentinelai_live.db` and its `reports/` folder; it refuses to start when port 8000 or 8501 is already in use.
* **One administrator role**, over plain HTTP; the servers listen on `127.0.0.1` only. See [`LIVE_PLATFORM.md`](LIVE_PLATFORM.md).
