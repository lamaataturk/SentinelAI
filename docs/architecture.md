# SentinelAI architecture (as implemented)

Drawn from the code on `reem/phase4-integration`. Each box names the module that implements it.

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
| `messages` | `platform/shared_memory.py` | agents, Orchestrator | API (read-only), Reporting |
| `investigation_observations`, `evidence_observations` | `platform/shared_memory.py` | analyst review via the API | Investigation, Response |
| `evidence_events`, `evidence_links` | `telemetry/store.py` | telemetry ingestion (`telemetry/ingest.py`) | incident evidence view |
| `investigation_signals` | `investigation/anomaly.py` | flow anomaly model (research path) | incident signals view |
| `behavioral_findings.json` | `scripts/build_live_findings.py` | offline build next to the DB | `/api/findings*`, findings page |

The API opens databases with `sqlite_access.connect_readonly` (`mode=ro` URI), so serving data never creates or changes tables. Both servers bind to `127.0.0.1`, and Host headers other than the allowed list get `400`.
