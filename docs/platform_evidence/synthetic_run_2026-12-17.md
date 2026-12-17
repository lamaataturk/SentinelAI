# Synthetic live run used for the user guide (17 Dec 2026)

Source of every number in [`../user_guide.md`](../user_guide.md). **SYNTHETIC flows** (`sentinelai/streaming/synthetic.py`), not AIT data: these numbers check that the platform works and are not project results.

Machine: 2-core Linux cloud VM (absolute paths of that machine are shortened to repository paths below), Python 3.13.18, packages from `requirements.txt`. Branch `habiba/realtime-containment` at commit `6385325`. No code, test or configuration was changed.

## 1. Environment check

```
python scripts/check_platform_env.py
```

```
Python 3.13.18

Packages:
  OK       pandas        3.1.2      existing
  OK       numpy         2.5.5      existing
  OK       scikit-learn  1.10.0     existing
  OK       joblib        1.6.0      existing
  OK       pytest        9.2.0      existing
  OK       fastapi       0.168.2    L-6 API
  OK       uvicorn       0.58.0     L-6 API server
  OK       streamlit     1.68.0     L-6 dashboard
  OK       requests      2.34.2     L-6 dashboard -> API
  OK       httpx         0.29.0     L-6 API tests
  OK       altair        6.4.0      L-6 charts (installed with streamlit)

Existing SentinelAI modules:
  OK       sentinelai.contracts.messages
  OK       sentinelai.platform.shared_memory
  OK       sentinelai.platform.orchestrator
  OK       sentinelai.reporting.reporting_agent
  OK       sentinelai.reporting.traceability
  OK       sentinelai.response.response_agent

Dashboard config: found (.streamlit/config.toml)

READY
```

## 2. Replay

```
python scripts/run_live.py --synthetic --speed 600
```

Console output (exit code 0):

```
Replaying 11,953 recorded flows of synth (SYNTHETIC flows (sentinelai/streaming/synthetic.py), not AIT data) at x600.
This replays recorded Netflow records as a live stream; it is not packet capture.
Event time covered: 6.0 h -> about 0.6 min of wall time.
**synth replay at x600, 11,953 flows (SYNTHETIC)**

| Metric | n | Mean | p50 | p95 | Max |
|---|---:|---:|---:|---:|---:|
| Detection latency (event to alert) | 1,184 | 25.2 ms | 15.2 ms | 62.4 ms | 201.0 ms |
| Ingest to alert (processing only) | 1,184 | 16.0 ms | 10.5 ms | 37.6 ms | 194.7 ms |
| Scoring (features+RF+rules) | 1,184 | 3.9 ms | 3.6 ms | 6.3 ms | 11.0 ms |
| Replay lag | 1,184 | 9.1 ms | 3.9 ms | 33.3 ms | 190.4 ms |
| Time to incident | 1 | 113.8 ms | 113.8 ms | 113.8 ms | 113.8 ms |
| Time to assessment | 1 | 135.7 ms | 135.7 ms | 135.7 ms | 135.7 ms |
| Time to containment | 1 | 164.7 ms | 164.7 ms | 164.7 ms | 164.7 ms |
| End to end (to report) | 1 | 204.6 ms | 204.6 ms | 204.6 ms | 204.6 ms |
| Incident update | 21 | 404.6 ms | 258.1 ms | 907.9 ms | 989.1 ms |

{
  "messages": {
    "Alert": 1184,
    "IncidentUpdate": 22,
    "Assessment": 22,
    "ContainmentAction": 3,
    "ReportRequest": 22
  },
  "incidents": 1,
  "severity_latest": {
    "Low": 1
  },
  "containment": {
    "log_only:apply": 1,
    "raise_monitoring:apply": 2
  },
  "threshold_versions": {
    "synth": 1
  },
  "streaming_window_check": null
}
Summary: outputs/live_stream/synth/live_summary.json; contract/reference errors: 0; dispatcher errors: 0
```

Selected fields of `outputs/live_stream/synth/live_summary.json` (written by the same run):

| Field | Value |
|---|---|
| `wall_s` | 36.1 |
| `detection_busy_s` / `dispatcher_busy_s` | 30.1 / 20.6 |
| `alerts_by_detector` | rf 621, hybrid 493, rules 70 |
| `status.dispatcher` | reports_written 2, reports_superseded 20, wakeups 35, given_up 0 |
| `status.max_replay_lag_s` | 0.193 |
| `status.flows_per_s` | 330.8 |
| `audit_chain` | status intact, chained 1,253 |
| `evaluation_only` (labels read after the run, never by an agent) | attack flows replayed 1,120, alerted 1,114; benign flows alerted 70 |

## 3. Platform

```
python scripts/run_platform.py --network synth --runs outputs/live_stream
```

```
SentinelAI (live mode, network synth)
  API:       http://127.0.0.1:8000  (docs: /docs)
  Dashboard: http://127.0.0.1:8501
Press Ctrl+C to stop both.
```

`GET /api/system` then reported `messages_stored` 1,253, `simulated_containment_actions` 3 and the warning "No flow file configured: flow: references are not checked." (there is no feature file for the synthetic network).

## 4. Analyst actions taken for screenshots 15 to 18

Both on this synthetic database only, through the dashboard:

| Action | Result read back from the API |
|---|---|
| Containment → incident `inc-synth-a33c4e4c844c` → **Undo** on `act-ce73fd6a4d12f839` (`raise_monitoring` on 172.17.130.196), analyst "Lama" | `GET /api/containment`: that action `undone`, the other two `active`; one simulated firewall rule left (10.0.1.20). `GET /api/audit`: status intact, 1,254 messages chained |
| Adaptive Rules → **Reset to the tuned thresholds**, analyst "Lama" | `GET /api/rules/history?network=synth`: versions 2 and 3, both `analyst_reset` with the tuned values 10 / 1000 / 450 (two resets because Enter in the analyst box also submitted the form) |

## 5. Running Live Feed (screenshot 21)

A second replay into its own folder, watched by a second platform on spare ports:

```
python scripts/run_live.py --synthetic --speed 60 --out outputs/live_stream/synth-watch
python scripts/run_platform.py --network synth-watch --runs outputs/live_stream --api-port 8001 --dashboard-port 8502
```

The screenshot was taken at replay clock 2022-01-18 02:37:36 UTC: 5,310 of 11,953 flows, 514 alerts, 83 incident versions / 83 assessments, max replay lag 0.09 s. This replay was stopped after the screenshot; its numbers are not used anywhere else.

## 6. Platform and live-mode tests

```
python -m pytest -q tests/test_shared_memory.py tests/test_audit_chain.py tests/test_live_api.py tests/test_live_dashboard.py tests/test_containment.py tests/test_timing.py tests/test_streaming.py tests/test_adaptive_rules.py tests/test_review_escalation.py
```

```
86 passed, 1 warning in 56.74s
```

The warning: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated` (from the installed FastAPI/Starlette versions). The full suite (`python -m pytest`) was not run for these docs.
