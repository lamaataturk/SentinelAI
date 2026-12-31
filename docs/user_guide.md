# SentinelAI dashboard: user guide

**Owner:** Lama (platform and dashboard) · **Written:** 17 Dec 2026, on branch `habiba/realtime-containment`

This guide explains every page of the analyst dashboard (`sentinelai/dashboard/`), including the four live-mode pages added on 14 Dec 2026: **Live Feed**, **Containment**, **Adaptive Rules** and **Timing**. Windows setup and troubleshooting are in [`setup_windows.md`](setup_windows.md); how the pieces fit together is in [`architecture.md`](architecture.md).

> **Two things to say first when you demo.** (1) Live mode *replays recorded* AIT Netflow records as a stream; it is not packet capture. (2) Containment acts only on a **simulated** enforcement layer (tables in the SQLite file). Nothing on a real network, firewall or host is ever changed.

## 1. Get data on the screen

The screenshots in this guide come from the **synthetic** replay, which needs no AIT data and no trained model (it trains a small model on synthetic flows). Two terminals, both in the repository folder with the virtual environment active:

```powershell
# Terminal 1: replay 6 hours of SYNTHETIC flows at x600 (about 40 s)
python scripts/run_live.py --synthetic --speed 600

# Terminal 2: start the API and the dashboard on that run
python scripts/run_platform.py --network synth --runs outputs/live_stream
```

Then open http://127.0.0.1:8501. Stop both servers with `Ctrl+C` in terminal 2.

To watch the replay **while it is running**, start terminal 2 a few seconds after terminal 1 (the database file must exist first). At x600 the replay is over in under a minute, so for a slower demo use `--speed 60` (about 6 minutes) and a new output folder, because `run_live.py` refuses to write into an existing database:

```powershell
python scripts/run_live.py --synthetic --speed 60 --out outputs/live_stream/synth-watch
python scripts/run_platform.py --network synth-watch --runs outputs/live_stream
```

With the real AIT data and the trained model, replace `--synthetic` by `--network fox` (see the README, "Live mode").

### What the synthetic run produced (for reference)

Measured on 17 Dec 2026 on a 2-core Linux VM, Python 3.13, with the two commands above. The full console output is in [`platform_evidence/synthetic_run_2026-12-17.md`](platform_evidence/synthetic_run_2026-12-17.md). These are **synthetic** numbers to check that the pages work; they are not results about AIT and do not belong on the results slides.

| Item | Value | Where it comes from |
|---|---:|---|
| Flows replayed | 11,953 | `run_live.py` console |
| Wall time | 36.1 s | `live_summary.json`, `wall_s` |
| Alerts | 1,184 (rf 621, hybrid 493, rules 70) | `live_summary.json`, `alerts_by_detector` |
| Incidents (latest versions) | 1, rated Low | console, `incidents`, `severity_latest` |
| Incident versions / assessments / report requests | 22 / 22 / 22 | console, `messages` |
| Containment actions | 3 (`log_only` 1, `raise_monitoring` 2) | console, `containment` |
| Reports written / superseded | 2 / 20 | `live_summary.json`, `status.dispatcher` |
| Contract or reference errors, dispatcher errors | 0, 0 | console last line |
| Audit chain | intact, 1,253 messages chained | `live_summary.json`, `audit_chain` |

## 2. Screenshots

All screenshots are in [`screenshots/`](screenshots/). They were taken from the synthetic run above at 1440×900. If you retake them on your own computer for the slides, take the same views in the same order:

| File | Page and what to show | Before taking it |
|---|---|---|
| `01_overview.png` | Overview, top of page | nothing |
| `02_activity_detection.png` | Activity & Detection, *Activity* tab | nothing |
| `03_incident_investigation.png` | Incident Investigation, the five questions | nothing |
| `04_behavioural_findings.png` | Behavioural Findings (empty for the synthetic run) | nothing |
| `05_attack_kill_chain.png` | ATT&CK & Kill Chain strip and techniques | nothing |
| `06_incident_reports.png` | Incident Reports with a report open | nothing |
| `07_human_review.png` | Human Review with the pending recommendations | nothing |
| `08_live_feed.png` | Live Feed after the replay finished | nothing |
| `21_live_feed_running.png` | Live Feed **while the replay runs** (green "Replay running" badge) | start the x60 run above, wait until the replay clock passes 02:00 (the synthetic attack starts then) |
| `09_containment.png` | Containment, top: the four counters and the first action | nothing |
| `12_containment_history.png` | Containment, one action with *History and how to undo* opened | type an analyst name, pick the incident, open the expander |
| `13_containment_raise_severity.png` | Containment, *Raise the severity with reviewed evidence* form | same incident picked; do **not** press the button |
| `14_containment_report.png` | Containment, the containment report under the form | scroll down |
| `15_containment_after_undo.png` | Containment after **Undo** on one `raise_monitoring` action | press Undo on the second card |
| `16_containment_firewall_after_undo.png` | Mock firewall and blocklist after the undo (one rule left) | scroll down |
| `10_adaptive_rules.png` | Adaptive Rules, version 1, before any reset | nothing |
| `17_adaptive_rules_after_reset.png` | Adaptive Rules after **Reset** (green message, new version) | type a name and press Reset |
| `18_adaptive_rules_history.png` | Adaptive Rules, versioned change log | scroll down |
| `19_adaptive_rules_feedback.png` | Adaptive Rules, alert feedback form | scroll down |
| `11_timing.png` | Timing, top: four headline metrics and the full table | nothing |
| `20_timing_per_incident.png` | Timing, per-incident table and chart | scroll down |

Screenshots 15 to 18 show the result of real button presses on the synthetic database (one Undo, then a reset). Take every screenshot except 15 to 18 **before** pressing Undo or Reset, because those buttons change what the pages show. In our capture the reset ran twice (versions 2 and 3), because pressing **Enter** in the analyst box of the reset form also submits the form; type the name, then click the button without pressing Enter.

## 3. Things that are the same on every page

* **Sidebar:** the page list, and three badges from `GET /api/health`: *API online* (or red *API offline*), the mode (`demo` or `live`) and the data source (*Agent output*, or a yellow *Demo data (synthetic)* badge for fixtures). **Refresh data** reloads the page.
* **The dashboard only talks to the API** (`http://127.0.0.1:8000`). It never opens the SQLite file. If the API is down every page shows "Backend not reachable".
* **Missing values** are shown as "not available" or "not recorded", never as 0. Severity colours always come with a text label. All time axes are UTC.
* **Decisions are recorded under the signed-in administrator.** Entries made before 30 Dec 2026 hold self-reported names.
* **Demo banner:** with the fixtures (`python scripts/init_demo.py`) every page shows "DEMONSTRATION DATA". Agent output (live runs) has no banner.

## 4. The analyst pages

### Overview (`01_overview.png`)
The run as a six-step pipeline: flows → Detection Agent (alerts by method) → Investigation Agent (incidents, and how many alerts were grouped or filtered as routine) → Response Agent (assessments by severity) → Reporting Agent (reports, evidence check) → analyst (pending decisions). Below: *Incidents to open first* with an **Investigate** button, the severity chart and alert activity over time. In the synthetic run the flow step says "Not available" because this database has no batch run summary; that is expected.

### Activity & Detection (`02_activity_detection.png`)
Three tabs. **Activity:** the Random Forest score of every alert by detection method, alerts over time, busiest sources and destinations. **Alerts:** filters (text, type, method, incident severity, IP, minimum score), 100 per page, and each alert's details with its evidence and the original flow (only when a feature file is configured; the synthetic run has none, so the page warns that `flow:` references are not checked). **Model evaluation (ground truth):** saved offline results; they use labels, which the agents never read.

### Incident Investigation (`03_incident_investigation.png`)
Pick an incident and a version. The top card answers five questions: what happened, when, which hosts, why the alerts are linked, what to check next. Badges show severity, link confidence, evidence strength and "Possible incident, not confirmed". Below it the version progression (v1 … v22 in the synthetic run), then the views: *Story*, *Relationships* (host graph), *Reasoning* (every link and why), *Investigation* (ten-step record), *Correlated telemetry*, *Behavioral signals*, *Alerts & evidence*, *Assessment*, and *Ask SentinelAI* (a read-only assistant that cites evidence; without a `GROQ_API_KEY` on the API it shows the most relevant evidence instead of a written answer).

### Behavioural Findings (`04_behavioural_findings.png`)
Findings from the label-free behaviour baselines. They are model observations, not alerts. The synthetic run has no findings file, so the page says how to make one (`scripts/build_live_findings.py`). On a real network it lists findings with filters, or grouped by host and behaviour.

### ATT&CK & Kill Chain (`05_attack_kill_chain.png`)
The seven Kill Chain stages for the chosen incident (strongly supported, weakly supported, analyst-reviewed, not observed) and the candidate ATT&CK techniques with their support and every evidence reference. In the synthetic run T1048 and T1595 are **weak** and no stage has a hypothesis. "Not observed" means no evidence was mapped to the stage, not that the stage did not happen.

### Incident Reports (`06_incident_reports.png`)
Reports written by the Reporting Agent. Pick a report to read it; **Download Markdown**, **Download evidence CSV** (every alert with its references, for large incidents) and **Open the incident**. *Generate a report with the Reporting Agent* creates one for an assessment. In live mode, report section 12 lists the incident's simulated containment actions.

### Human Review (`07_human_review.png`)
The Response Agent's recommendations for the current assessment of each incident. Each has a justification, its technique and the evidence. Type your name and an optional comment, then **Approve** or **Reject**. A decision is only recorded (append-only table `human_reviews`); SentinelAI never carries out a recommendation. Decisions are accepted only for the incident's latest version (the API answers 409 otherwise).

## 5. The live-mode pages

### Live Feed (`08_live_feed.png`, `21_live_feed_running.png`)

Shows the replay of `scripts/run_live.py` as it happens. It refreshes every 2 seconds; switch **Refresh every 2 seconds** off to freeze the page.

| Element | Meaning |
|---|---|
| Badges | replay state (*running*, *draining* while the agents finish, *finished*), speed, network |
| Progress bar | recorded flows replayed out of the total |
| Replay clock (event time) | the capture time the replay has reached, and the capture's first and last event |
| Flows per second | wall-clock throughput |
| Alerts written | alerts the Detection Agent wrote, and how many are stored |
| Incidents / assessments | incident **versions** and assessments so far (each new version is assessed) |
| Max replay lag | how far the pipeline fell behind the replay clock; it grows when flows arrive faster than they are handled |
| Caption | status note, last update, rule threshold changes so far, dispatcher errors |
| Newest alerts | per flow: start time, alert ID, detector (`rf`, `rules`, `hybrid`), IPs, port, RF score, rules that fired, **rule version** in force, evidence (`flow:` reference) |
| Newest agent messages | IncidentUpdate (purple), Assessment (yellow), ContainmentAction (red), ReportRequest (blue), newest first |

In `21_live_feed_running.png` the x60 replay was at 02:37 event time: 5,310 of 11,953 flows, 514 alerts, 83 incident versions and 83 assessments, maximum replay lag 0.09 s. After the run (`08_live_feed.png`, x600): 11,953 flows, 1,184 alerts, 22 versions and 22 assessments, maximum lag 0.19 s.

If no replay has written to the database, the page says how to start one.

### Containment (`09`, `12` to `16`)

What the Response Agent did, after rating severity, on the **simulated** enforcement layer.

**Counters:** Actions (all, simulated), Active (in force on the simulated layer), Waiting for you (held because the target is a critical asset), Undone (by an analyst).

**Filters:** choose one incident or *All incidents*. Cards are sorted: waiting for confirmation first, then active, then undone.

**Each action card** shows the action and its target (for example `raise_monitoring on 172.17.130.196`), the incident, the catalogue rule (`CONTAIN-LOW-LOG`, `CONTAIN-LOW-WATCH`, …), the reason, the evidence it cites (incident, assessment, alerts), its status and severity. **History and how to undo** lists every operation on that action (who, when, why, message ID) and the exact undo instructions, both for the dashboard and for the API (`12_containment_history.png`).

**Undo** (active actions). Optionally add a comment, press **Undo**. The API writes an analyst `ContainmentAction` with operation `revert` that cites the action it undoes, and removes the simulated rule or blocklist entry. An undone action is never re-applied automatically for that incident, also not by a later incident version. In `15_containment_after_undo.png` the undo of `raise_monitoring` on 172.17.130.196 was recorded as a new message; the counters went from 3 active / 0 undone to 2 active / 1 undone, and the mock firewall kept only the rule for 10.0.1.20 (`16_containment_firewall_after_undo.png`). The audit chain stayed intact (1,254 messages chained, checked with `GET /api/audit`).

**Confirm / Decline** (actions *waiting for confirmation*). Isolating a host marked `critical` in the asset inventory is never applied automatically: it is written as `hold`. **Confirm** applies it on the simulated layer (`POST /api/containment/{action_id}/approve`); **Decline** undoes it. The synthetic run has no such action, because its only incident is Low (isolation needs High or Critical), so there is no screenshot of these buttons. Confirming an action that is not waiting, or undoing one twice, is refused (409).

**Raise the severity with reviewed evidence** (`13_containment_raise_severity.png`; shown when one incident is picked). Detector alerts alone only give *weak* technique support, so incidents stay Low. After checking the real log behind an alert:

1. choose the **technique** you confirmed (each entry says its current support and whether it can become strong; a scan, T1595, stays weak unless its source is declared external with `--external-sources`),
2. choose the **alert** you checked (the list shows the first 20 that cite the technique),
3. type the **log you checked** as a `raw_log:` reference, for example `raw_log:dns-server/query.log#2022-01-18T13:05`,
4. optionally a **second, independent log** for the Kill Chain stage (it must be a different reference),
5. press **Confirm evidence and re-rate**.

The evidence is stored as analyst-verified, the Investigation Agent writes a new incident version in which the technique is strong, the **unchanged** severity policy re-rates it (one strong technique: Medium; three linked stages including strong Actions on Objectives: High) and containment escalates on its own. A running replay picks it up on its next wake-up. The form refuses an alert that is not in the incident's latest version, an empty reference, a stage log for a technique that has no stage, and a stage log equal to the first one (422). A reference typed without the `raw_log:` prefix gets the prefix added. Only use this with a log you really checked: it is how a person's judgement enters the system. We did **not** submit this form for the screenshots.

**Mock firewall, mock blocklist, simulated pages:** the active simulated rules (every rule text starts with `SIMULATED`), blocked IPs, and simulated pages to the on-call analyst (Critical only).

**Containment report** (`14_containment_report.png`): what was detected, the severity and why, every action with time, operator, reason and evidence, and how to undo each. **Download the containment report** saves it as Markdown; **Open the incident** goes to Incident Investigation.

### Adaptive Rules (`10`, `17` to `19`)

The three rule thresholds of the Detection Agent (`R-MANY-PORTS-5MIN`, `R-DNS-VOLUME-HIGH`, `R-DNS-LARGE-QUERY`). The Random Forest is never retrained.

* **Network** selector, then **Current thresholds · version N**: each rule's value, the feature it tests, its tuned start and its hard bounds (many ports [10, 25], DNS volume [1000, 1500], DNS size [450, 540]). A value equal to the tuned start is blue; a moved value is yellow.
* **Reset to the tuned thresholds:** type your name, click the button. It writes a new version with the tuned values (source `analyst_reset`); a running replay picks it up within a second. In `17_adaptive_rules_after_reset.png` the page shows "version 3 restores the tuned thresholds" (see the note on Enter in section 2).
* **Threshold over time:** one chart per rule, plotted at the event time of each change (or the wall time when a change has no event time, as with resets).
* **Versioned change log** (`18_adaptive_rules_history.png`): version, rule, old value, new value, source (`initial`, `baseline`, `feedback`, `analyst_reset`), reason, event time, wall time. Every alert also records the version that fired it, visible on the Live Feed.
* **Safety events:** for example the drift guard stopping rises after six in a row. Shown only when there are any.
* **Analyst feedback on an alert** (`19_adaptive_rules_feedback.png`): paste an alert ID, choose **Reject (false positive)** or **Confirm (true positive)**, name, comment, **Record feedback**. Rejected alerts can raise a rule (at least two, never above its ceiling); a confirmed alert caps the rule at the value that caught it. The Detection Agent reads feedback at its next threshold update.

In the synthetic run the thresholds never moved (version 1, 0 threshold changes) until the reset. On AIT the same is expected: since 14 Dec 2026 each rule's floor is its tuned value, so the baseline can only make a rule less sensitive (`docs/evaluation/adaptive_rules.md`).

### Timing (`11_timing.png`, `20_timing_per_incident.png`)

How long each stage of the live pipeline took, in wall-clock time. "Event" is the moment the replay clock reached the flow's start.

* **Four headline metrics:** detection latency (event to alert), time to incident, time to containment, end to end (to the report), each with p95 and n.
* **All metrics table:** mean, p50, p95, max and the definition of each metric. **Download the table** gives the Markdown table for the slides (the same table `run_live.py` writes to `latency_results.md`).
* **Per incident:** versions, alerts, the trigger alert (the arrival that made the incident exist) and its four times, with a bar chart.

Synthetic run at x600 (from the table on the page and the `run_live.py` console): detection latency mean 25.2 ms (p95 62.4 ms, n = 1,184), time to incident 113.8 ms, to containment 164.7 ms, end to end 204.6 ms (n = 1, one incident). For AIT numbers use `docs/evaluation/live_latency.md` (fox at x60), not these.

## 6. What you should be able to answer

* **Is this real-time detection on live traffic?** No. It replays recorded Netflow records in start-time order at a chosen speed. Per-flow processing is real; the input is a recording. A real exporter sends a record when the flow ends, which would add the flow's duration to every latency.
* **Can the system block a real IP?** No. All containment is rows in `sim_*` tables of the SQLite file. Undo, Confirm and Decline only change those rows and add an analyst message.
* **Why is everything Low?** Detector alerts only give weak technique support, and the severity policy needs strong (analyst-reviewed) evidence for Medium or higher. The *Raise the severity* form is the designed path upward.
* **What stops the adaptive rules from being poisoned?** The floor is the tuned value, there is a hard ceiling, a +10% step limit per update, flagged flows are never learned, one host cannot set the threshold, and a drift guard stops repeated rises. Everything is logged and one click resets it.
* **Who can press these buttons?** Only a signed-in administrator. Both servers listen on `127.0.0.1` only.
* **How do you know nobody edited the message log?** Each message is hash-chained to the one before it (`GET /api/audit` recomputes the chain); see `architecture.md`.

## Exports, evaluation and the language model (31 Dec 2026)

* **Report as PDF:** *Reports*, or *View report* on the Live Monitor, then **Download PDF**. It holds the same text as the stored report.
* **Model evaluation:** *System*, first tab. Measured on recorded networks the model never saw. Your own traffic has no labels, so no accuracy can be stated for it.
* **Written answers (optional):** without a key *Ask SentinelAI* shows the stored evidence that fits the question. For written answers copy `.env.example` to `.env`, put your free key from console.groq.com after `GROQ_API_KEY=` and restart. `.env` is never committed and the key never reaches the browser. Questions and the matching evidence, including IP addresses, are then sent to Groq.
