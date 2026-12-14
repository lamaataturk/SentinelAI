# Live replay: stage latencies

**Script:** `scripts/run_live.py` · **Metrics:** `sentinelai/platform/timing.py` · **Added:** 14 Dec 2026 (Omar)

Live mode replays **recorded** AIT Netflow records as a stream; it is not packet capture. All times are wall-clock seconds on the machine that ran the replay. "Event" is the moment the replay clock reached the flow's start time, so every metric includes any backlog of the pipeline. Definitions:

| Metric | From | To |
|---|---|---|
| Detection latency (event to alert) | replay clock reaches the flow's start | alert committed to shared memory |
| Ingest to alert (processing only) | flow handed to the Detection Agent | alert committed |
| Scoring | flow handed over | features, RF score and rules done |
| Replay lag | replay clock reaches the flow's start | flow handed over (backlog) |
| Time to incident | event of the trigger flow | first IncidentUpdate committed |
| Time to assessment / containment | event of the trigger flow | first Assessment / first automatic ContainmentAction committed |
| End to end | event of the trigger flow | first report file written |
| Incident update | event of the newest flow a later version adds | that version committed |

The trigger of an incident is the flow of the alert, among those in the incident's first version, that arrived last before that version was written (the arrival that made the incident exist). Anchoring on the incident's earliest alert would add the attack's own duration, which is not processing time.

Caveat for the slides: a real Netflow exporter sends a record when the flow ends (or at its active timeout, often 60 s or more), so a real deployment adds the flow's duration or that timeout to every number below.

## fox at x60 (to be measured)

The AIT files and the trained model are not in the repository, so this table has to be produced on a machine that has `data/processed/features_fox.csv.gz` (or the fox archive) and `outputs/malak_random_forest.joblib`:

```
python scripts/run_live.py --network fox --speed 60
# or only the attack day (about 24 min at x60):
python scripts/run_live.py --network fox --speed 60 --start 2022-01-18T00:00Z --end 2022-01-19T00:00Z --out outputs/live_stream/fox-18jan
```

Paste `outputs/live_stream/fox/latency_results.md` here. Also note from `live_summary.json`: `streaming_window_check` (live window features against the feature file), `dispatcher_busy_s`, `status.max_replay_lag_s`, and the number of reports written and superseded.

What to expect on fox, from the published batch runs: about 106,000 alerts (integration checklist) and a Reporting Agent run of 37 s on the full database (platform spec). In live mode the Investigation Agent re-investigates all of the network's stored alerts on every wake-up and each report validates the whole database first, so time to incident, incident update and end-to-end latency will grow over the replay. If the dispatcher cannot keep up, the latencies show it (they include the backlog); `--report-interval` trades report freshness for dispatcher time.

## Synthetic check (not AIT, not for the slides as a result)

To check the code and the metrics, the same command ran on the SYNTHETIC AIT-shaped network of `sentinelai/streaming/synthetic.py` (6 hours, 11,953 flows, a scan, a web attack and DNS exfiltration; small model trained on synthetic flows), 14 Dec 2026, 2-core cloud VM, Python 3.13:

```
python scripts/run_live.py --synthetic --speed 60
```

**synth replay at x60, 11,953 flows (SYNTHETIC)**

| Metric | n | Mean | p50 | p95 | Max |
|---|---:|---:|---:|---:|---:|
| Detection latency (event to alert) | 1,265 | 34.4 ms | 20.7 ms | 103.7 ms | 388.5 ms |
| Ingest to alert (processing only) | 1,265 | 27.6 ms | 14.2 ms | 91.3 ms | 229.2 ms |
| Scoring (features+RF+rules) | 1,265 | 4.9 ms | 4.4 ms | 8.3 ms | 40.4 ms |
| Replay lag | 1,265 | 6.8 ms | 1.9 ms | 27.8 ms | 245.9 ms |
| Time to incident | 1 | 147.1 ms | 147.1 ms | 147.1 ms | 147.1 ms |
| Time to assessment | 1 | 150.4 ms | 150.4 ms | 150.4 ms | 150.4 ms |
| Time to containment | 1 | 154.5 ms | 154.5 ms | 154.5 ms | 154.5 ms |
| End to end (to report) | 1 | 167.7 ms | 167.7 ms | 167.7 ms | 167.7 ms |
| Incident update | 311 | 320.4 ms | 307.9 ms | 510.9 ms | 1.04 s |

Other numbers of that run: 360 s wall for 6 h of event time; the dispatcher was busy 175 s and the Detection Agent 95 s; maximum replay lag 0.27 s; 312 incident versions, each assessed, 8 reports written and 298 report requests superseded by a newer version within the 30 s report interval; 0 contract errors, 0 dispatcher errors. All alerts fell into one incident (rated Low, so containment was `log_only`), which is why the incident rows have n = 1. Incident update latency already rises to about 0.3 s with 1,265 alerts because of the full re-investigation per wake-up; on fox it will be far larger.
