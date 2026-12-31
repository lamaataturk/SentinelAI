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

## fox at x60 (measured 14 Dec 2026, final defaults)

Run on the attack day, 18 Jan 2022 (99,965 flows, 56,505 of them attack flows; the 5 minutes before midnight are replayed too so every 18 Jan flow has a full window), from the original archive `fox_netflows.zip` with the deployed `malak_random_forest.joblib`, adaptive rules with the tuned floors (`docs/evaluation/adaptive_rules.md`) and containment on, on a 2-core cloud VM (Python 3.13):

```
python scripts/run_live.py --network fox --source zip --speed 60 --start 2022-01-17T23:55:00Z --end 2022-01-19T00:00:00Z
```

**fox, 18 Jan 2022 (attack day), replayed at x60 from the original archive, 99,974 flows, final defaults**

| Metric | n | Mean | p50 | p95 | Max |
|---|---:|---:|---:|---:|---:|
| Detection latency (event to alert) | 53,776 | 3.59 s | 2.74 s | 12.18 s | 12.44 s |
| Ingest to alert (processing only) | 53,776 | 94.7 ms | 56.7 ms | 195.1 ms | 2.15 s |
| Scoring (features+RF+rules) | 53,776 | 10.2 ms | 8.3 ms | 15.6 ms | 715.8 ms |
| Replay lag | 53,776 | 3.50 s | 2.68 s | 12.13 s | 12.38 s |
| Time to incident | 5 | 12.15 s | 4.89 s | 35.96 s | 41.39 s |
| Time to assessment | 5 | 20.17 s | 5.30 s | 67.50 s | 80.72 s |
| Time to containment | 5 | 20.24 s | 5.41 s | 67.58 s | 80.78 s |
| End to end (to report) | 5 | 23.21 s | 10.65 s | 72.22 s | 85.33 s |
| Incident update | 139 | 1.37 s | 145.3 ms | 8.12 s | 36.66 s |

Run facts: 1,444 s wall for 24 h 5 min of event time (x60 kept up overall); 53,776 alerts, exactly the batch Detection Agent's on the same flows (52,059 attack flows of 56,505, 1,717 benign; evaluation only, after the run); the thresholds never moved (version 1); 5 incidents, 145 incident versions, each assessed (all Low); containment logged all 5 and watched the hosts named by T1048 / T1595 (6 monitoring actions); 23 reports written and 120 requests superseded by a newer version; 0 contract or reference errors, 0 dispatcher errors, audit chain intact. The Detection Agent was busy 222 s and the dispatcher 365 s.

How to read it:

* **Processing per flow is fast** (scoring 8 ms median, ingest to alert 57 ms median). Detection latency (event to alert) is dominated by **replay lag**: during the scan, flows arrive faster than the agent handles them on 2 cores (shared with the dispatcher thread), so flows queue for up to 12 s. That backlog is the real cost of a burst at x60, not a measurement artefact.
* **Incidents split into two groups.** Those created while the dispatcher was idle took about 0.1 s to incident and 0.13 to 0.17 s end to end, including the main attack incident `inc-fox-77b7075fdda3` (52,937 alerts, the same incident ID as the batch run). Those whose first alert arrived during the attack burst waited 5 to 41 s for an incident and up to 85 s for a report, because each investigation pass re-reads every stored alert of the network (more than 50,000 by then) and each report validates the whole database first.
* **Incident updates**: median 0.15 s, p95 8.1 s, max 37 s, for the same reason.
* An earlier run of this code with the first adaptive floors (3,012 more alerts) gave the same picture: detection mean 4.1 s, time to incident p95 44 s, end to end p95 88 s.

### Why the run uses the archive, not the feature file

A first run replayed `features_fox.csv.gz` (`outputs/live_stream/fox-18jan`). Its live window features differed from the file for 42,819 of 99,965 flows, mostly `win5_conn_count` (lower in the replay). The cause is in the input, not the streaming code: the batch build on the same rounded records gives the same 42,815 differences. 351,546 of fox's 351,908 records have sub-millisecond start times, which the feature file rounds to the millisecond; 146,255 flows then share a start millisecond with another flow of the same host (mostly scan probes), and flows that start at the same time do not see each other in the past-only window. From the archive, the live window features equal the feature file for every 18 Jan flow (the only 4 differences are in the 5-minute warm-up before midnight, which has no earlier flows in the replay). **Replay from the archive** (`--source zip`, also what `--source auto` picks first). The latency numbers of the two runs are close (detection mean 5.1 s vs 4.1 s; time to incident p95 44 s in both; both with the first adaptive floors).

### Adaptive rules on fox

The first runs used the first adaptive floors: on 18 Jan the ports rule went from 10 to 5 during the quiet night, giving 4,681 benign alerts instead of 1,717 with fixed thresholds, for 48 more attack flows. The policy was then re-chosen on the validation network santos (`docs/evaluation/adaptive_rules.md`): the floor is now the tuned value, and the final run above gives exactly the fixed-threshold alerts on fox.

## Synthetic check (not AIT, not for the slides)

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

## wardbeck at x60: live alerts compared with the batch agent

Measured before the DNS rule change of 31 Dec 2026.

Run on 19 Jan 2022, the wardbeck day with the most attack flows (the 5 minutes before midnight are included in the window), from the original archive `wardbeck_netflows.zip` with the deployed `malak_random_forest.joblib`, default settings (adaptive rules and containment on). Machine: Windows laptop, Intel Core i7-12650HX (14 cores), 16 GB RAM, Python 3.15.2.

```
python scripts/run_live.py --network wardbeck --source zip --speed 60 --start 2022-01-18T23:55:00Z --end 2022-01-20T00:00:00Z --out outputs/live_stream/wardbeck-19jan
```

### Do the live alerts equal the batch Detection Agent's?

**Yes.** The batch `DetectionAgent` was run on the same flows from `features_wardbeck.csv.gz`, and the two sets of alerts were compared flow by flow.

| Check | Result |
|---|---:|
| Flows compared | 96,879 |
| Alerts, batch / live | 29,607 / 29,607 |
| Alerts only in batch / only in live | 0 / 0 |
| Alerts with a different detector or rule hits | 0 |
| Alerts with a different RF score (tolerance 1e-9) | 0 |
| Flows with different window features (live against the feature file) | 0 |

The thresholds stayed at version 1 for the whole run, so both agents used the same rule thresholds.

Evaluation only, using labels after the run: all 7,817 attack flows were alerted, and so were 21,790 benign flows. Only 26% of the alerts are attack flows. Equality with the batch agent shows that the live path is consistent, not that the detector is precise.

The comparison used this script (no project file was changed):

```python
import pandas as pd
from sentinelai.detection.agent import DetectionAgent
from sentinelai.platform.shared_memory import SharedMemory

run = "outputs/live_stream/wardbeck-19jan"
df = pd.read_csv("data/processed/features_wardbeck.csv.gz")
t = pd.to_datetime(df["start_time"], utc=True, format="mixed")
day = df[(t >= pd.Timestamp("2022-01-18T23:55:00Z")) & (t < pd.Timestamp("2022-01-20T00:00:00Z"))].reset_index(drop=True)

mem = SharedMemory(run + "/batch_compare.db")
DetectionAgent("outputs/malak_random_forest.joblib", mem).run(day)
batch = {a["evidence_refs"][0]: a for a in mem.read("Alert")}
live = {a["evidence_refs"][0]: a for a in SharedMemory(run + "/sentinelai_live.db").read("Alert")}
both = batch.keys() & live.keys()

print("flows compared:", len(day))
print("batch alerts:", len(batch), " live alerts:", len(live))
print("only in batch:", len(batch.keys() - live.keys()), " only in live:", len(live.keys() - batch.keys()))
print("different detector or rule hits:", sum((batch[k]["detector"], sorted(batch[k]["rule_hits"])) != (live[k]["detector"], sorted(live[k]["rule_hits"])) for k in both))
print("different RF score:", sum(abs(batch[k]["rf_score"] - live[k]["rf_score"]) > 1e-9 for k in both))
label = dict(zip("flow:" + day["flow_id"].astype(str), day["label"]))
print("attack flows:", int(day["label"].sum()), " attack alerted:", sum(label.get(k) == 1 for k in live), " benign alerted:", sum(label.get(k) == 0 for k in live))
```

### Latency

**wardbeck replay at x60, 96,879 flows (archive)**

| Metric | n | Mean | p50 | p95 | Max |
|---|---:|---:|---:|---:|---:|
| Detection latency (event to alert) | 29,607 | 210.8 ms | 59.4 ms | 936.3 ms | 4.21 s |
| Ingest to alert (processing only) | 29,607 | 117.8 ms | 42.4 ms | 527.2 ms | 3.11 s |
| Scoring (features+RF+rules) | 29,607 | 16.4 ms | 3.3 ms | 23.4 ms | 785.7 ms |
| Replay lag | 29,607 | 92.9 ms | 0.7 ms | 516.0 ms | 3.21 s |
| Time to incident | 6 | 19.14 s | 2.45 s | 78.49 s | 102.20 s |
| Time to assessment | 6 | 24.59 s | 12.66 s | 82.43 s | 104.04 s |
| Time to containment | 6 | 24.79 s | 12.92 s | 82.66 s | 104.18 s |
| End to end (to report) | 6 | 26.02 s | 15.02 s | 83.70 s | 104.75 s |
| Incident update | 281 | 804.3 ms | 438.6 ms | 2.29 s | 11.88 s |

Run facts: 29,607 alerts, 6 incidents (latest severity of all 6: Low), 290 incident updates and 290 assessments, 14 containment actions on the simulated layer (6 `log_only`, 8 `raise_monitoring`), 0 contract or reference errors, 0 dispatcher errors.

How to read it:

* A typical flow is handled quickly: the median event-to-alert time is 59.4 ms and the median replay lag 0.7 ms.
* Incidents take much longer than single alerts. With only 6 incidents, the p95 and maximum describe one or two slow cases, not a stable distribution.
* These timings should not be compared directly with the fox run above: the network, day and machine all differ.
* As noted at the top, a real exporter sends a record when a flow ends, which adds to every number here.
