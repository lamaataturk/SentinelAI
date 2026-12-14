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

## fox at x60 (measured 14 Dec 2026)

Run on the attack day, 18 Jan 2022 (99,965 flows, 56,505 of them attack flows; the 5 minutes before midnight are replayed too so every 18 Jan flow has a full window), from the original archive `fox_netflows.zip` with the deployed `malak_random_forest.joblib`, adaptive rules and containment on, on a 2-core cloud VM (Python 3.13):

```
python scripts/run_live.py --network fox --source zip --speed 60 --start 2022-01-17T23:55:00Z --end 2022-01-19T00:00:00Z
```

**fox, 18 Jan 2022 (attack day), replayed at x60 from the original archive, 99,974 flows**

| Metric | n | Mean | p50 | p95 | Max |
|---|---:|---:|---:|---:|---:|
| Detection latency (event to alert) | 56,788 | 4.13 s | 4.72 s | 6.87 s | 7.30 s |
| Ingest to alert (processing only) | 56,788 | 98.5 ms | 59.7 ms | 217.8 ms | 2.88 s |
| Scoring (features+RF+rules) | 56,788 | 17.5 ms | 8.7 ms | 22.9 ms | 685.1 ms |
| Replay lag | 56,788 | 4.03 s | 4.64 s | 6.81 s | 7.22 s |
| Time to incident | 11 | 16.89 s | 6.20 s | 44.27 s | 45.89 s |
| Time to assessment | 11 | 28.08 s | 6.55 s | 82.58 s | 82.91 s |
| Time to containment | 11 | 28.18 s | 6.70 s | 82.68 s | 83.01 s |
| End to end (to report) | 11 | 32.11 s | 13.21 s | 88.17 s | 88.43 s |
| Incident update | 221 | 1.54 s | 244.3 ms | 7.44 s | 49.84 s |

Run facts: 1,444 s wall for 24 h 5 min of event time (x60 kept up); 56,788 alerts, 11 incidents, 235 incident versions, each assessed (all Low, so containment was `log_only` 11 times), 35 reports written and 195 requests superseded by a newer version; 0 contract or reference errors, 0 dispatcher errors, audit chain intact. The Detection Agent was busy 276 s and the dispatcher 517 s.

How to read it:

* **Processing per flow is fast** (scoring 9 ms median, ingest to alert 60 ms median). Detection latency (event to alert) is dominated by **replay lag**: during the scan, flows arrive faster than about 60 per second (the agent's throughput at about 17 ms per flow on 2 cores, shared with the dispatcher thread), so flows queue for up to 7 s. That backlog is the real cost of a burst, not a measurement artefact.
* **Incidents split into two groups.** Those created while the dispatcher was idle took 0.1 to 0.2 s to incident and 0.1 to 0.3 s end to end, including the main attack incident `inc-fox-77b7075fdda3` (54,334 alerts, the same incident ID as the batch run). Those whose first alert arrived during the attack burst waited 33 to 46 s for an incident and up to 88 s for a report, because each investigation pass re-reads every stored alert of the network (more than 50,000 by then) and each report validates the whole database first.
* **Incident updates**: median 0.24 s, p95 7.4 s, max 50 s, for the same reason.

### Why the run uses the archive, not the feature file

A first run replayed `features_fox.csv.gz` (`outputs/live_stream/fox-18jan`). Its live window features differed from the file for 42,819 of 99,965 flows, mostly `win5_conn_count` (lower in the replay). The cause is in the input, not the streaming code: the batch build on the same rounded records gives the same 42,815 differences. 351,546 of fox's 351,908 records have sub-millisecond start times, which the feature file rounds to the millisecond; 146,255 flows then share a start millisecond with another flow of the same host (mostly scan probes), and flows that start at the same time do not see each other in the past-only window. From the archive, the live window features equal the feature file for every 18 Jan flow (the only 4 differences are in the 5-minute warm-up before midnight, which has no earlier flows in the replay). **Replay from the archive** (`--source zip`, also what `--source auto` picks first). The latency numbers of the two runs are close (detection mean 5.1 s vs 4.1 s; time to incident p95 44 s in both).

### Adaptive rules on fox: more alerts, mostly false

Same 18 Jan flows, evaluation only (labels read after the run):

| Thresholds | Attack flows alerted (of 56,505) | Benign flows alerted | Precision |
|---|---:|---:|---:|
| Fixed, tuned (batch Detection Agent: 10 / 1000 / 450) | 52,059 | 1,717 | 96.8% |
| Adaptive (this run) | 52,107 | 4,681 | 91.8% |

On fox the only change was `R-MANY-PORTS-5MIN`, lowered 10 → 8 → 7 → 6 → 5 between 03:00 and 06:00, its hard lower bound. The baseline was learned from the quiet night (5 to 12 hosts, at most 4 distinct ports per host), so 1.25 × that is far below the daytime traffic, and the rule then fired on 2,964 more benign flows for 48 more attack flows. After the attack starts, hosts that raise alerts are kept out of learning, so the threshold stayed at 5. This is a result for the team to decide on (see the detection spec): raise the lower bound of the ports rule to the tuned 10 (it could then only loosen), require more hosts or a full day before the first change, or keep adaptation off by default and turn it on per network with analyst feedback.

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
