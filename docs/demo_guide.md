# Graduation demonstration guide (real AIT data)

Every step runs the project's own code on the real AIT NetFlow data. Nothing in this demonstration uses fixtures or synthetic data. The expected outputs are what the dry run on 4 Dec 2026 produced (section "Dry run").

Commands are for Windows PowerShell from the repository root. On Linux/macOS replace `.venv\Scripts\python.exe` with `.venv/bin/python`.

## Prerequisites (do these before the presentation)

| What | Command / check | Time |
|---|---|---|
| Python environment | `.venv\Scripts\python.exe scripts\check_platform_env.py` prints `READY` | seconds |
| AIT archives | `data\raw\ait\downloads\` holds the eight `<network>_netflows.zip` files and `label_info.txt` (Zenodo 13168643) | download once |
| Feature files | `data\processed\features_<network>.csv.gz` for all eight networks (`scripts\build_features.py --data-dir data\raw\ait\downloads --networks all`) | about 10 min |
| Detection model | `.venv\Scripts\python.exe scripts\run_malak_pipeline.py --data data\processed --train-networks russellmitchell,shaw --validation-networks santos --test-networks fox,harrison,wardbeck,wheeler,wilson --output outputs\detection_run` | about 5 min |
| Behaviour baselines | `.venv\Scripts\python.exe scripts\research_robust_baselines.py` (writes `outputs\research\baselines`) | about 15 min |
| Fox run | step 3 below, done once in advance (about 4 min) so the live part is not waiting on it | |

Ports 8000 and 8501 must be free (`scripts\run_platform.py` stops with a message if they are not; use `--api-port 8010 --dashboard-port 8511`).

## The demonstration

### 1. Dataset ingestion (show, don't rebuild)

```
Get-ChildItem data\raw\ait\downloads
Get-Content data\processed\features_fox.summary.json
```

Expected: eight network archives and `label_info.txt`; the fox summary lists 351,908 rows (280,735 normal, 71,173 suspicious) and the file's SHA-256. Say: each AIT network is a separate simulated company; labels come from AIT's attack timeline (`docs/data/H3_labeling_rule.md`) and are used only for evaluation.

### 2. Feature processing

Optional live rebuild of one network into a scratch folder (the original files are not touched):

```
.venv\Scripts\python.exe scripts\build_features.py --data-dir data\raw\ait\downloads --networks fox --out-dir outputs\demo_features
```

Expected: `outputs\demo_features\features_fox.summary.json` shows the same `content_sha256` as `data\processed\features_fox.summary.json` (`94734522…`). Features are per-flow values plus past-five-minute host windows (`sentinelai/data/features.py`); nothing looks into the future.

### 3. Detection Agent → Investigation → Response → Reporting (one command)

```
.venv\Scripts\python.exe scripts\run_live_pipeline.py --features data\processed\features_fox.csv.gz --model outputs\detection_run\malak_random_forest.joblib --out outputs\demo\live_fox
```

Write into a **new** folder: `run_live_pipeline.py` refuses an existing database, and `outputs\phase3\live_fox` is the published run that the dashboard and the evaluations read. Labels are dropped before the Detection Agent sees the file. Expected on fox: 107,778 alerts, 35 incidents, 7,130 alerts outside any incident, 0 contract errors, all incidents Low (measured in the 4 Dec dry run). The output folder has `sentinelai_live.db` (the shared memory), `reports\` and `all3_live_summary.json`.

### 4. Behavioural findings and 5. alert-finding correlation

```
.venv\Scripts\python.exe scripts\build_live_findings.py --db outputs\demo\live_fox\sentinelai_live.db --features data\processed\features_fox.csv.gz
```

Reads the stored alerts and incidents read-only and writes `behavioral_findings.json` next to the database. Expected on fox: 178 findings, each linked to the alerts on its flows and to incidents. Findings are model observations: they do not raise alerts and do not change severity.

### 6-8. Integrity check of the whole chain

```
.venv\Scripts\python.exe scripts\verify_four_agent_integration.py --run outputs\demo\live_fox --features data\processed\features_fox.csv.gz
```

Expected: 20/20 checks pass (alert IDs, ML scores, incident links, finding references, idempotent restart, agent failure, missing evidence, read-only).

### 9. Dashboard

```
.venv\Scripts\python.exe scripts\run_platform.py --runs outputs\phase3 --network live_fox
```

Open http://127.0.0.1:8501. Walk through:

1. **Overview**: the run, flows processed, alerts and incidents of fox.
2. **Activity & Detection**: an alert with its RF score, the rule that fired and its flow.
3. **Incident Investigation**: open the largest incident. Story → Relationships → Reasoning (each link with host, time gap and strength) → Investigation (statements labelled Observed fact, Verified detection, Model observation, Statistical deviation, Hypothesis, Analyst conclusion) → Assessment (severity Low, policy rule, reasons, advice-only recommendations).
4. **Behavioural Findings**: switch to "Grouped by host and behaviour", expand a group, open one occurrence as the full finding card with its supporting flows and linked alerts.
5. **ATT&CK & Kill Chain**: weak T1048 from the DNS rules, which stages are and are not supported.

### 10. Final investigation report

In the dashboard, **Incident Reports** → the incident's report; or open the file directly from `outputs\phase3\live_fox\reports\`. Click an evidence ID back to its alert.

## What to say honestly during the demo

* All real attack incidents are rated **Low**. That follows the agreed severity policy: alerts from flows are weak evidence, and High needs reviewed evidence the dataset does not contain.
* Flow records do not contain DNS query names or anything about what ran on a host. "DNS exfiltration" is inferred from sizes and counts, and "possible T1048" is a hypothesis.
* Behavioural findings mostly repeat what the alerts already show. Only 10 of 815 test findings add an unalerted attack flow (`docs/evaluation/investigation_quality_evaluation.md`).
* Harrison's exfiltration is below the DNS size rule and is partly filtered as routine.

## Synthetic material (do not present as real)

`scripts\demo_reviewed_escalation.py` and the `fox-reviewed` run show the Low → Medium step with **synthetic placeholder observations** chosen with dataset labels. If shown, it must be introduced as a policy illustration, not as an investigation result. The demo database (`scripts\init_demo.py`) is fixture data and shows a "DEMONSTRATION DATA" banner.

## Fallback

If a live step fails, show the outputs produced in advance (`outputs\phase3\live_fox`). Say that they were produced in advance, and do not present them as a live run.

## Dry run (4 Dec 2026)

Run on this machine with `outputs/phase4_repro/run_all.sh` (logs in `outputs/phase4_repro/`):

| Step | Fox result |
|---|---|
| 3 four agents | 107,778 alerts (rf 9,624, hybrid 86,063, rules 12,091) → 35 incidents, 7,130 alerts filtered as routine, 0 contract errors; detection 21.7 s, orchestration 26.4 s, reporting 33.7 s, peak reporting memory 390 MB |
| 4-5 findings | 178 findings, 4 linked to incidents; 64,877 alert references |
| 6-8 integrity | 20/20 checks, database SHA-256 unchanged |
| 9 dashboard | all pages and incident tabs render on this run (API in live mode, read-only) |
| 10 report | main incident `inc-fox-77b7075fdda3`, 52,935 alerts, Low (SEV-LIMITED-EVIDENCE), weak T1048 + T1595, evidence CSV with every alert |

The other networks gave the same result shape (`docs/evaluation/investigation_agent_evaluation.md` §2). The rebuild of features (step 2) was not part of the dry run.
