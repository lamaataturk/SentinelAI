# Investigation behavioral anomaly experiment

## Dataset and leakage audit

The available source for this experiment is the AIT NetFlow Data Set only. The repository contains no matching DNS resolver, endpoint, WAF/web server, authentication, firewall, or proxy event logs. The normalized telemetry contract can accept those sources when supplied, but no adapters or evidence are claimed for absent data.

The processed H-6 flow tables contain 3,464,390 labeled rows. The source documentation reports 3,465,342 rows; the 952-row difference consists of 942 unmapped labels and 10 malformed timestamps excluded during processing. Labels below are used only for offline evaluation.

| Network | Processed flows | Normal | Attack | Role |
|---|---:|---:|---:|---|
| russellmitchell | 377,704 | 206,676 | 171,028 | Train |
| shaw | 452,599 | 389,344 | 63,255 | Train |
| santos | 288,537 | 269,752 | 18,785 | Validation / threshold selection |
| fox | 351,908 | 280,735 | 71,173 | Test |
| harrison | 437,659 | 337,307 | 100,352 | Test |
| wardbeck | 390,224 | 370,049 | 20,175 | Test |
| wheeler | 536,206 | 423,636 | 112,570 | Test |
| wilson | 629,553 | 568,013 | 61,540 | Test |

Network boundaries are preserved: 830,303 training flows, one complete validation network, and five held-out test networks (2,345,550 flows). No random flow split is used. The Isolation Forest fit receives only the two training network feature matrices; its fit API accepts no labels. Santos labels are accessed only by the offline threshold evaluator. Test labels are loaded only after model and threshold selection for final metrics and error inspection. Runtime scoring reads neither labels nor label-derived columns.

The 11 numeric inputs are `duration_s`, `bytes`, `packets`, `bytes_per_packet`, `dst_port`, `protocol`, `win5_conn_count`, `win5_distinct_dst_ports`, `win5_distinct_dst_hosts`, `win5_dns_count`, and `win5_dns_avg_bytes` (as in `configs/investigation_iforest.json`). `flow_id`, network name, source/destination IPs, source port, timestamps, labels, and host-role fields are excluded. The five-minute features are past-only aggregations per source host. The feature builder can include unmapped records in historical windows before dropping them from scored tables; this experiment does not expose label status to the model.

## Model options and decision

| Approach | Feasibility on current data | Assessment |
|---|---|---|
| LSTM / GRU | Flow order and source-host windows exist, but temporal sequences need sequence construction, padding/sampling policy, and a sequence-level target. Host identities do not transfer between networks. | Defer; validate a simple temporal baseline and sequence definition first. |
| Autoencoder | Numeric flow vectors are available and training can be label-free. It requires reconstruction-loss calibration and careful treatment of multimodal legitimate traffic. | Plausible next baseline; more tuning and less interpretable than a tree-based isolation score. |
| Transformer encoder | Could encode sequences, but there is no text/event payload and only 11 tabular fields. | Poor first experiment: added complexity without demonstrated value. |
| GNN | Source/destination communication edges exist, but no stable cross-network node identity or richer graph attributes are available. | Defer until graph-window construction and graph-level labels can be justified without IP leakage. |
| Isolation Forest | Works on the existing tabular features, needs no labels at fit time, trains quickly, and yields per-feature deviation context. | Selected as a conservative anomaly-ranking experiment, not an attack classifier. |

The existing RF and rule detectors remain the operational baselines. The previous model-family Isolation Forest result is not a strict unsupervised comparator: `AnomalyModel.fit` masks training rows with `y == 0`, using labels to construct its fit population. The new model removes that dependency.

## Reproducible configuration and threshold

Configuration: [`configs/investigation_iforest.json`](../../configs/investigation_iforest.json). The pipeline log-transforms nonnegative feature magnitudes, robust-scales them, and fits a 100-tree Isolation Forest on the training networks only (`max_samples=256`, seed 42). Threshold candidates are evaluated against Santos labels offline; the chosen threshold maximizes F1, with precision and threshold as tie-breakers. Selected threshold: `0.61407747`, corresponding to the 96.546th percentile of validation anomaly scores. This percentile is a calibration rank, not a probability. The exact fitted estimator, scaler, threshold, training manifest, and SHA-256 are written under ignored `outputs/investigation_iforest/`; no model binary is checked into source control.

## Held-out test results

At the validation-selected threshold, pooled metrics over all five unseen networks are:

| Precision | Recall | F1 | False-positive rate | PR-AUC | ROC-AUC |
|---:|---:|---:|---:|---:|---:|
| 0.820 | 0.369 | 0.509 | 0.0149 | 0.649 | 0.852 |

| Test network | Precision | Recall | F1 | FPR | PR-AUC |
|---|---:|---:|---:|---:|---:|
| fox | 0.891 | 0.540 | 0.672 | 0.0167 | 0.768 |
| harrison | 0.788 | 0.173 | 0.284 | 0.0139 | 0.650 |
| wardbeck | 0.447 | 0.207 | 0.283 | 0.0139 | 0.204 |
| wheeler | 0.894 | 0.480 | 0.625 | 0.0151 | 0.795 |
| wilson | 0.708 | 0.339 | 0.458 | 0.0152 | 0.510 |

| Baseline | Precision | Recall | F1 | FPR | PR-AUC |
|---|---:|---:|---:|---:|---:|
| Isolation Forest (this experiment) | 0.820 | 0.369 | 0.509 | 0.0149 | 0.649 |
| Train-only Random Forest, same H-6 split | 0.786 | 0.960 | 0.864 | 0.048 | 0.743 |
| Tuned rules-only detector | 0.545 | 0.789 | 0.645 | 0.122 | Not reported |

The anomaly model does not replace either detector: it reduces FPR but misses many labeled attack flows and has weak PR-AUC on Wardbeck. It is suitable only as a separate investigation triage signal for further evaluation. `outputs/investigation_iforest/test_metrics.json`, `test_per_network.csv`, and `false_case_samples.csv` record reproducible metrics and label-tagged offline samples. Error-label summaries show false positives concentrated in mDNS/mDNSv6 and other routine traffic; missed examples include local host discovery and exfiltration. Feature contribution context is each anomalous record's largest absolute robust-scaled deviation from the training median. It explains model input deviation, not causation or maliciousness.

## Investigation integration and actual execution

The model is opt-in through `scripts/ingest_telemetry.py --anomaly-model ... --network ...` or `scripts/enrich_incidents_anomalies.py`. It scores matched/delayed-matched raw NetFlow records linked to the latest incident versions, excludes synthetic and ambiguous evidence, and appends versioned `investigation_signals` rows with model hash, source provenance, verification status, correlation method, evidence reference, score, calibration percentile, threshold, and feature deviations. Writes are idempotent. These records carry `anomaly_only` support and explicitly prohibit attack mapping; they do not alter alerts, immutable agent messages, ATT&CK techniques, stages, severity, or response decisions. Human review remains a separate action.

An opt-in run on a disposable copy of the actual `outputs/final_live/fox/sentinelai_live.db` correlated 107,777 of 107,778 NetFlow feature records (zero ambiguous, one unmatched) across 35 incidents. It appended 38,449 evidence-linked anomaly signals, with zero invalid feature rows skipped. These are multiple flow-level observations, not 38,449 incidents. Signals were generated only for evidence associated with six incidents. The source database was not used as the write target. Existing assessments remained Low in the prior equivalent integration check; anomaly signals are deliberately not part of severity assessment.

The dashboard exposes signals by incident version, with evidence refs, provenance, verification and correlation status, score versus threshold, calibration percentile, and feature deviations. It labels the score as a nonprobabilistic anomaly score and warns that it is not attack confirmation.

## Limitations and next work

One validation network is a narrow basis for threshold calibration. Network behavior shifts sharply: Wardbeck and Harrison have low recall, so a single global threshold is not reliable as an attack decision. AIT's flow labels are not independent ground truth for every flow leg (notably DNS tunnel legs); error labels need analyst context. There are no independent source logs here to corroborate a hypothesis. Anomaly scores cannot establish an ATT&CK technique, attack stage, exploitation, or malicious intent. Next evaluation should compare an autoencoder under the same network-level split, inspect false cases with analysts, and repeat threshold stability checks across non-test networks before any operational promotion.
