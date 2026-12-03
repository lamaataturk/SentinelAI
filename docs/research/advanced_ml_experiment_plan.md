# Advanced ML experiment plan and the experiment run (3 Dec 2026)

**Decision: the next experiment was a change of representation (one source host's behaviour per 15-minute window) with the existing label-free Isolation Forest, not a new model family. It was run and is a negative result as a detector. The investigation improvement that the evidence supports, grouping model signals into behavioural findings, was implemented.** GRU/LSTM, autoencoders, transformers and GNNs are postponed for the reasons below.

## Evidence that drove the choice
From `scripts/analyze_investigation_iforest.py` and `scripts/anomaly_diagnostics.py` (labels used offline only; outputs in `outputs/research/`):

| Finding | Measurement |
|---|---|
| Recall 0.369 is dominated by a few steps | DNS exfiltration recall 0.00 (93,597 flows, 26% of test attacks); host discovery 0.47; directory scans 0.18 |
| Exfiltration scores like normal traffic | median anomaly score 0.454 vs 0.453 for normal flows |
| Training data is contaminated | 28% of training flows are attacks (russellmitchell 45%); 132,078 host-discovery and 76,676 exfiltration flows are fitted as normal |
| Contamination is the main cause | the same pipeline fitted on benign training flows only (oracle, uses labels, not deployable): host discovery 0.47 -> 1.00, dirb 0.18 -> 0.98, but FPR 0.015 -> 0.164 |
| Some steps are not rare per flow | even the oracle finds 11% of exfiltration (481 vs 174 bytes median, otherwise ordinary) |
| False positives are routine protocols | 71% mDNS (21,089 of 29,535), then DHCP, OpenVPN; top 10 sources only 16% |
| Wardbeck's low PR-AUC | base rate 5.2%; PR-AUC / base rate 3.95, same as fox (3.80) |
| Signal redundancy | 38,449 fox signals, 99.97% in one incident, 38,429 led by one deviation |

So a model with more capacity on the same contaminated flow vectors (autoencoder, GRU) would inherit the same failure. The variable worth changing is the unit of analysis or the training population, not the model family.

## Candidates

| Candidate | Hypothesis | Input needed | Feasibility on AIT NetFlow | Risks | Cost | Recommendation |
|---|---|---|---|---|---|---|
| **A. Temporal aggregation / host-window behaviour** | Attacks come from few hosts, so host windows are less contaminated (5.5% / 8% vs 45% / 14% of flows) and sustained behaviour becomes visible | flows grouped by source host and window (available) | High; 15,143 training windows, no new dependency | busy benign hosts may look as unusual as attackers | seconds | **Run (done)** |
| A2. GRU / LSTM over host windows | order of a host's windows carries signal beyond one window | sequences of window profiles per host | Low: 87 training hosts, a few hundred windows each; sequence labels undefined; host identities do not transfer; needs torch (not installed) | overfitting to two networks' hosts; a heavy new dependency | GPU-free but slow | Postpone until a window representation shows signal |
| B. Dense autoencoder (or VAE) | reconstruction error separates attacks from normal | same 11 flow features | Possible (sklearn MLP, no new dependency) | trained on the same contaminated flows: learns attacks as normal, like the Isolation Forest | minutes | Postpone; only meaningful with a clean training population |
| C. Transformer encoder | self-attention over event sequences captures long-range dependencies | rich event sequences (tokens) | Poor: 11 numeric fields, no payloads, small number of hosts | complexity without data to support it | high | Reject for this data |
| D. Graph neural network | communication structure reveals attacks | host graph with stable node identity and node/edge attributes | Weak: identities do not carry across networks, 40-60 hosts per network, graph labels undefined | IP leakage through node identity; tiny graphs | high; needs torch-geometric | Reject for this data |

## The experiment (A)
* Module: `sentinelai/investigation/behaviour.py`; script: `scripts/train_host_behaviour.py`; config: `configs/investigation_host_behaviour.json`; artifacts and manifest (SHA-256) in `outputs/investigation_hostwin/`.
* Unit: one source host's flows in one 15-minute window; 13 profile features (flows, distinct destinations and ports, top-destination share, DNS share and mean size, byte and packet statistics, UDP share, one-packet share, timing regularity). Host address is a grouping key only.
* Same as the flow experiment: log1p + RobustScaler, Isolation Forest (100 trees, 256 samples, seed 42), fitted without labels on russellmitchell + shaw; one threshold on santos (best F1, then precision, then higher threshold; labels offline); test networks scored once.

### Results (test networks, scored once)

| Model | Precision | Recall | F1 | FPR | PR-AUC |
|---|---:|---:|---:|---:|---:|
| Host-window Isolation Forest, window level | 0.063 | 0.391 | 0.109 | 0.182 | 0.081 (base rate 0.030) |
| Host-window Isolation Forest, projected to flows | 0.233 | 0.846 | 0.365 | 0.514 | 0.761 |
| Flow Isolation Forest (label-free, existing) | 0.820 | 0.369 | 0.509 | 0.015 | 0.649 |
| Random Forest (train networks, same split) | 0.786 | 0.960 | 0.864 | 0.048 | 0.743 |
| Rules (tuned on non-test networks) | 0.545 | 0.789 | 0.645 | 0.122 | not reported |

Per test network (window level): F1 0.04-0.24, false-positive rate 0.16-0.20 on every network. Normal vs attack windows: median score 0.449 vs 0.516; 18% of normal and 39% of attack windows flagged. Flow coverage: every scanning step 100%, online cracking 95%, DNS exfiltration 40% (flow model: 0%). False-positive windows are mostly busy benign hosts (benign DNS, NTP, browsing). Threshold transfer is again the weak point: santos chose a recall-heavy cut (validation precision 0.14).

**Reading:** the contamination diagnosis was right (attack hosts are rare), but at window level an attacker's window is not more unusual than a busy benign host's. As a detector this is worse than the flow model; it is not integrated into runtime. The threshold rule was not changed after seeing the test results.

## What was implemented for the Investigation Agent
* `group_signals()` and `AnomalySignalStore.findings_for_incident()`: model signals grouped by incident, source host, target service and 15-minute window into behavioural findings, each keeping every signal's evidence reference; `sustained` (5+ signals), `repeated`, `isolated`; always `anomaly_only` / `no_attack_mapping`.
* `GET /api/incidents/{id}/findings` and a findings table at the top of the dashboard's Behavioral signals tab.
* Measured on the fox copy: 38,449 signals -> 34 findings (24 in the main incident); sustained findings 99.9% attack flows, isolated findings 27% (labels offline). This is a reduction of analyst review items, not a new detection capability.

## Next experiments (in order)
1. Ingest an independent sensor (AIT-ADS) and re-run the severity audit.
2. Clean-baseline training without labels (e.g. a known quiet period per network, if the data has one) and re-run the flow and host-window models.
3. Only if (2) shows signal: an autoencoder on the clean population; a sequence model only once a window representation separates attacks.
