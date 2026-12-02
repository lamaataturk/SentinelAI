# Spec · Detection Agent (ML + rules)

**Owner:** Malak · **Tasks:** M-1 to M-6 · **Slides:** 12, 13, 17

> Status: complete. Evaluated on 2 Dec 2026 on Habiba's real feature files (all 8 AIT networks) with the H-6 split; numbers below come from `outputs/m6_three_way_comparison.csv`.

| | |
|---|---|
| **Goal** | Spot suspicious network activity and back every alert with evidence |
| **Observes** | Rows of the feature table (one flow plus its 5-minute window) |
| **State** | Loaded model, threshold, rule set, IDs of flows already alerted on |
| **Decision policy** | Hybrid: alert if `rf_score ≥ threshold` **or** a rule fires. When both agree, `detector = "hybrid"` (stronger evidence); otherwise `rf` or `rules`. The threshold is chosen on validation data and stored with the model. An `and` policy is available for comparison. |
| **Actions** | Writes `Alert` messages (score, rule hits, flow IDs, IPs) to shared memory |
| **Reads** | Feature rows |
| **Writes** | `Alert` |
| **Autonomy limit** | Never blocks traffic; the model never retrains at runtime |

## Model
- `RandomForestClassifier`, 50 trees (`N_ESTIMATORS`, lowered from 250 so a full run is practical), `class_weight = "balanced"`, seed 42. Tuning, the repeated runs and the final model all use the same number of trees. Validation is repeated with seeds 42, 43 and 44.
- Tuned on validation networks only: `max_depth` in {8, 16, None}, `min_samples_leaf` in {1, 3, 5}, and the threshold from 0.10 to 0.90 in steps of 0.05, chosen by F1 and then precision. The final model is fitted on train plus validation, and the test networks are evaluated once.
- Inputs: `model_input_columns()`: the 6 flow features and 5 window features. **IP addresses are not model inputs** (`USE_IP_AS_MODEL_INPUT = False`, decision of 2 Dec, see the IP section below). The four encoded IP columns are still made by `add_ip_model_features()` for the comparison row "RF-only (with IP inputs)".
- Saved with joblib to `outputs/malak_random_forest.joblib` with its threshold and input columns. `outputs/` is not committed.
- A joblib file is a pickle, and loading one can run code, so the agent only loads model files you trained yourself. `load_model_bundle()` also checks that the file holds a fitted model that knows label 1, a threshold between 0 and 1, and the input columns.

## Input data
Habiba's H-5 build writes `features_<network>.csv.gz` per network. `scripts/run_malak_pipeline.py --data` takes those files or the folder that holds them. Labels are used for training and evaluation only; the agent drops them before scoring. Pass Habiba's H-6 split with `--train-networks russellmitchell,shaw --validation-networks santos --test-networks fox,harrison,wardbeck,wheeler,wilson` (the same test networks as the Investigation Agent), or give the table a `split` column with `sentinelai.data.split.assign_split()`. With a single network the pipeline makes a row split that is marked development only.

## Rules
| Rule ID | Fires when (tuned) | Santos-only tuning | Provisional value | Targets |
|---|---|---|---|---|
| `R-MANY-PORTS-5MIN` | `win5_distinct_dst_ports` ≥ 10 | 10 | 20 | scans |
| `R-DNS-VOLUME-HIGH` | `win5_dns_count` ≥ 1000 | 1000 | 50 | DNS exfiltration (high volume) |
| `R-DNS-LARGE-QUERY` | `win5_dns_avg_bytes` ≥ 450 | 500 | 150 | DNS exfiltration (large queries) |

**How they are tuned:** on the three non-test networks (russellmitchell, shaw, santos) with `tune_rule_thresholds(..., by_network=True)`. Every combination of `RULE_THRESHOLD_GRID` (1,716) is scored as a rules-only detector on each network separately; the best has the highest mean F1, then mean precision, then the higher thresholds. Rules learn nothing from data, so using the training networks is fair; the test networks are never read. The rule IDs are fixed (O-1 maps them to T1595 and T1048). The model bundle stores the tuned values and the Detection Agent applies them.

**Why not santos alone (first tuning, superseded on 2 Dec 2026):** the exfiltration's average DNS flow size is about 459 bytes on russellmitchell, 495 on shaw and 550 on santos. Tuned on santos alone, the size rule landed at 500, above the exfiltration of the other networks (and of three of the five test networks). Across the three networks the mean F1 of the rules is 0.496 with 450 and 0.444 with the santos-only values (russellmitchell 0.316 vs 0.232).

What tuning shows:
* Many ports: precision 0.99 on santos for any threshold from 10 to 100; 10 keeps the most recall.
* DNS volume: AIT's DNS exfiltration is low and slow (`win5_dns_count` about 19–21) while normal resolvers often pass 50; wherever the rule fires it only adds false positives, so it is tuned above every non-test value (1000) and stays quiet.
* DNS size: 450 catches exfiltration averaging 459–550 bytes.

**Consequence for the agents:** because the volume rule stays quiet, T1048 from detector alerts needs one DNS rule, not both (decision of 2 Dec 2026, `docs/frameworks/o3-mapper.md`).

## Alerts
One `Alert` per flagged flow, following the message contract. `src_ip` and `dst_ip` come from the flow, and `host_ip` is null. `evidence_refs` cites `flow:<flow_id>` and every rule that fired. The message ID is `alert-` plus 16 hex characters of the flow ID's SHA-256 hash, so a second run writes no duplicates. `rf_score` is set when the Random Forest flags the flow.

## Evaluation (slide 17)
Command (H-6 split, all 8 networks; about 24 minutes on a 12-core laptop):

```
python scripts/build_features.py --data-dir data/raw/ait/downloads --networks all
python scripts/run_malak_pipeline.py --data data/processed --train-networks russellmitchell,shaw --validation-networks santos --test-networks fox,harrison,wardbeck,wheeler,wilson
```

Train: russellmitchell + shaw, 830,303 flows. Validation: santos, 288,537. Test (evaluated once): fox, harrison, wardbeck, wheeler, wilson, **2,345,550 flows, 365,810 attacks**. Every row below uses the same test rows. Positive class = attack.

| Approach | Precision | Recall | F1 | FPR | Accuracy | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Rules-only, provisional thresholds | 0.282 | 0.961 | 0.437 | 0.451 | 0.613 | 351,511 | 892,964 | 14,299 | 1,086,776 |
| Rules-only, tuned on santos only (superseded) | 0.613 | 0.677 | 0.644 | 0.079 | 0.883 | 247,730 | 156,179 | 118,080 | 1,823,561 |
| **Rules-only, tuned on the non-test networks (deployed)** | 0.545 | 0.789 | 0.645 | 0.122 | 0.864 | 288,602 | 240,675 | 77,208 | 1,739,065 |
| **RF-only (no IP inputs), deployed** | 0.796 | 0.922 | **0.854** | 0.044 | 0.951 | 337,422 | 86,639 | 28,388 | 1,893,101 |
| Hybrid OR (RF no IP + tuned rules), agent policy | 0.558 | 0.934 | 0.698 | 0.137 | 0.874 | 341,638 | 270,821 | 24,172 | 1,708,919 |
| Hybrid AND (RF no IP + tuned rules) | 0.834 | 0.777 | 0.805 | 0.029 | 0.941 | 284,386 | 56,493 | 81,424 | 1,923,247 |
| RF-only (with IP inputs) | 0.890 | 0.836 | 0.862 | 0.019 | 0.958 | 305,916 | 37,781 | 59,894 | 1,941,959 |
| Hybrid OR (RF with IP + tuned rules) | 0.544 | 0.854 | 0.664 | 0.132 | 0.865 | 312,251 | 261,990 | 53,559 | 1,717,750 |
| Hybrid AND (RF with IP + tuned rules) | 0.945 | 0.772 | 0.850 | 0.008 | 0.957 | 282,267 | 16,466 | 83,543 | 1,963,274 |

Hybrid rows use the deployed rule thresholds (tuned on the non-test networks). Hybrid AND is reported on the same rows; the deployed agent uses OR. Selected on validation: RF no IP `max_depth=None, min_samples_leaf=3, threshold=0.40`; RF with IP `max_depth=None, min_samples_leaf=5, threshold=0.40`. Execution time (final run, 2 Dec 2026): rule tuning 15 s (1,716 combinations, vectorised); RF tuning 161 s (no IP) / 104 s (with IP); final fit 19 s / 17 s; scoring all 2.35 M test flows 2.4 s / 2.4 s; rules on the test set 3.6 s.

**What the table says**
* Tuning the rules on non-test data lifts rules-only F1 from 0.44 to 0.64 and cuts the false-positive rate from 45% to 12%. Tuning across three networks instead of santos alone leaves test F1 the same (0.645 vs 0.644) but moves the balance to recall (0.789 vs 0.677): the size rule now catches 74% of the labelled exfiltration instead of 31%, at the cost of more benign-DNS false positives (the same tunnel-leg flows described below). The choice was made on non-test data; the test row is reported, not used to choose.
* The Random Forest beats the rules on unseen networks (F1 0.854 vs 0.645).
* **The hybrid does not help F1 here.** Hybrid OR finds a little more (recall 0.934) but the rules add about 184,000 false positives, so F1 falls to 0.698. Hybrid AND gives a lower false-positive rate (2.9%) at lower recall (F1 0.805). The agent keeps the OR policy because a rule hit carries an explainable reason that the Investigation Agent maps to a technique, but the numbers are reported as they are.
* Repeated validation (seeds 42–44, `m4_repeated_validation_runs*.csv`) is unstable on the single validation network: no IP F1 0.647 / 0.635 / 0.446; with IP 0.984 / 0.495 / 0.983. One validation network is a weak basis for tuning; read the test table as one run.

Per test network, RF no IP (`m6_per_network.csv`): F1 fox 0.799, harrison 0.943, wardbeck 0.565, wheeler 0.884, wilson 0.896. Wardbeck has the fewest attacks (20,175) and the most false positives (29,390).

### Confusion matrices per test network (deployed: RF no IP)
`python scripts/evaluate_detection.py` scores the five test networks once with the saved bundles (no refitting) and reproduces the totals above exactly (TN/FP/FN/TP identical). Full tables: `outputs/evaluation/`.

| Network | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fox | 66,681 | 29,006 | 4,492 | 251,729 | 0.697 | 0.937 | 0.799 | 0.103 |
| harrison | 90,591 | 1,228 | 9,761 | 336,079 | 0.987 | 0.903 | 0.943 | 0.004 |
| wardbeck | 19,513 | 29,390 | 662 | 340,659 | 0.399 | 0.967 | 0.565 | 0.079 |
| wheeler | 106,708 | 22,129 | 5,862 | 401,507 | 0.828 | 0.948 | 0.884 | 0.052 |
| wilson | 53,929 | 4,886 | 7,611 | 563,127 | 0.917 | 0.876 | 0.896 | 0.009 |
| **all test** | 337,422 | 86,639 | 28,388 | 1,893,101 | 0.796 | 0.922 | 0.854 | 0.044 |

### Recall per attack type (test networks)
| AIT attack label | Flows | RF no IP | Rules (tuned) | Hybrid OR | RF with IP |
|---|---:|---:|---:|---:|---:|
| host_discover_local | 182,404 | 1.000 | 0.874 | 1.000 | 1.000 |
| data exfiltration | 93,597 | 0.995 | 0.744 | 0.996 | 0.730 |
| dirb_scan | 38,401 | 0.348 | 0.284 | 0.440 | 0.192 |
| service_scan | 38,182 | 1.000 | 0.996 | 1.000 | 0.999 |
| dns_brute_force_start | 7,622 | 0.999 | 0.993 | 0.999 | 0.941 |
| host_discover_dmz | 2,479 | 0.900 | 0.909 | 0.933 | 0.898 |
| online_cracking | 2,210 | 0.028 | 0.175 | 0.180 | 0.028 |
| wpscan | 729 | 0.447 | 0.436 | 0.647 | 0.236 |
| upload_rce_shell | 21 | 0.286 | 0.667 | 0.857 | 0.095 |

Web-application steps (dirb, wpscan, the upload) and password cracking are mostly missed by the flow model; the rules add some of them in the hybrid. Labels with fewer than 20 flows are in `recall_per_attack_type.csv`.

### Where the false positives come from
99.5% of the deployed model's false positives (86,182 of 86,639) are flows AIT labels `benign DNS`. On every test network they have the same size as the labelled exfiltration (fox 512 vs 515 bytes median, harrison 396 vs 397, wardbeck 518 vs 520, wheeler 480 vs 481, wilson 472 vs 471) and 50–88% of them go **to** the host whose flows are labelled exfiltration (the `.254` DNS forwarder). The likely reading is that they are the other legs of the same DNS tunnel, which the dataset labels per leg. This is an interpretation from that evidence; the reported metrics use AIT's labels unchanged. It also explains part of the IP trade-off: the model with IP inputs has fewer of these false positives but finds only 73% of the labelled exfiltration (no IP: 99.5%).

### Validation-only model selection check (leave one network out)
One validation network is a weak basis for choosing a model (seed 43 collapsed on santos). `python scripts/lono_model_selection.py` repeats the choice over the three non-test networks (each held out once, test networks never read). Candidates change one setting of the deployed configuration; the threshold is chosen on the pooled held-out predictions. Decision rule, fixed before running: replace only if mean F1 beats the deployed configuration by more than its fold standard deviation and no fold is worse.

| Candidate | Threshold | Mean F1 ± std | russellmitchell | santos | shaw |
|---|---:|---:|---:|---:|---:|
| **Deployed (no IP, leaf 3, balanced)** | 0.02 | 0.731 ± 0.129 | 0.908 | 0.603 | 0.681 |
| IP inputs on | 0.06 | 0.808 ± 0.133 | 0.893 | 0.620 | 0.910 |
| min_samples_leaf 1 | 0.04 | 0.702 ± 0.150 | 0.914 | 0.616 | 0.577 |
| min_samples_leaf 10 | 0.04 | 0.752 ± 0.123 | 0.910 | 0.610 | 0.735 |
| max_depth 16 | 0.02 | 0.723 ± 0.132 | 0.906 | 0.602 | 0.660 |
| class_weight balanced_subsample | 0.02 | 0.725 ± 0.132 | 0.910 | 0.609 | 0.657 |
| class_weight none | 0.02 | 0.723 ± 0.134 | 0.910 | 0.608 | 0.650 |
| max_features 0.5 | 0.02 | 0.731 ± 0.129 | 0.909 | 0.607 | 0.678 |

Result: **no candidate meets the rule; the deployed configuration stays.** IP inputs have the highest mean, almost entirely from one fold (shaw) and worse on russellmitchell: inconclusive, not support. Class weighting does not matter much here (the balanced forest is kept for its documented purpose). A first run with thresholds from 0.10 chose 0.10 for every candidate (grid edge), so the grid was extended; the deployed configuration still sits at the 0.02 edge, which can only understate it.

**Threshold transfer is a real limitation.** Trained on two networks, the best threshold for the third is 0.02–0.06, while H-6 tuning on santos chose 0.40. The forest's scores are not calibrated across networks; a threshold chosen on one network does not carry over. Calibration per deployment (on a labelled sample of the new network) is future work, not done here.

### Reproducibility
* Feature files: two builds give byte-identical `.csv.gz` files (gzip written with `mtime=0`; before, the gzip header held the write time, so the recorded checksum could never be reproduced). `content_sha256` in each summary is the checksum of the decompressed table.
* Models: fixed seed 42; the saved bundles reproduce the M-6 confusion counts exactly. Random Forest probabilities can differ in the 16th significant digit between runs (multi-threaded averaging, `n_jobs=-1`); no decision changed in a full fox re-run (106,044 identical alerts).

### IP addresses (M-6, both ways)
IPs are not model inputs (final for this project, 2 Dec 2026). With the encoded IP columns, test F1 is about the same (0.862 vs 0.854) with higher precision and lower false-positive rate (1.9% vs 4.4%), but lower recall (0.836 vs 0.922). The setting was not chosen on the test numbers. With IP inputs the validation F1 (about 0.98, against 0.64 without) promises a large advantage that does not appear on the test networks (0.862 vs 0.854), one seed collapsed to recall 0.33 on validation, and `dst_ip_int` was the 2nd most important feature. Validation on santos is unreliable for both settings (one network); without IP inputs it under-estimates the test score. Each AIT network uses its own addresses (the attacker is a different private IP in every network), so the integers identify networks rather than behaviour. Full reasoning: `docs/contracts/feature_contract.md`.

## Tests
`tests/test_malak_detection.py`:
- `test_metrics_confusion_matrix`
- `test_each_rule_fires_at_its_threshold` (rule boundary, for each rule)
- `test_rule_ids_are_the_ones_o1_maps_to_techniques`
- `test_loader_reads_habiba_per_network_files`
- `test_network_split_follows_the_agreed_assignment`
- `test_single_network_is_explicitly_development_only`
- `test_agent_writes_contract_alerts_that_cite_their_flows` (every alert is contract-valid and cites a flow)
- `test_agent_rejects_non_finite_model_inputs`
- `test_only_a_checked_model_bundle_is_loaded`
- `test_model_without_ip_inputs_is_recorded_as_such`
- `test_vectorised_rules_match_the_row_rule`, `test_rule_tuning_reads_only_the_data_it_is_given`, `test_agent_uses_the_rule_thresholds_stored_with_the_model`
