# Spec · Detection Agent (ML + rules)

**Owner:** Malak · **Tasks:** M-1 to M-6 · **Slides:** 12, 13, 17

> Status: the code is complete. The final evaluation is pending a run on Habiba's real feature files with the H-6 split.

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
- Inputs: `model_input_columns()`. While `USE_IP_AS_MODEL_INPUT` is on, the four encoded IP columns are added by `add_ip_model_features()`, because Habiba's feature files keep only the raw IPs.
- Saved with joblib to `outputs/malak_random_forest.joblib` with its threshold and input columns. `outputs/` is not committed.
- A joblib file is a pickle, and loading one can run code, so the agent only loads model files you trained yourself. `load_model_bundle()` also checks that the file holds a fitted model that knows label 1, a threshold between 0 and 1, and the input columns.

## Input data
Habiba's H-5 build writes `features_<network>.csv.gz` per network. `scripts/run_malak_pipeline.py --data` takes those files or the folder that holds them. Labels are used for training and evaluation only; the agent drops them before scoring. Pass Habiba's H-6 split with `--train-networks russellmitchell,shaw --validation-networks santos --test-networks fox,harrison,wardbeck,wheeler,wilson` (the same test networks as the Investigation Agent), or give the table a `split` column with `sentinelai.data.split.assign_split()`. With a single network the pipeline makes a row split that is marked development only.

## Rules
| Rule ID | Fires when | Targets |
|---|---|---|
| `R-MANY-PORTS-5MIN` | `win5_distinct_dst_ports` ≥ 20 | scans |
| `R-DNS-VOLUME-HIGH` | `win5_dns_count` ≥ 50 | DNS exfiltration |
| `R-DNS-LARGE-QUERY` | `win5_dns_avg_bytes` ≥ 150 | DNS exfiltration |

The thresholds are provisional and need tuning on the validation networks. `win5_dns_avg_bytes` counts both directions of each DNS flow, so the 150-byte starting value is low for real DNS traffic. The rule IDs are fixed: the O-1 knowledge base maps them to T1595 and T1048.

## Alerts
One `Alert` per flagged flow, following the message contract. `src_ip` and `dst_ip` come from the flow, and `host_ip` is null. `evidence_refs` cites `flow:<flow_id>` and every rule that fired. The message ID is `alert-` plus 16 hex characters of the flow ID's SHA-256 hash, so a second run writes no duplicates. `rf_score` is set when the Random Forest flags the flow.

## Evaluation (slide 17)
Pending a run on the real feature files with the H-6 split. A dry run on the 32-row fixture only shows that the pipeline runs.

| Metric | Rules-only | RF-only | Hybrid | RF-only without IP inputs |
|---|---|---|---|---|
| Precision | | | | |
| Recall | | | | |
| F1 | | | | |
| False-positive rate | | | | |

Because IPs are model inputs, M-6 also reports RF-only with the IP columns removed, tuned and tested the same way.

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
