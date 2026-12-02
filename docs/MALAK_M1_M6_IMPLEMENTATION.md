# Malak M-1 to M-6 implementation

The design is in `docs/specs/2_detection_agent.md`. This page explains how to run it.

## Data source and contract boundary
The pipeline reads Habiba's H-5 feature files, `features_<network>.csv.gz`, which follow the shared feature contract in `sentinelai/contracts/features.py`. It does not read the draft format from Habiba's Colab notebook ("H5 contract 0.2", with `y` and `w5_*` columns): that draft was replaced by `scripts/build_features.py`, and its flow IDs (`fox/tcp_complete/123`) don't match the team format (`f-fox-tcp_complete-0000123`) that the platform checks alerts against. It checks them with `validate_feature_frame()` and adds the encoded IP inputs with `add_ip_model_features()`. Alerts follow the shared message contract and are written to Lama's `SharedMemory`.

## Run in Windows / VS Code

```powershell
python -m pip install -r requirements.txt
python -m pytest -q tests/test_malak_detection.py
```

Build the feature files with Habiba's script first. They go to `data/processed/`. Then run the pipeline on that folder with Habiba's H-6 split (`sentinelai/data/split.py`):

```powershell
python scripts\run_malak_pipeline.py --data data\processed --train-networks russellmitchell,shaw --validation-networks santos --test-networks fox,harrison,wardbeck,wheeler,wilson
```

These are the same test networks as the Investigation Agent's, so the whole system can be tested on them once. Every split must contain both labels. The script refuses a network that is assigned twice or not assigned at all. Without the three options and with three or more networks, the script picks the networks at random (`automatic_network_holdout`); don't use that for the final numbers.

**Development only:** with a single file, such as `--data data\processed\features_fox.csv.gz`, the script makes a row split inside one network and labels it `DEVELOPMENT_ONLY_ROW_SPLIT_NOT_FINAL_H6`. Those metrics are not final.

The alerts go to `outputs\sentinelai_shared_memory.db`. Use `--db` to write them to the platform's live database instead.

## Outputs
All outputs go to `outputs/`, which is not committed:
- M-1: `m1_m6_summary.json` with the input files, split, model inputs and metrics.
- M-2: `m2_rule_hits.csv` maps each flow ID to the rules it triggered.
- M-3: `m3_validation_tuning.csv`, `m3_selected_parameters.json`, `m3_rule_threshold_tuning.csv`, `m3_rule_thresholds.json` (rule thresholds tuned on validation only).
- M-4: `m4_repeated_validation_runs.csv`, `m4_feature_importance.csv`, `malak_random_forest.joblib` (deployed model, with the tuned rule thresholds), plus the same files with `_with_ip` for the comparison model.
- M-5: `m5_alerts.json` and the shared-memory database.
- M-6: `m6_three_way_comparison.csv` compares rules-only (provisional and tuned thresholds), RF-only with and without IP inputs, and hybrid OR / AND, on the same test rows, with confusion counts and timings; `m6_per_network.csv` per test network. Results: `docs/specs/2_detection_agent.md`.

## Model file
`outputs/malak_random_forest.joblib` is a pickle, and loading a pickle can run code. Only load model files you trained yourself. `load_model_bundle()` checks that the file holds a fitted model, a threshold between 0 and 1 and the input columns.

## Rule thresholds
The pipeline tunes the three rule thresholds on the validation network (`tune_rule_thresholds()`) before anything touches the test set, and stores them in the model bundle. The development values stay in `PROVISIONAL_RULE_THRESHOLDS` and are reported as their own comparison row. The Random Forest threshold and hyperparameters are chosen on validation data only, and the test set is evaluated once.
