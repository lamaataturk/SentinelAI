# Detection model comparison (3 Dec 2026)

**Result: the deployed Random Forest stays.** Chosen on the non-test networks only, by a rule fixed before running; no other family beat it. Calibrating the forest's scores is the one change worth a team decision: it ranks alerts better on held-out networks and removes the scores of exactly 1.0, but the agreed selection criterion is F1, so it was not adopted here.

Reproduce: `python scripts/compare_model_families.py` (outputs in `outputs/model_families/`). All candidates use the same 11 features (no IP inputs), seed and network split. xgboost and lightgbm are not installed and were not added; scikit-learn's histogram gradient boosting is the boosted-tree candidate.

## How the choice was made
1. **Selection (non-test networks only).** Leave one network out over russellmitchell, santos and shaw: fit on two, score the third. One threshold per candidate, chosen on the pooled held-out scores.
2. **Rule, fixed before running:** replace the deployed model only if a candidate's mean F1 beats it by more than its fold standard deviation and is not worse on any fold. Decision written to `decision.json` (replacement: **none**) before any test network was read.
3. **Test, once, for information.** Every candidate fitted on the two training networks, threshold chosen on santos, scored once on the five test networks. These numbers did not change the decision.

## Selection: leave one network out

| Candidate | Threshold | Mean F1 ± std | russellmitchell | santos | shaw | Mean PR-AUC | Mean ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|
| Random Forest (deployed) | 0.02 | 0.731 ± 0.129 | 0.908 | 0.603 | 0.681 | 0.640 | 0.877 |
| Extra Trees | 0.04 | 0.624 ± 0.185 | 0.813 | 0.372 | 0.685 | 0.688 | 0.934 |
| Histogram gradient boosting | 0.02 | 0.625 ± 0.204 | 0.914 | 0.468 | 0.494 | 0.673 | 0.904 |
| Random Forest + isotonic calibration | 0.08 | 0.670 ± 0.180 | 0.918 | 0.595 | 0.498 | 0.752 | 0.883 |
| Logistic regression | 0.25 | 0.487 ± 0.238 | 0.203 | 0.472 | 0.786 | 0.558 | 0.674 |
| Isolation Forest (anomaly, no attack labels) | 0.25 | 0.450 ± 0.312 | 0.876 | 0.335 | 0.138 | 0.442 | 0.795 |

## Test networks (scored once, after the decision)

| Candidate | Threshold (santos) | Precision | Recall | F1 | FPR | PR-AUC | ROC-AUC | Scores of exactly 1.0 | Fit (s) | Scoring (s / 100k flows) | Size (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Random Forest (deployed) | 0.40 | 0.786 | 0.960 | 0.864 | 0.048 | 0.743 | 0.965 | 4.0% | 12.8 | 0.07 | 8.8 |
| Extra Trees | 0.55 | 0.812 | 0.899 | 0.853 | 0.038 | 0.913 | 0.981 | 0.1% | 6.5 | 0.11 | 16.0 |
| Histogram gradient boosting | 0.02 | 0.713 | 0.906 | 0.798 | 0.067 | 0.826 | 0.973 | 16.0% | 14.6 | 0.42 | 0.7 |
| Random Forest + isotonic calibration | 0.40 | 0.793 | 0.966 | 0.871 | 0.047 | 0.927 | 0.984 | 0.0% | 31.2 | 0.20 | 17.0 |
| Logistic regression | 0.80 | 0.873 | 0.643 | 0.741 | 0.017 | 0.841 | 0.892 | 10.0% | 5.6 | 0.01 | 0.0 |
| Isolation Forest (anomaly, no attack labels) | 0.25 | 0.365 | 0.814 | 0.504 | 0.261 | 0.650 | 0.906 | 0.1% | 3.7 | 0.48 | 0.8 |

The deployed model in the agents is fitted on the training networks **and** santos (the pipeline's final fit), which gives F1 0.854 on the test networks (`docs/specs/2_detection_agent.md`). Here every candidate is fitted on the two training networks only, so that santos can choose its threshold; the Random Forest row (0.864) is the like-for-like baseline for this table.

### F1 per test network

| Network | RF (deployed) | Extra Trees | Hist. GB | RF + calibration | Log. reg. | Isolation Forest |
|---|---:|---:|---:|---:|---:|---:|
| fox | 0.826 | 0.782 | 0.779 | 0.827 | 0.753 | 0.683 |
| harrison | 0.955 | 0.948 | 0.919 | 0.967 | 0.793 | 0.577 |
| wardbeck | 0.556 | 0.514 | 0.555 | 0.560 | 0.229 | 0.283 |
| wheeler | 0.871 | 0.891 | 0.811 | 0.876 | 0.839 | 0.573 |
| wilson | 0.934 | 0.919 | 0.749 | 0.941 | 0.640 | 0.311 |

### Recall per attack step (largest steps)

| Attack step | RF (deployed) | Extra Trees | Hist. GB | RF + calibration | Log. reg. | Isolation Forest |
|---|---:|---:|---:|---:|---:|---:|
| host_discover_local | 1.00 | 0.99 | 1.00 | 1.00 | 1.00 | 1.00 |
| data exfiltration | 0.99 | 1.00 | 1.00 | 1.00 | 0.01 | 0.29 |
| dirb_scan | 0.72 | 0.19 | 0.20 | 0.78 | 0.19 | 1.00 |
| service_scan | 1.00 | 0.99 | 1.00 | 0.99 | 0.94 | 1.00 |
| dns_brute_force_start | 1.00 | 0.99 | 1.00 | 1.00 | 0.89 | 1.00 |
| host_discover_dmz | 0.89 | 0.88 | 0.89 | 0.87 | 0.89 | 0.93 |
| online_cracking | 0.01 | 0.01 | 0.03 | 0.01 | 0.03 | 0.30 |
| wpscan | 0.42 | 0.18 | 0.24 | 0.51 | 0.24 | 1.00 |

## Reading
* **Random Forest** is the most consistent family across held-out networks, which is what the agents need on a network they have never seen.
* **Calibration** keeps the forest's ranking but turns votes into frequencies learnt on held-out folds: mean PR-AUC 0.752 against 0.640 on the non-test networks, and no flow scores exactly 1.0 (4% of test flows do with the raw forest). It costs 2-3x scoring time and twice the model size. Worth adopting only by a team decision with a criterion agreed in advance (e.g. PR-AUC), not because of the test table above.
* **Extra Trees and boosting** rank well on some networks but fail on santos (F1 0.37 / 0.47), so they do not transfer as reliably.
* **Isolation Forest** (no attack labels) finds 81% of attacks on the test networks but with a 26% false-positive rate; as a second, label-free signal it would add mostly noise to the hybrid.
* **Logistic regression** is the fastest and most precise, but misses a third of the attacks.

Thresholds still do not transfer across networks (chosen 0.02-0.08 when a whole network is held out, 0.40 on santos), as recorded in the known limitations.
