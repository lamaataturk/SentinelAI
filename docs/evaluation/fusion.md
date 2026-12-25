# Combining the Random Forest and the rules, training results and ROC curves

The Detection Agent sends an alert when the Random Forest **or** a rule flags a flow. This page tests whether weighted
voting or stacking does better, and adds the training results, ROC curves, extra metrics and time plots.

**Result: no voting or stacking method beat OR on the networks held out for the choice, so the agent keeps OR.**
The Random Forest alone still has the best F1 on the test networks (0.854).

```
python scripts/evaluate_fusion.py --save-bundle outputs/malak_random_forest.joblib --save-fusion configs/fusion
python scripts/evaluate_anomaly_curves.py
python scripts/plot_evaluation_figures.py          # needs matplotlib
```

They need `data/processed/features_<network>.csv.gz` for all eight networks (`scripts/build_features.py`). Tables go to
`outputs/fusion/` (not in git), figures to `docs/figures/evaluation/`.

## 1. Methods

| Method | How it decides |
|---|---|
| RF OR rules (in use) | alert when the RF score is at least 0.40, or any rule fires |
| RF AND rules | alert when both agree |
| Weighted majority vote | four voters (RF and three rules); each weight is that voter's own F1 on the tuning networks; alert above half of the total weight |
| Weighted soft vote | `w × RF score + (1 − w) × (any rule fired)`; `w` and the threshold are tuned |
| Stacking | a logistic regression learns from the RF score and the three rule decisions |

With only two yes/no votes, a weighted vote is always the heavier voter alone (or OR, or AND). That is why the vote uses
four voters, or the RF score instead of its yes/no answer.

## 2. Choosing on the non-test networks

One of russellmitchell, shaw and santos is held out at a time. Forest, rule thresholds, weights and alert thresholds are
fitted on the other two. Each method is tuned on scores from a forest that did not see the network it scores.
F1 on the held-out network (`selection.csv`):

| Method | russellmitchell | shaw | santos | Mean |
|---|---:|---:|---:|---:|
| RF only, tuned threshold | 0.897 | 0.189 | 0.603 | 0.563 |
| **RF OR rules, RF at 0.40 (in use)** | 0.602 | 0.654 | 0.380 | **0.545** |
| RF only at 0.40 | 0.671 | 0.076 | 0.645 | 0.464 |
| Rules only | 0.307 | 0.654 | 0.381 | 0.447 |
| RF OR rules, tuned | 0.307 | 0.653 | 0.375 | 0.445 |
| RF AND rules, tuned | 0.335 | 0.270 | 0.625 | 0.410 |
| Weighted soft vote | 0.307 | 0.256 | 0.606 | 0.390 |
| Weighted majority vote | 0.335 | 0.189 | 0.603 | 0.376 |
| RF AND rules, RF at 0.40 | 0.351 | 0.075 | 0.648 | 0.358 |
| Stacking | 0.307 | 0.190 | 0.375 | 0.291 |

![Fusion comparison](../figures/evaluation/fusion_comparison.png)

The rule for replacing OR: a higher mean F1 than the tuned OR, and not more than 0.01 below it on any network. No method
qualified, and no voting or stacking method reaches the mean of the policy in use either.

* **Why keep OR:** on shaw the forest alone finds almost nothing (F1 0.076 at 0.40) and the rules carry the detection.
  OR's worst network is 0.380, against 0.189 or 0.076 for the forest alone.
* **Why the learned methods fail:** the best weights for two networks do not suit the third. Three networks are few to learn from.
* RF only with a tuned threshold has a slightly higher mean than OR (0.563 against 0.545), but fails on shaw.

## 3. Test networks

Fox, harrison, wardbeck, wheeler and wilson, 2,345,550 flows (`test_results.csv`). These rows report; they did not choose.

| Method | Precision | Recall | F1 | F2 | Weighted F1 | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|
| RF only at 0.40 | 0.796 | 0.922 | **0.854** | 0.894 | **0.952** | 0.044 |
| Weighted soft vote | 0.683 | 0.991 | 0.809 | **0.909** | 0.932 | 0.085 |
| RF AND rules, RF at 0.40 | 0.834 | 0.777 | 0.805 | 0.788 | 0.940 | 0.029 |
| RF only, tuned threshold | 0.626 | 0.993 | 0.768 | 0.889 | 0.914 | 0.110 |
| Weighted majority vote | 0.626 | 0.993 | 0.768 | 0.889 | 0.914 | 0.110 |
| RF AND rules, tuned | 0.722 | 0.788 | 0.754 | 0.774 | 0.921 | 0.056 |
| **RF OR rules, RF at 0.40 (in use)** | 0.558 | 0.934 | 0.698 | 0.823 | 0.886 | 0.137 |
| RF OR rules, tuned | 0.532 | 0.992 | 0.692 | 0.846 | 0.877 | 0.161 |
| Stacking | 0.529 | 0.992 | 0.690 | 0.844 | 0.876 | 0.163 |
| Rules only | 0.545 | 0.789 | 0.645 | 0.724 | 0.874 | 0.122 |

* F2 counts recall more than precision. Weighted F1 averages the F1 of both classes by their size, so the many normal
  flows lift it. **Neither favours OR over the forest alone.**
* The soft vote beats OR here (0.809 against 0.698). It was not the best on the held-out networks, so picking it now would
  mean choosing with the test data. It is available as an option instead (section 6).
* OR finds more of the rarer steps than the forest: password cracking (`online_cracking`) 18.0% against 2.8%, web
  directory scan (`dirb_scan`) 44.0% against 34.8% (`recall_per_attack_step.csv`).

## 4. Training, validation and test

![Training against test](../figures/evaluation/train_vs_test.png)

| Data | Precision | Recall | F1 | TP | FP | FN | TN |
|---|---:|---:|---:|---:|---:|---:|---:|
| Training: russellmitchell, shaw, santos (seen) | 0.9998 | 1.0000 | 0.9999 | 253,063 | 54 | 5 | 865,718 |
| Validation: santos, forest fitted without it | 0.4812 | 0.9769 | 0.6448 | 18,352 | 19,784 | 433 | 249,968 |
| Test: five networks (unseen) | 0.7956 | 0.9224 | 0.8543 | 337,422 | 86,673 | 28,388 | 1,893,067 |

The training result is almost perfect because the trees are fully grown and have seen these rows. The drop to 0.854 is
the price of moving to other networks, and part of it is overfitting. Only the unseen rows describe real performance.

## 5. ROC curves

![Detection ROC](../figures/evaluation/roc_detection.png)
![Investigation ROC](../figures/evaluation/roc_anomaly.png)

| Model, five test networks | Area under ROC | Average precision |
|---|---:|---:|
| Random Forest (flows) | 0.979 | 0.851 |
| Investigation, Local Outlier Factor (15-minute host windows, in use) | 0.977 | 0.412 |
| Investigation, Isolation Forest (same windows) | 0.759 | 0.063 |

Attacks are rare in the windows (1,527 of 50,155), so the area under the ROC curve looks better than daily use would feel.
At the threshold in use, 45% of the flagged windows contain an attack flow and 64% of the attack windows are found.

## 6. Using a vote in the agent

OR stays the default. The three tuned models are in `configs/fusion/` (weights, thresholds and the networks used):

```
python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model outputs/malak_random_forest.joblib \
    --decision-policy fusion --fusion-model configs/fusion/vote.json --out outputs/fox_vote
```

On fox the agent itself gives the evaluated counts: OR 107,778 alerts (66,727 attack flows, 41,051 normal), soft vote
101,352 alerts (71,019 and 30,333). The DNS volume rule never fires on the three tuning networks, so its learned weight is
0: majority voting and stacking ignore a DNS flood that only this rule sees. OR does not.

## 7. Class distribution and time

![Class distribution](../figures/evaluation/class_distribution.png)
![Fox over time](../figures/evaluation/timeline_fox.png)

Left out of all counts: 942 flows without a label (shaw) and 10 with invalid times (santos), 0.027% of 3,465,342.
`--network <name>` draws the timeline of another network.

## 8. Limits

* The test networks were used in earlier experiments of this project, so they are not completely fresh.
* A first run used the deployed rule thresholds in every fold. Those were tuned on all three networks, which favoured the
  rules, so the thresholds are now tuned inside each fold. The first run had already printed the test table. Its choice
  was the same (none), and the test table did not change.
* The fixed 0.40 was originally chosen on santos, so the 0.40 rows are slightly favoured on that network.
* The refitted forest has the published TP and FN, but 34 more false positives (86,673 against 86,639, out of 1,979,740
  normal flows). The cause was not found. The scikit-learn version does change the forest: 1.9.1 gives the counts of
  1.10.0 on wheeler and wilson, 1.8.0 and 1.7.2 differ by more than 34. `requirements.txt` does not pin a version.
