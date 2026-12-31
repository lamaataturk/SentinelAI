# Detection Agent: results

> **Note:** the "Rules only", "RF OR rules" and `R-DNS-LARGE-QUERY` results on this page were measured before the DNS rule change of 31 Dec 2026. The Random Forest results are not affected. See [the audit of 31 Dec 2026](audit_2026-12-31.md).

The Detection Agent combines a Random Forest (RF) with three rules. The deployed RF does not use IP addresses as inputs. An alert is raised if the RF **or** any rule fires (decision policy `or`). All results are per recorded Netflow record; an "attack flow" is one labelled as attack in the AIT dataset.

## Data split

| Split | Networks |
|---|---|
| Train | russellmitchell, shaw |
| Validation | santos |
| Test | fox, harrison, wardbeck, wheeler, wilson |

The split is defined in `sentinelai/data/split.py`. The rows are 830,303 (train), 288,537 (validation) and 2,345,550 (test).

## How the numbers were produced

Windows PowerShell, from the repository root:

```
python scripts/run_malak_pipeline.py --data data/processed --train-networks "russellmitchell,shaw" --validation-networks santos --test-networks "fox,harrison,wardbeck,wheeler,wilson"
python scripts/evaluate_detection.py --data data/processed --models outputs
```

The second command confirmed that the saved models give the same confusion counts as the first. Rounded values below are computed from those counts. Source files are copied to `docs/evaluation/detection/`.

FPR is the false positive rate: the share of benign flows that raised an alert.

## Test networks together

| Approach | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Random Forest (deployed) | 0.796 | 0.922 | 0.854 | 0.044 | 1,893,101 | 86,639 | 28,388 | 337,422 |
| Rules only | 0.545 | 0.789 | 0.645 | 0.122 | 1,739,065 | 240,675 | 77,208 | 288,602 |
| RF OR rules (default) | 0.558 | 0.934 | 0.698 | 0.137 | 1,708,919 | 270,821 | 24,172 | 341,638 |
| RF AND rules | 0.834 | 0.777 | 0.805 | 0.029 | 1,923,247 | 56,493 | 81,424 | 284,386 |

* The RF has a much higher F1 than the rules alone.
* The default OR policy finds 4,216 more attack flows than the RF alone and raises 184,182 more false alarms. It gives the highest recall and a lower F1.
* AND gives fewer false alarms and lower recall.

## After the DNS rule change (31 Dec 2026)

The rules `R-DNS-VOLUME-HIGH` and `R-DNS-LARGE-QUERY` now fire only on DNS flows (source or destination port 53). The thresholds and the Random Forest did not change. These numbers come from `held_out/evaluation/confusion_per_network.csv`.

| Approach | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Rules only | 0.711 | 0.778 | 0.743 | 0.058 | 1,864,028 | 115,712 | 81,323 | 284,487 |
| RF OR rules (default) | 0.698 | 0.923 | 0.795 | 0.074 | 1,833,865 | 145,875 | 28,287 | 337,523 |

RF OR rules, per test network:

| Network | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fox | 0.685 | 0.937 | 0.792 | 0.109 | 250,092 | 30,643 | 4,458 | 66,715 |
| harrison | 0.956 | 0.903 | 0.929 | 0.012 | 333,186 | 4,121 | 9,760 | 90,592 |
| wardbeck | 0.376 | 0.969 | 0.542 | 0.088 | 337,591 | 32,458 | 625 | 19,550 |
| wheeler | 0.725 | 0.948 | 0.822 | 0.096 | 383,153 | 40,483 | 5,842 | 106,728 |
| wilson | 0.586 | 0.876 | 0.702 | 0.067 | 529,843 | 38,170 | 7,602 | 53,938 |

With RF OR rules, false alarms fell from 270,821 to 145,875, and recall fell from 0.934 to 0.923. The Random Forest alone still has a higher F1 (0.854).

The Random Forest counts in that file differ from this page by 34 flows out of 2.3 million, because the two runs used slightly different copies of the model. The rounded results are the same.

## Random Forest per test network

| Network | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fox | 0.697 | 0.937 | 0.799 | 0.103 | 251,729 | 29,006 | 4,492 | 66,681 |
| harrison | 0.987 | 0.903 | 0.943 | 0.004 | 336,079 | 1,228 | 9,761 | 90,591 |
| wardbeck | 0.399 | 0.967 | 0.565 | 0.079 | 340,659 | 29,390 | 662 | 19,513 |
| wheeler | 0.828 | 0.948 | 0.884 | 0.052 | 401,507 | 22,129 | 5,862 | 106,708 |
| wilson | 0.917 | 0.876 | 0.896 | 0.009 | 563,127 | 4,886 | 7,611 | 53,929 |

Precision ranges from 0.399 (wardbeck) to 0.987 (harrison), so the combined figure hides a large spread. Wardbeck has the smallest share of attack flows (20,175 of 390,224), so the same kind of false alarms weighs more on its precision.

## Rules only, per test network

| Network | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fox | 0.656 | 0.904 | 0.760 | 0.120 | 246,954 | 33,781 | 6,800 | 64,373 |
| harrison | 0.673 | 0.448 | 0.538 | 0.065 | 315,430 | 21,877 | 55,411 | 44,941 |
| wardbeck | 0.300 | 0.968 | 0.458 | 0.123 | 324,553 | 45,496 | 653 | 19,522 |
| wheeler | 0.649 | 0.937 | 0.767 | 0.134 | 366,669 | 56,967 | 7,139 | 105,431 |
| wilson | 0.397 | 0.883 | 0.548 | 0.145 | 485,459 | 82,554 | 7,205 | 54,335 |

## Default policy (RF OR rules), per test network

| Network | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| fox | 0.619 | 0.938 | 0.746 | 0.146 | 239,684 | 41,051 | 4,446 | 66,727 |
| harrison | 0.798 | 0.908 | 0.849 | 0.068 | 314,216 | 23,091 | 9,241 | 91,111 |
| wardbeck | 0.268 | 0.969 | 0.420 | 0.144 | 316,753 | 53,296 | 625 | 19,550 |
| wheeler | 0.614 | 0.971 | 0.752 | 0.162 | 354,954 | 68,682 | 3,288 | 109,282 |
| wilson | 0.394 | 0.893 | 0.546 | 0.149 | 483,312 | 84,701 | 6,572 | 54,968 |

## Validation on santos

The final RF is fitted on the training networks **and** santos, so scoring that model on santos would be testing on training data. These runs fit on the training networks only, with the selected parameters and three random seeds (`m4_repeated_validation_runs.csv`, written by the first command).

| Seed | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 42 | 0.484 | 0.977 | 0.647 | 0.073 | 250,186 | 19,566 | 434 | 18,351 |
| 43 | 0.470 | 0.980 | 0.635 | 0.077 | 248,999 | 20,753 | 375 | 18,410 |
| 44 | 0.356 | 0.598 | 0.446 | 0.075 | 249,434 | 20,318 | 7,557 | 11,228 |

The result depends strongly on the seed: seed 44 misses far more attack flows than the other two.

## Each rule on its own

Thresholds (tuned on russellmitchell, shaw and santos, never on test networks):

| Rule | Fires when, in the past 5 minutes | Threshold |
|---|---|---:|
| `R-MANY-PORTS-5MIN` | distinct destination ports | 10 or more |
| `R-DNS-VOLUME-HIGH` | DNS flow count | 1000 or more |
| `R-DNS-LARGE-QUERY` | average DNS flow size in bytes | 450 or more |

Santos was used to tune the thresholds, so its rows are not an independent result.

### R-MANY-PORTS-5MIN

| Network | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| santos | 0.992 | 0.301 | 0.461 | 0.000 | 269,707 | 45 | 13,139 | 5,646 |
| fox | 0.998 | 0.698 | 0.821 | 0.000 | 280,617 | 118 | 21,479 | 49,694 |
| harrison | 0.999 | 0.443 | 0.614 | 0.000 | 337,269 | 38 | 55,930 | 44,422 |
| wardbeck | 0.970 | 0.220 | 0.359 | 0.000 | 369,911 | 138 | 15,728 | 4,447 |
| wheeler | 0.999 | 0.744 | 0.853 | 0.000 | 423,564 | 72 | 28,764 | 83,806 |
| wilson | 0.996 | 0.527 | 0.690 | 0.000 | 567,891 | 122 | 29,086 | 32,454 |
| ALL TEST | 0.998 | 0.587 | 0.739 | 0.000 | 1,979,252 | 488 | 150,987 | 214,823 |

### R-DNS-LARGE-QUERY

| Network | Precision | Recall | F1 | FPR | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| santos | 0.273 | 0.685 | 0.391 | 0.127 | 235,554 | 34,198 | 5,924 | 12,861 |
| fox | 0.304 | 0.206 | 0.246 | 0.120 | 247,072 | 33,663 | 56,494 | 14,679 |
| harrison | 0.024 | 0.005 | 0.009 | 0.065 | 315,464 | 21,843 | 99,813 | 539 |
| wardbeck | 0.249 | 0.747 | 0.374 | 0.123 | 324,691 | 45,358 | 5,100 | 15,075 |
| wheeler | 0.276 | 0.193 | 0.227 | 0.134 | 366,739 | 56,897 | 90,865 | 21,705 |
| wilson | 0.210 | 0.356 | 0.264 | 0.145 | 485,581 | 82,432 | 39,659 | 21,881 |
| ALL TEST | 0.235 | 0.202 | 0.217 | 0.121 | 1,739,547 | 240,193 | 291,931 | 73,879 |

### R-DNS-VOLUME-HIGH

This rule raised **no alerts** on santos or on any test network (0 true positives, 0 false positives). `sentinelai/detection/rules.py` records the reason: AIT's DNS exfiltration is slow, and normal resolvers send more DNS flows than the attacker, so lower thresholds only added false alarms on validation.

### What the rules show

* The ports rule is very precise (0.998 on the test networks) and catches 58.7% of attack flows.
* The DNS size rule causes almost all rule false alarms (240,193 of 240,675) and has low precision (0.235).

This table comes from a short script that uses the project's own rule and metric functions (no project file was changed):

```python
import json
import pandas as pd
from sentinelai.detection.data import load_feature_tables
from sentinelai.detection.evaluation import evaluate_predictions
from sentinelai.detection.rules import RULE_DEFINITIONS, _rule_matrix

t = json.load(open("outputs/m3_rule_thresholds.json"))["tuned"]
nets = ["santos", "fox", "harrison", "wardbeck", "wheeler", "wilson"]
df = load_feature_tables([f"data/processed/features_{n}.csv.gz" for n in nets])
hits = _rule_matrix(df, t)
name = df["network"].astype(str).to_numpy()
groups = {n: name == n for n in nets}
groups["ALL TEST"] = name != "santos"
rows = [{"network": g, "rule": r, **evaluate_predictions(df["label"].to_numpy()[m], hits[m, i])}
        for g, m in groups.items() for i, r in enumerate(RULE_DEFINITIONS)]
out = pd.DataFrame(rows)
out.to_csv("outputs/evaluation/rule_by_rule.csv", index=False)
print(out.to_string(index=False))
```

## Random Forest feature importance

From `m4_feature_importance.csv`, written by the first command.

| Rank | Feature | Importance |
|---:|---|---:|
| 1 | `duration_s` | 0.279 |
| 2 | `bytes_per_packet` | 0.181 |
| 3 | `packets` | 0.135 |
| 4 | `bytes` | 0.127 |
| 5 | `win5_conn_count` | 0.107 |
| 6 | `win5_dns_avg_bytes` | 0.073 |
| 7 | `dst_port` | 0.036 |
| 8 | `win5_distinct_dst_hosts` | 0.029 |
| 9 | `win5_distinct_dst_ports` | 0.013 |
| 10 | `protocol` | 0.011 |
| 11 | `win5_dns_count` | 0.009 |

The four highest describe the single flow (duration and size). This is impurity-based importance: it shows what the forest splits on, not what causes an attack, and correlated features share the credit. See `docs/evaluation/feature_correlation.md`.

## Limitations

* The results come from one dataset (AIT) of recorded, simulated networks, not from live traffic.
* Validation uses a single network, and its score changes a lot with the seed.
* Precision differs widely between networks, so a new network may behave unlike the average.
