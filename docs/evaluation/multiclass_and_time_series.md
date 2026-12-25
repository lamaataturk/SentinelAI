# Two extra experiments: attack classes and time-series features

Both answer questions from the project rehearsal. Neither changes the agents.

```
python scripts/evaluate_multiclass.py
python scripts/evaluate_time_series_features.py
```

They need `data/processed/features_<network>.csv.gz` for all eight networks. Tables go to `outputs/multiclass/` and
`outputs/time_series/` (not in git). Forest settings and the alert threshold of 0.40 are the deployed ones; nothing is
tuned. The test networks were also used in earlier experiments of this project.

## 1. Six classes instead of two

The AIT labels are grouped into Normal and five attack classes. Only the target changes. Results on the five test networks:

| Class | Training flows | Test flows | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Normal | 865,772 | 1,979,740 | 0.982 | 0.955 | 0.968 |
| Network scan | 162,635 | 230,687 | 0.999 | 0.997 | 0.998 |
| Web scan | 460 | 39,130 | 0.982 | 0.188 | 0.316 |
| Password cracking | 317 | 2,210 | 0.075 | 0.008 | 0.014 |
| Data exfiltration | 89,524 | 93,597 | 0.511 | 0.990 | 0.674 |
| Host access (web shell, VPN, commands) | 132 | 186 | 0.922 | 0.317 | 0.472 |

Macro F1 0.574, accuracy 0.947. To compare with the binary forest, the six-class forest is read as "alert when
1 − P(Normal) is at least 0.40":

| F1 | russellmitchell held out | shaw held out | santos held out | Mean | Test |
|---|---:|---:|---:|---:|---:|
| Binary (in use) | 0.671 | 0.076 | 0.645 | **0.464** | **0.854** |
| Six classes, read as alert or not | 0.833 | 0.077 | 0.291 | 0.400 | 0.834 |

**The binary target stays.** It fits the agent's question (alert or not) and scores higher. Web scans and password
cracking have only a few hundred training flows. 88,595 normal flows are called exfiltration, which halves its precision.

## 2. Time-series features

The start time is not a model input. Here, the times of the source host's earlier flows give seven features: seconds
since the last flow, mean and spread of the last gaps, flows in the last minute and hour, how the last 5 minutes compare
with the hour, and the mean size of the last 10 flows. Only flows that started strictly earlier are used
(`tests/test_optional_experiments.py` compares them with a slow count and changes the future to prove it has no effect).

Rule, fixed before running: adopt only if the mean F1 on held-out networks is higher and no network gets worse by more
than 0.01. **The rule is met.**

| F1 at 0.40, seed 42 | russellmitchell held out | shaw held out | santos held out | Mean | Test |
|---|---:|---:|---:|---:|---:|
| 11 features (in use) | 0.671 | 0.076 | 0.645 | 0.464 | 0.854 |
| 11 + 7 time-series features | 0.843 | 0.071 | 0.639 | **0.517** | **0.893** |

On the test networks precision is 0.807 (was 0.796), recall 0.999 (0.922) and the false-positive rate 4.4% (4.4%).
ROC area 0.989 (0.979). With seeds 43 and 44 the test F1 is 0.892 and 0.894, against 0.850 and 0.860 without.

| Attack step, test | Flows | 11 features | 11 + 7 |
|---|---:|---:|---:|
| dirb_scan | 38,401 | 0.348 | 1.000 |
| online_cracking | 2,210 | 0.028 | 0.981 |
| wpscan | 729 | 0.447 | 1.000 |
| data exfiltration | 93,597 | 0.995 | 0.997 |

One password attempt looks like a normal web request; a host that repeats it many times does not.

Limits:
* The gain on the held-out networks comes from russellmitchell alone. Shaw stays unsolved (0.071).
* All AIT networks run similar attack scripts, so the gain on a real network may be smaller.
* It is **not in the Detection Agent**. That needs the live feature code, the feature contract and the published results
  to change, which is a team decision.

## 3. Duration values

All durations are in seconds with fractions. 51.5% of the attack flows last exactly 0 s and 80.2% less than 1 ms (scans
often are one packet), against 2.9% and 6.7% of the normal flows. Short durations are therefore real information, not a
unit error.
