# Adaptive rule thresholds: which policy (14 Dec 2026)

**Script:** `scripts/evaluate_adaptive_rules.py` · **Decision:** adaptive rules stay on, with each rule's **floor at its tuned value** (10 / 1000 / 450).

Each network was replayed from its original archive through the streaming Detection Agent only (deployed `malak_random_forest.joblib`, decision policy "or"), once per threshold policy. Alerts were scored against the labels after the replay; no agent read a label. The policy was chosen on **santos** (the H-6 validation network); russellmitchell and shaw are training networks (the forest has seen them, so their absolute numbers are optimistic, but the rules' effect is still visible); **fox** is a test network and is only reported, not used to choose (18 Jan 2022 only, the attack day, with 5 minutes of warm-up before midnight).

```
python scripts/evaluate_adaptive_rules.py --networks santos
python scripts/evaluate_adaptive_rules.py --networks russellmitchell shaw --policies fixed adaptive_default adaptive_tuned_floor
python scripts/evaluate_adaptive_rules.py --networks fox --start 2022-01-17T23:55:00Z --end 2022-01-19T00:00:00Z
```

| Network | Policy | Attack flows alerted | Missed | Benign alerted | Precision | Recall | F1 | Thresholds at the end |
|---|---|---:|---:|---:|---:|---:|---:|---|
| santos (validation) | adaptive, first floors 5 / 300 / 350 | 18,782 | 3 | 59,493 | 0.240 | 1.000 | 0.387 | DNS-LARGE-QUERY=418.7; DNS-VOLUME-HIGH=800; MANY-PORTS-5MIN=5 |
| santos (validation) | **adaptive, floor = tuned (new default)** | 18,782 | 3 | 34,247 | 0.354 | 1.000 | 0.523 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| santos (validation) | adaptive, floor = tuned, 24 h warm-up | 18,782 | 3 | 34,247 | 0.354 | 1.000 | 0.523 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| santos (validation) | adaptive, first floors, 24 h warm-up | 18,782 | 3 | 52,203 | 0.265 | 1.000 | 0.418 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=5 |
| santos (validation) | feedback only (no baseline) | 18,782 | 3 | 34,247 | 0.354 | 1.000 | 0.523 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| santos (validation) | fixed (tuned 10 / 1000 / 450) | 18,782 | 3 | 34,247 | 0.354 | 1.000 | 0.523 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| russellmitchell (train) | adaptive, first floors 5 / 300 / 350 | 171,028 | 0 | 43,729 | 0.796 | 1.000 | 0.887 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=5 |
| russellmitchell (train) | **adaptive, floor = tuned (new default)** | 171,028 | 0 | 39,863 | 0.811 | 1.000 | 0.896 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| russellmitchell (train) | fixed (tuned 10 / 1000 / 450) | 171,028 | 0 | 39,863 | 0.811 | 1.000 | 0.896 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| shaw (train) | adaptive, first floors 5 / 300 / 350 | 63,254 | 1 | 40,717 | 0.608 | 1.000 | 0.756 | DNS-LARGE-QUERY=360; DNS-VOLUME-HIGH=800; MANY-PORTS-5MIN=5 |
| shaw (train) | **adaptive, floor = tuned (new default)** | 63,254 | 1 | 23,531 | 0.729 | 1.000 | 0.843 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| shaw (train) | fixed (tuned 10 / 1000 / 450) | 63,254 | 1 | 23,531 | 0.729 | 1.000 | 0.843 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| fox (test, 18 Jan only) | adaptive, first floors 5 / 300 / 350 | 52,107 | 4,398 | 4,681 | 0.918 | 0.922 | 0.920 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=5 |
| fox (test, 18 Jan only) | **adaptive, floor = tuned (new default)** | 52,059 | 4,446 | 1,717 | 0.968 | 0.921 | 0.944 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| fox (test, 18 Jan only) | feedback only (no baseline) | 52,059 | 4,446 | 1,717 | 0.968 | 0.921 | 0.944 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |
| fox (test, 18 Jan only) | fixed (tuned 10 / 1000 / 450) | 52,059 | 4,446 | 1,717 | 0.968 | 0.921 | 0.944 | DNS-LARGE-QUERY=450; DNS-VOLUME-HIGH=1000; MANY-PORTS-5MIN=10 |

## What the numbers say

* **Learning a baseline downwards only adds false alerts.** With the first floors (5 / 300 / 350) every network lowered `R-MANY-PORTS-5MIN` to 5, and santos and shaw also lowered both DNS rules. Benign alerts went up on every network (santos +25,246, shaw +17,186, russellmitchell +3,866, fox +2,964), and the only attack flows gained were 48 on fox. On santos, where the choice is made, recall was already 0.9998 with the tuned thresholds, so a lower threshold had nothing left to find.
* **The cause is the AIT traffic itself.** Normal hosts in these networks touch very few ports and send small DNS flows, so "1.25 × normal" lands far below the tuned values; the tuned values were chosen with labels, the baseline without. A 24-hour warm-up does not help (santos: still +17,956 benign alerts).
* **With the floor at the tuned value** the results equal the fixed thresholds on all four networks: the baseline never wanted to go above them. The adaptive machinery stays useful for what it can do safely: on a network whose normal traffic is noisier than the tuned networks, the baseline or the analyst's rejected alerts raise a rule (within the ceiling, the +10% step limit and the drift guard) and cut false positives; nothing can make a rule more sensitive than the validated value.

## Decision

`DEFAULT_BOUNDS` in `sentinelai/detection/adaptive.py` is now floor = tuned value, ceiling unchanged: many ports [10, 25], DNS volume [1000, 1500], DNS size [450, 540]. The first floors are kept as `WIDE_BOUNDS` for comparison runs. `--no-adaptive` still gives fixed thresholds. Not chosen: a 24 h warm-up (does not fix it), feedback only (same result as the floor on AIT, but drops the traffic baseline the project asked for).
