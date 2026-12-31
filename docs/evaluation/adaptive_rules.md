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

## Further test networks: harrison, wardbeck, wheeler, wilson

Measured before the DNS rule change of 31 Dec 2026.

Added after the decision above. These are test networks, so they are reported only and were not used to choose the policy. Unlike the fox run, each replay covers the whole network. Commands (Windows PowerShell):

```
python scripts/evaluate_adaptive_rules.py --networks wardbeck --policies fixed adaptive_default adaptive_tuned_floor
python scripts/evaluate_adaptive_rules.py --networks harrison --policies fixed adaptive_default adaptive_tuned_floor
python scripts/evaluate_adaptive_rules.py --networks wheeler --policies fixed adaptive_default adaptive_tuned_floor
python scripts/evaluate_adaptive_rules.py --networks wilson --policies fixed adaptive_default adaptive_tuned_floor
```

The script's output files are in `docs/evaluation/adaptive/`. Threshold order below: DNS size / DNS volume / many ports.

| Network | Policy | Attack flows alerted | Missed | Benign alerted | Precision | Recall | F1 | Thresholds at the end |
|---|---|---:|---:|---:|---:|---:|---:|---|
| wardbeck | fixed (tuned) | 19,550 | 625 | 53,296 | 0.268 | 0.969 | 0.420 | 450 / 1000 / 10 |
| wardbeck | adaptive, first floors | 19,550 | 625 | 76,661 | 0.203 | 0.969 | 0.336 | 350 / 410 / 5 |
| wardbeck | **adaptive, floor = tuned (default)** | 19,550 | 625 | 53,296 | 0.268 | 0.969 | 0.420 | 450 / 1000 / 10 |
| harrison | fixed (tuned) | 91,111 | 9,241 | 23,091 | 0.798 | 0.908 | 0.849 | 450 / 1000 / 10 |
| harrison | adaptive, first floors | 91,115 | 9,237 | 45,986 | 0.665 | 0.908 | 0.767 | 450 / 1000 / 5 |
| harrison | **adaptive, floor = tuned (default)** | 91,111 | 9,241 | 23,091 | 0.798 | 0.908 | 0.849 | 450 / 1000 / 10 |
| wheeler | fixed (tuned) | 109,282 | 3,288 | 68,682 | 0.614 | 0.971 | 0.752 | 450 / 1000 / 10 |
| wheeler | adaptive, first floors | 109,283 | 3,287 | 99,366 | 0.524 | 0.971 | 0.680 | 360 / 800 / 5 |
| wheeler | **adaptive, floor = tuned (default)** | 109,282 | 3,288 | 68,682 | 0.614 | 0.971 | 0.752 | 450 / 1000 / 10 |
| wilson | fixed (tuned) | 54,968 | 6,572 | 84,701 | 0.394 | 0.893 | 0.546 | 450 / 1000 / 10 |
| wilson | adaptive, first floors | 55,776 | 5,764 | 127,523 | 0.304 | 0.906 | 0.456 | 350 / 640 / 5 |
| wilson | **adaptive, floor = tuned (default)** | 54,968 | 6,572 | 84,701 | 0.394 | 0.893 | 0.546 | 450 / 1000 / 10 |

### What these add

* **The tuned floor holds on all four.** With it, the counts are identical to fixed thresholds, and they equal the batch "RF OR rules" results in `detection_results.md`.
* **The first floors add many false alarms for little gain.** Over the four networks they alert 813 more attack flows and 119,766 more benign flows.
* **Wilson is the one network with a noticeable gain**: 808 more attack flows (recall 0.893 to 0.906), for 42,822 more false alarms, about 53 per extra attack flow. This is a larger gain than the earlier runs showed, but precision still drops from 0.394 to 0.304.

### For the decision to keep the tuned floor

These results support it. The floor is not free: on wilson a lower threshold would have caught some attacks that are missed today. The evidence covers AIT networks only; on traffic with different behaviour, the floors would need to be validated again.
