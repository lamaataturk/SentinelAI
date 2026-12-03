# Robust label-free behavioural baselines on contaminated AIT NetFlow (Research Phase 2, Phase 1)

Date: 3 Dec 2026. Branch `reem/dashboard-original`, uncommitted. All numbers below were measured on this
date from the official AIT NetFlow archives (Zenodo 13168643, MD5 checked by `scripts/build_features.py`).
Reproduce:

```
python scripts/build_features.py --data-dir data/raw/ait/downloads --networks all
python scripts/research_robust_baselines.py          # outputs/research/baselines/
python scripts/research_lof_stability.py             # validation only
python scripts/run_malak_pipeline.py --data data/processed --train-networks russellmitchell,shaw \
    --validation-networks santos --test-networks fox,harrison,wardbeck,wheeler,wilson --output outputs/detection_run
```

## 1. Questions

1. Can a usable "normal behaviour" baseline be learned **without labels** from training networks that are
   28% attack traffic?
2. How does contamination change what is learned, and is iterative outlier removal defensible?
3. Do protocol/service groups (DNS, local discovery such as mDNS, other UDP, TCP) need separate baselines?
4. Which family (robust statistics, quantiles, robust covariance, Isolation Forest, density) works, at
   flow level and at 15-minute host-window level?

## 2. What was verified first

The earlier results quoted in the brief (Isolation Forest F1 0.509 / recall 0.369 / FPR 0.015; 71% mDNS
false positives; host-window F1 0.109 / 0.365; 38,449 signals -> 34 findings) are not in the repository
or on any branch; they could not be checked and are not used. Verified facts about the data:

| Fact | Measured |
|---|---|
| Training networks | russellmitchell (377,704 flows, 45.3% attack), shaw (452,599, 14.0%) |
| Training attack share | **28.2%** of 830,303 flows |
| Training source hosts | **87** (40 + 47) |
| Validation | santos, 288,537 flows, 6.5% attack, 7,899 host windows (2.9% contain an attack flow) |
| Test | fox, harrison, wardbeck, wheeler, wilson: 2,345,550 flows |
| Attack share by service group (train) | DNS 33.8%, TCP 28.1%, local discovery 0.15%, other UDP 0% |
| mDNS (UDP 5353) flows | 0.7–2.0% of each network; **no mDNS flow carries an attack label** on any network |
| Baselines reproduced | RF (no IP) F1 0.854, tuned rules 0.645, hybrid OR 0.698 on the test networks: identical to `docs/specs/2_detection_agent.md` |

## 3. Method

* **Features.** Flow level: log1p of the nine numeric contract features other than `dst_port`/`protocol`
  ("log9"); `dst_port`/`protocol` define the service group instead of being used as magnitudes. The
  existing Isolation Forest of `compare_model_families.py` (11 raw features) is included as reference.
  Host-window level: 12 features per (host, 15-min window), see the design document; two are past-only
  graph features (share of destinations / ports never contacted before by that host).
* **Scorers** (`sentinelai/investigation/behavior.py`): median/MAD max-|z|; empirical two-sided tail
  quantile; Minimum Covariance Determinant (Mahalanobis); Isolation Forest; Local Outlier Factor
  (novelty mode, 20k-row subsample per stratum). Each can be fitted globally, by protocol, or by service
  group.
* **Fit:** training networks, **no labels**. Two "reference" rows fit on benign-only training flows (this
  uses training labels) purely to measure what contamination costs.
* **Selection:** santos PR-AUC (threshold-free); an F1 threshold chosen on santos; and a label-free
  threshold (99th percentile of training scores). `decision.json` was written before any test network
  was read. Chosen: flow **LOF by service**, window **LOF (12 features)**.
* **Test:** five test networks, once. Window metrics are reported per window (attack window = at least
  one attack flow) and per flow (every flow inherits its window's decision).

## 4. Results

### 4.1 Validation (santos), flow level

| Candidate | Uses train labels | PR-AUC | F1 (santos t) | Precision | Recall | FPR | F1 (label-free t) |
|---|---|---:|---:|---:|---:|---:|---:|
| IF 11 raw, benign-only (existing) | yes | 0.238 | 0.336 | 0.203 | 0.984 | 0.269 | 0.154 |
| IF 11 raw, contaminated | no | 0.152 | 0.317 | 0.190 | 0.942 | 0.279 | 0.007 |
| IF log9, contaminated | no | 0.279 | 0.409 | 0.780 | 0.277 | 0.005 | 0.014 |
| IF log9 by service | no | 0.239 | 0.371 | 0.656 | 0.258 | 0.009 | 0.368 |
| MAD log9 global | no | 0.046 | 0.002 | 0.001 | 0.010 | 0.513 | 0.000 |
| MAD log9 by protocol | no | 0.190 | 0.314 | 0.186 | 0.990 | 0.301 | 0.000 |
| MAD log9 by service | no | 0.182 | 0.318 | 0.189 | 0.990 | 0.295 | 0.000 |
| MAD by service, trimmed (3 x 5%) | no | 0.102 | 0.137 | 0.091 | 0.277 | 0.193 | 0.000 |
| MAD by service, benign-only | yes | 0.113 | 0.288 | 0.274 | 0.304 | 0.056 | 0.000 |
| Quantile log9 global | no | 0.149 | 0.339 | 0.206 | 0.943 | 0.252 | 0.000 |
| Quantile log9 by service | no | 0.416 | 0.576 | 0.540 | 0.617 | 0.037 | 0.440 |
| MCD log9 global | no | 0.044 | 0.060 | 0.035 | 0.240 | 0.467 | 0.006 |
| MCD log9 by service | no | 0.088 | 0.284 | 0.301 | 0.269 | 0.044 | 0.001 |
| MCD by service, trimmed | no | 0.060 | 0.194 | 0.151 | 0.270 | 0.105 | 0.001 |
| **LOF log9 by service** | no | **0.691** | **0.773** | 0.909 | 0.673 | 0.005 | 0.674 |

Random chance PR-AUC on santos = 0.065.

### 4.2 Validation, host windows

| Candidate | PR-AUC | Window F1 | Window precision | Window recall | Flow F1 (via window) | Window F1 (label-free t) |
|---|---:|---:|---:|---:|---:|---:|
| MAD (12) | 0.088 | 0.228 | 0.129 | 0.974 | 0.189 | 0.000 |
| MAD without graph features | 0.088 | 0.228 | 0.129 | 0.974 | 0.189 | 0.000 |
| Quantile (12) | 0.077 | 0.198 | 0.110 | 0.991 | 0.149 | 0.032 |
| MCD (12) | 0.170 | 0.424 | 0.272 | 0.965 | 0.266 | 0.014 |
| MCD without graph features | 0.171 | 0.426 | 0.273 | 0.970 | 0.266 | 0.014 |
| IF (12) | 0.069 | 0.201 | 0.112 | 0.996 | 0.155 | 0.024 |
| **LOF (12)** | **0.216** | **0.497** | 0.335 | 0.961 | 0.871 | 0.410 |

Random chance window PR-AUC = 0.029.

### 4.3 Test networks (scored once), pooled over 2,345,550 flows / 50,182 windows

| Approach | Unit | Precision | Recall | F1 | FPR | Mean PR-AUC per network |
|---|---|---:|---:|---:|---:|---:|
| Random Forest, deployed config (`model_comparison.md`) | flow | 0.786 | 0.960 | 0.864 | 0.048 | 0.743 (pooled) |
| RF no IP, pipeline final fit (reproduced today) | flow | 0.796 | 0.922 | 0.854 | 0.044 | — |
| Tuned rules (reproduced today) | flow | 0.545 | 0.789 | 0.645 | 0.122 | — |
| IF 11 raw, benign-only (existing) | flow | 0.367 | 0.813 | 0.505 | 0.260 | 0.586 |
| IF log9, contaminated | flow | 0.962 | 0.567 | 0.714 | 0.004 | 0.637 |
| LOF log9 by service (chosen) | flow | 0.976 | 0.538 | 0.694 | 0.002 | 0.813 |
| Quantile log9 by service | flow | 0.967 | 0.176 | 0.298 | 0.001 | 0.433 |
| MAD log9 by service | flow | 0.387 | 0.994 | 0.557 | 0.291 | 0.523 |
| MCD log9 by service | flow | 0.668 | 0.443 | 0.533 | 0.041 | 0.363 |
| LOF (12), host windows (chosen) | window | 0.453 | 0.637 | 0.529 | 0.024 | 0.457 |
| MCD (12), host windows | window | 0.234 | 0.868 | 0.368 | 0.089 | 0.156 |
| LOF (12), each flow inherits its window | flow | 0.956 | 0.815 | 0.880 | 0.007 | 0.956 |

With the **label-free** threshold (no labels at all, 99th percentile of training scores): flow LOF
F1 0.807 (P 0.784, R 0.830, FPR 0.042); window LOF window-F1 0.480, flow-via-window F1 0.862.

### 4.4 Per network (F1, santos threshold)

| Approach | fox | harrison | wardbeck | wheeler | wilson |
|---|---:|---:|---:|---:|---:|
| Random Forest (deployed config, `model_comparison.md`) | 0.826 | 0.955 | 0.556 | 0.871 | 0.934 |
| Tuned rules (reproduced) | 0.760 | 0.538 | 0.458 | 0.767 | 0.548 |
| IF 11 raw, benign-only (existing) | 0.685 | 0.578 | 0.284 | 0.575 | 0.312 |
| IF log9, contaminated | 0.784 | 0.592 | 0.309 | 0.841 | 0.657 |
| LOF log9 by service | 0.680 | 0.804 | 0.257 | 0.739 | 0.521 |
| LOF windows, per window | 0.688 | 0.051 | 0.654 | 0.500 | 0.654 |
| LOF windows, per flow | 0.963 | 0.799 | 0.921 | 0.902 | 0.842 |

### 4.5 Contamination

*How contamination moves the profile* (training, log1p scale): the median flow duration of all
training flows is 0.04 against 1.81 for the benign flows alone, and the median bytes 6.23 against 8.24:
with 28% attacks (mostly tiny scan flows: `host_discover_local` alone is 131k of russellmitchell's
377k flows), even the **median** is pulled into the attack mode. MAD and MCD assume one dominant mode,
so they learn "scan-like is normal" and rank benign long sessions as the outliers: MAD global has
PR-AUC 0.046 on santos, *below chance*.

*Dose-response* (santos PR-AUC; 150k benign training flows plus attacks at the given share):

| Training attack share | Quantile by service | IF log9 by service | MAD by service | MCD by service |
|---:|---:|---:|---:|---:|
| 0% | 0.627 | 0.442 | 0.113 | 0.150 |
| 5% | 0.451 | 0.436 | 0.112 | 0.113 |
| 10% | 0.434 | 0.353 | 0.129 | 0.100 |
| 20% | 0.419 | 0.285 | 0.185 | 0.087 |
| 28% | 0.416 | 0.212 | 0.182 | 0.082 |
| 40% | 0.414 | 0.162 | 0.095 | 0.085 |

Every family loses ranking quality with contamination; the empirical-quantile model degrades most in
the first 5% then stays flat, Isolation Forest degrades steadily, and MAD/MCD are weak even on clean
data because flow features are multi-modal.

*Iterative trimming* (label-free, drop the top 5% three times): the dropped rows were 49%, 25% and 37%
attack for MAD (vs 28% overall), i.e. barely enriched, and only 3–9% attack for MCD (it drops benign
long sessions). The kept set stayed at 27–32% attack and validation PR-AUC fell (MAD 0.182 -> 0.102,
MCD 0.088 -> 0.060). **Iterative outlier removal is not defensible here**: attacks are the dense mode,
not the tail, so "remove the outliers" removes rare benign behaviour.

### 4.6 Protocol-aware baselines

* Label-free evidence that groups differ: two-sample KS distances between service groups on training
  features are large (0.26–0.83 for most features; e.g. `win5_conn_count` local discovery vs TCP 0.83,
  `packets` DNS vs local discovery 0.74).
* Effect: stratifying by service raised PR-AUC for every family except IF (MAD 0.046 -> 0.182, Quantile
  0.149 -> 0.416, MCD 0.044 -> 0.088, IF 0.279 -> 0.239). Protocol (TCP/UDP) alone gave most of MAD's
  gain (0.190).
* mDNS: on the test networks mDNS (UDP 5353) is **at most 7.8%** of any candidate's false positives
  (existing IF 7.8%, flow LOF 4.9%, MAD by service 0.2%); local-discovery traffic overall is 9.2% of the
  existing IF's false positives and 28% of LOF's (LOF has only 4,788 false positives in total). The
  "71% of false positives are mDNS" statement could not be reproduced with any model here; DNS (port
  53), not mDNS, is the largest false-positive service for most candidates (29–93%).
* Conclusion: a service-group stratification is empirically justified (distributions differ and
  ranking improves); no per-port exception list was added.

### 4.7 Stability of the chosen LOF (validation only)

| Setting | PR-AUC mean (min–max over seeds 42/1/2) | F1 mean |
|---|---:|---:|
| Flow LOF, 10k rows per stratum | 0.716 (0.696–0.737) | 0.835 |
| Flow LOF, 20k (chosen) | 0.693 (0.623–0.765) | 0.780 |
| Flow LOF, 50k | 0.832 (0.810–0.863) | 0.912 |
| Window LOF, k = 20 | 0.191 (0.187–0.193) | 0.465 |
| Window LOF, k = 35 (chosen) | 0.218 (0.216–0.222) | 0.503 |
| Window LOF, k = 60 | 0.275 (0.271–0.278) | 0.574 |

Seeds change little; subsample size and k matter. The chosen settings were fixed before this check
and were **not** re-tuned (re-tuning after looking would need a fresh validation network).

## 5. Answers

1. **Yes, partly.** A label-free baseline can rank santos and test flows far above chance despite 28%
   contamination, but only with a *local density* model (LOF) inside service groups. Statistics that
   assume one normal mode (median/MAD, MCD) fail, and the global median itself is contaminated.
2. **Contamination hurts every family**; iterative trimming makes it worse, because the attack traffic
   is the dense mode of the training data. Outliers are not attacks and attacks are not outliers here.
3. **Separate baselines per service group are justified** by label-free distribution differences and by
   validation ranking; mDNS is not the dominant false-positive source in these measurements.
4. **Best families:** flow-level LOF by service (test PR-AUC 0.813 mean per network, precision 0.976,
   recall 0.538) and window-level LOF (window F1 0.529). Neither replaces the Random Forest: at flow
   level LOF misses DNS exfiltration (14% recall) and most single-command attack steps; the window
   "per flow" F1 of 0.880 is inflated by a few very large attack windows (harrison: window F1 0.051 but
   flow F1 0.799) and uses whole 15-minute windows after the fact, so it is not comparable to the
   past-only, per-flow Random Forest.

## 6. Deployment decision

* No change to the Detection Agent. The label-free models do not beat the Random Forest at flagging
  attack flows (their intended purpose there), and wardbeck stays the hardest network for every model.
* The window LOF is used only as the **source of behavioural findings** for investigation (read-only
  file + API, see the design document), where it is evaluated on investigation usefulness rather than F1.
* The graph features (new destination / port shares) made no measurable difference (MAD identical,
  MCD 0.170 vs 0.171 PR-AUC); they stay in the findings as explanations only.

## 7. Limitations

* One validation network: selection and thresholds rest on santos alone.
* Window labels are "any attack flow in the window"; there are no sequence-level labels.
* NetFlow only. DNS exfiltration in AIT is low-and-slow; without query names a flow-shape baseline sees
  little (flow LOF 14%, contaminated IF 0%, MAD by service 100% but at 29% FPR).
* AIT's attacks are scripted and repeat across networks; results may not transfer to other environments.

## 8. Phase 3 update (does not change the Phase 2 numbers above)

Full details: `docs/evaluation/phase3_evaluation.md` §4. The Phase 2 numbers above were reproduced
byte-for-byte. Three rotations of the non-test networks (fit on two without labels, threshold on the
third) were added; the Phase 2 rotation reproduces §4.3 exactly. What changes in how §4–§5 should be read:

* **Ranking transfers, thresholds do not.** Flow LOF PR-AUC is 0.81–0.90 in every rotation, but a
  threshold chosen on shaw gives test FPR 0.15 (flow) / 0.41 (window) instead of 0.002. The test
  precision of 0.976 in §4.3 holds for the santos threshold only.
* **Answer 3 (service groups) is narrowed:** for LOF ranking, a global model is as good or better under
  rotation (PR-AUC 0.879 ± 0.086 vs 0.851 ± 0.148). Service stratification remains justified for the
  one-mode scorers (MAD, quantile) where §4.6 measured it.
* **Answer 2 (contamination) has an exception:** for LOF, a benign-only reference ranked worse
  (PR-AUC 0.629) than the contaminated fit. Unexplained; left as an open question, not a claim.
* Mean over rotations and networks: flow LOF by service F1 0.650 (95% interval over networks
  0.47–0.83); window LOF F1 0.306 ± 0.071. wardbeck stays the hardest network (flow F1 0.444).
