# Investigation quality of behavioural findings (Research Phase 2, Phase 4)

Date: 3 Dec 2026. Branch `reem/dashboard-original`, uncommitted. Reproduce (after the steps in
[../research/robust_behavioral_baselines.md](../research/robust_behavioral_baselines.md)):

```
python scripts/evaluate_investigation_findings.py --model outputs/detection_run/malak_random_forest.joblib
```

Outputs in `outputs/research/findings/` (git-ignored): `findings_<network>.json` (the findings
themselves), `metrics.csv`, `category_quality.csv`, `category_summary.csv`, `attack_coverage.csv`,
`lead_time.csv`, `graph_hosts.csv`, `inspection.json`.

**Measured vs hypothesis.** Every number in Sections 2–7 is measured. Statements marked *Hypothesis*
are explanations that were not tested.

## 1. Set-up

* Findings source: window LOF (12 features, k = 35), fitted on russellmitchell + shaw **without labels**;
  threshold chosen on santos before the test networks were read (see the baselines document).
* Existing detections: the deployed Detection Agent decision (Random Forest ≥ its threshold **or** a
  tuned rule), recomputed from the bundle trained by `run_malak_pipeline.py` today: 612,164 alerted test
  flows, 93.3% of the 365,810 attack flows.
* Findings rules (`FindingsConfig`) were fixed before evaluation. Labels are joined only afterwards.
* Test networks: fox, harrison, wardbeck, wheeler, wilson. Santos is shown separately (it chose the threshold).

## 2. From signals to findings

| | fox | harrison | wardbeck | wheeler | wilson | **total** |
|---|---:|---:|---:|---:|---:|---:|
| Flows | 351,908 | 437,659 | 390,224 | 536,206 | 629,553 | 2,345,550 |
| Attack flows | 71,173 | 100,352 | 20,175 | 112,570 | 61,540 | 365,810 |
| Detection-alerted flows | 107,775 | 114,201 | 72,847 | 177,717 | 139,624 | 612,164 |
| Flow-level anomaly signals (flow LOF) | 37,611 | 69,233 | 4,655 | 66,786 | 23,290 | 201,575 |
| Anomalous host windows | 433 | 149 | 376 | 533 | 659 | 2,150 |
| **Findings** | 178 | 114 | 114 | 133 | 276 | **815** |
| … sustained (≥ 2 windows) | 21 | 26 | 21 | 50 | 28 | 146 |
| Supporting flows | 69,430 | 69,730 | 21,375 | 99,531 | 51,959 | 312,025 |

On fox, 37,611 flow-level anomaly signals become 178 findings (25 of them not explained by any alert).
This resembles the brief's "38,449 signals -> 34 findings", but that earlier run could not be found, so
the two are not compared.

## 3. Findings by evidence category (test networks)

| Category | Findings | With ≥ 1 attack flow | Supporting flows | Attack flows | Attack flows not alerted |
|---|---:|---:|---:|---:|---:|
| explained_by_alerts | 49 | 36 (73%) | 302,990 | 297,853 (98.3%) | 3,703 |
| overlaps_alerts | 10 | 6 (60%) | 464 | 336 (72.4%) | 106 |
| unexplained_suspicious | 125 | **0** | 5,637 | **0** | 0 |
| unusual_likely_benign | 0 | — | — | — | — |
| insufficient_evidence | 631 | 0 | 2,934 | 0 | 0 |
| **all** | 815 | 42 (5.2%) | 312,025 | 298,189 | 3,809 |

Investigation-usefulness metrics (brief, Phase 4):

| Metric | Value |
|---|---|
| Findings already explained by alerts | 49 / 815 = **6.0%** (but they hold 97% of supporting flows) |
| Findings with genuinely additional evidence (≥ 1 unalerted *attack* flow) | **10 / 815 (1.2%)**, all in `explained_by_alerts` or `overlaps_alerts` |
| Unalerted attack flows surfaced by findings | 3,809 of 24,433 (**15.6%**) |
| Previously unflagged suspicious behaviour in `unexplained_suspicious` | **none**: 125 findings, 5,637 flows, 0 attack flows |
| Redundancy (another finding on the same host with the same top deviation) | 574 / 815 (70%) |
| Evidence coverage: attack flows inside a finding | 81.5% (fox 95%, harrison 68%, wardbeck 95%, wheeler 85%, wilson 78%) |
| Evidence coverage: attack source hosts with a finding | 27 / 28 |
| Flows to review if an analyst opens every finding | 312,025; of which benign 13,836 |
| Finding-level precision (finding has ≥ 1 attack flow) | 5.2% overall; **sustained 18.5%** (27/146); single-window 2.2% |
| False-positive burden | 773 benign-only findings (95%), 13,836 benign flows |
| Confidence | 631 low, 38 medium, 146 high |

Per network finding precision: fox 1.7%, harrison 10.5%, wardbeck 1.8%, wheeler 17.3%, wilson 0.7%
(santos 1.7%). Sustained: fox 14.3%, harrison 7.7%, wardbeck 4.8%, wheeler 40.0%, wilson 3.6%.

**Reading.** In AIT, every attack activity large enough to form an anomalous host window is already
alerted by the Random Forest or the rules. The baseline's value is *context around alerts*: which host,
how long, which nearby flows the alerts missed. It did **not** find attack behaviour that detections
miss: the `unexplained_suspicious` category is entirely benign on all five test networks and on santos.
"Unexplained" must therefore be read as "no detection covers it", never as "probably malicious".

## 4. Which missed attack flows do findings surface?

Attack flows not alerted but inside a finding, by attack step (test networks):

| Attack step | Attack flows | Alerted | In a finding | In a finding, not alerted |
|---|---:|---:|---:|---:|
| dirb_scan | 38,401 | 16,621 | 9,544 | **3,340** |
| host_discover_dmz | 2,479 | 2,315 | 2,472 | 157 |
| wpscan | 729 | 470 | 320 | 148 (harrison: all 148 unalerted) |
| data exfiltration | 93,597 | 93,241 | 64,437 | 139 |
| service_scan | 38,182 | 38,166 | 31,255 | 14 |
| online_cracking | 2,210 | 398 | 48 | 0 |

The largest gain is the part of dirb web scanning that the RF scores below threshold (fox: 2,995 such
flows sit in the attacker's sustained finding, which is 93% alerted). An analyst who opens that finding
sees them; nothing else in the pipeline would show them.

## 5. Manual inspection of representative cases

From `inspection.json` and `category_quality.csv`:

* **False positive, `unexplained_suspicious`, wardbeck `fnd-da7579c169c4`:** 648 flows from
  10.132.56.204 over several windows, 618 labelled `benign_share` (file-share traffic). Deviation: TCP-only
  window (udp_share far below usual), more distinct ports and hosts. A routine but bursty file-share job.
* **False positive, `unexplained_suspicious`, wardbeck `fnd-74f9da8cee0d`:** 308 DNS flows in one window,
  all `systemd-resolver (local)`: a resolver retry burst. DNS volume is the top deviation of 40 of the 125
  unexplained findings (a TCP-only window, low `udp_share`, of 48); NTP, benign_share, benign DNS, monitoring and bootp dominate their benign labels.
* **False positive, `explained_by_alerts`, fox `fnd-8f96f55f18d8`:** 63 benign DNS + 2 NTP flows, 100%
  alerted. The finding inherits the detectors' own false positives (wilson: 12 of 14 explained findings
  are benign DNS/NTP alerted by the rules).
* **True positive with extra evidence, fox `fnd-448e3da7800c`:** attacker 172.17.130.196, 49,738 flows
  (host discovery, service scan, dirb), 92.5% alerted; 3,088 unalerted attack flows inside.
* **Weak explanation, fox `fnd-bc3ae29c8585`:** a 4,129-flow service scan (100% attack) whose robust
  z-scores are all below 1: LOF flagged the feature *combination*. Findings now say so in `uncertainty`
  (6 of 815 test findings).
* **False negatives:** `online_cracking` (2,210 test flows) is almost never in a finding (48) and mostly not
  alerted (398); `vpn_connect` and single-command steps (`check_*`, `read_*`) are too small to change a
  15-minute window. *Hypothesis:* brute-force logins look like ordinary short TCP sessions in NetFlow.

### Specific questions from the brief

* **mDNS false positives.** mDNS / local discovery dominates the *insufficient-evidence* singletons
  (mDNS is the second most common benign label there, present in 175 of 631) but not the findings an
  analyst would open: at flow level mDNS is ≤ 7.8% of any model's false positives (baselines doc §4.6).
  The "71% mDNS" figure was not reproduced.
* **DNS exfiltration missed by Isolation Forest.** Confirmed in kind: the existing benign-trained IF
  catches 29% of exfiltration flows, the contaminated log-feature IF 0%, flow LOF 14%. The Detection
  Agent already alerts 99.6% (93,241 / 93,597) thanks to the DNS-size rule and the RF. Window findings
  contain 68.8% of exfiltration flows (harrison only 3%: its exfiltration is spread thinly enough that
  the windows look normal). *Hypothesis:* without DNS query names, low-and-slow tunnelling is only
  visible through cumulative size per host, which a 15-minute window does not accumulate.
* **Wardbeck generalisation.** Wardbeck is the hardest network for every model (RF 0.556, rules 0.458,
  flow LOF 0.257); it has the lowest attack share (5.2%) and the most RF false positives (29,388). The
  window LOF is the one model that does better there (window F1 0.654, per-flow 0.921) because
  wardbeck's attacks come from two hosts with very large scan windows. Finding precision is still 1.8%.
* **Host-window false positives.** 773 of 815 findings are benign-only; 82% of them are
  single-window, < 20-flow singletons (now `insufficient_evidence`, confidence low). Sustained findings
  are ~8x more precise than single-window ones (18.5% vs 2.2%).
* **Overlap with scan rules.** Only 7 findings contain `R-MANY-PORTS-5MIN` alerts, but they are the
  largest ones (the attackers' scan runs), so most supporting flows overlap scan detections. The
  remaining rules overlap mostly through `R-DNS-LARGE-QUERY` on benign DNS.

## 6. Temporal correlation: behaviour before alerts

For the 24 attack-source hosts on the test networks that have both an alert and a finding, the first
finding window starts a median of **14 minutes after** the first alert (range: from 4.9 days after to
4.2 days before). Only 7 hosts have a finding more than a minute before their first alert, and for 4 of
them the gap is more than a day, which is not plausibly a precursor. **No evidence that behavioural findings anticipate
alerts.** (Measured on `lead_time.csv`; no causal claim either way.)

## 7. Graph view

Over the whole capture, attack source hosts are the top-ranked hosts by destination fan-out or port
diversity: the main scanner is rank 1–2 of 50–68 hosts on every network (`graph_hosts.csv`). This is
real but not new: the many-ports rule and the RF already flag exactly these hosts. The exceptions are
the gateways (`*.254`, rank 30–45), which carry exfiltration-labelled flows but have 1–2 destinations.
The past-only "new destination" features added nothing measurable to ranking (baselines doc §6). A GNN
is not justified on 40–68 nodes per network without edge or subgraph labels.

## 8. Conclusions

1. Grouping works as a **reduction and context** tool: 2,150 anomalous windows / 201,575 flow signals
   become 815 findings, 146 of them sustained; findings keep every flow and alert reference.
2. On AIT the label-free layer **does not discover attacks the detectors miss**. Its measurable additions
   are 3,809 unalerted attack flows shown inside alert-dominated findings (15.6% of all missed attack
   flows) and the time extent of attacker activity.
3. The novelty categories behave as designed on evidence relationships, but `unexplained_suspicious`
   had 0% precision here. The dashboard therefore labels findings "not an alert" and lists the
   uncertainty; nothing is escalated from a finding.
4. Sustained findings are the only subset worth showing by default (18.5% precision vs 2.2%).
   `unusual_likely_benign` never fired with the pre-set 25% peer rule (deviations are host-specific);
   *Hypothesis:* a lower peer share would move many singletons there, but changing it now would be tuning
   on test results.

## 9. What would change these conclusions

* An environment with attacks the rules were not designed for (AIT's attacks are scripted and repeat
  across networks, which suits the supervised RF).
* DNS query logs or endpoint/authentication telemetry, which would let findings separate the benign
  bursts (resolver retries, file-share jobs) that make up all current `unexplained_suspicious` findings.
* A second validation network to set the findings threshold and category cut-offs.

## 10. Not covered by this evaluation

* **Incident links on real data** (covered in Phase 3, see §11). Findings were built from the Detection Agent's decisions, not from
  a full four-agent live run, so `incident_refs` is empty in `findings_<network>.json`. The workflow
  and the `/investigation` endpoint were tested on the fixture incidents and synthetic findings
  (`tests/test_behavioral_findings.py`), and the dashboard pages were checked by hand against the demo
  database with the fox findings file.
* **Analyst time.** "Flows to review" counts flows, not minutes; no user study was done.

## 11. Phase 3 update (the Phase 2 numbers above are unchanged; two readings are corrected)

Details: `docs/evaluation/phase3_evaluation.md`. All Phase 2 outputs above were reproduced byte-for-byte.

* **§6 "14 minutes after" is a measurement artefact, not a delay.** It is the median of (first alert of
  any kind) − (first finding of any kind) per host, a distribution from −117 h to +102 h whose two events
  are usually unrelated. Measured from each attack host's onset (Phase 3 §6), alerts are immediate and a
  finding is available when its window closes: median 11.2 min for 15-minute windows (≈ 0.75 × window
  length; 3.8 min at 5 min, 27.8 min at 30 min). The conclusion "no evidence that findings anticipate
  alerts" stands.
* **"27 of 28 attack hosts"** counts attack hosts with any finding. Attack hosts whose attack flows are
  inside a finding: 12 of 28.
* **§10 "incident links on real data" is now covered**: findings were linked to real four-agent runs on
  all five test networks (48 findings carry incident refs), every reference resolves, and alert ↔ finding
  links were evaluated against labels (strong links 96–99.7% consistent).
