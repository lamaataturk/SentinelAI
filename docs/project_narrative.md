# SentinelAI: project narrative (final, 4 Dec 2026)

This page connects the project's evidence into one account. Every number is taken from the document in the "Source" column, and each of those documents gives the command that reproduces it. Detection performance (sections 4-7) and investigation quality (sections 8-11) are measured differently and are reported separately.

## 1. Problem

A security operations analyst receives far more alerts than can be read one by one, and an alert alone does not say what happened. SentinelAI asks whether four cooperating agents can turn network flow records into incidents an analyst can check: detect suspicious flows, link them into incidents with ATT&CK and Kill Chain hypotheses, assess severity under an explicit policy, and write a report in which every claim points back to its evidence. Labels are never used at runtime, and recommendations are advice only.

## 2. Dataset and preprocessing

AIT Log Data Set v2 NetFlow (Zenodo 13168643): eight simulated company networks, each running the same multi-step attack (scans, web exploitation, cracking, DNS exfiltration). Flows are labelled from AIT's attack timeline (`docs/data/H3_labeling_rule.md`). Each flow gets 11 model features: 6 per flow and 5 from the source host's previous five minutes (distinct destination ports, DNS count, mean DNS bytes, …). IP addresses and timestamps are not model inputs because each AIT network uses its own addresses. Builds are byte-reproducible, and 10 santos flows that end before they start are excluded and listed. Source: `docs/specs/1_data_pipeline.md`, `docs/contracts/feature_contract.md`.

## 3. Network-level experimental design

| Split | Networks | Flows |
|---|---|---:|
| train | russellmitchell, shaw | 830,303 |
| validation | santos | 288,537 |
| test (scored once) | fox, harrison, wardbeck, wheeler, wilson | 2,345,550 (365,810 attack) |

No network is in two splits. Thresholds are chosen on validation, or on the mean over the three non-test networks for the rules. Test networks were scored once, after each decision was made. Model choice is also checked by leaving one non-test network out at a time (`scripts/lono_model_selection.py`). With a single validation network, selection is unstable, and this is reported as a limitation.

## 4. Detection methodology

The Detection Agent alerts when the Random Forest score is ≥ 0.40 **or** one of three rules fires. The Random Forest has 50 trees, uses no IP inputs, and its threshold was chosen on santos. The three rules:

| Rule | Condition |
|---|---|
| `R-MANY-PORTS-5MIN` | ≥ 10 distinct destination ports in 5 minutes |
| `R-DNS-VOLUME-HIGH` | ≥ 1,000 DNS flows in 5 minutes |
| `R-DNS-LARGE-QUERY` | mean DNS size ≥ 450 bytes over the host's last 5 minutes |

Each alert carries its flow reference, its score and the rules that fired. Source: `docs/specs/2_detection_agent.md`.

## 5. Random Forest evaluation

Test results on the five unseen networks (M-6, the deployed model fitted on train + santos):

| | Precision | Recall | F1 | FPR | TP / FP / FN / TN |
|---|---:|---:|---:|---:|---|
| Rules only (tuned) | 0.545 | 0.789 | 0.645 | 0.122 | 288,602 / 240,675 / 77,208 / 1,739,065 |
| **RF only (no IP, deployed)** | 0.796 | 0.922 | **0.854** | 0.044 | 337,422 / 86,639 / 28,388 / 1,893,101 |
| Hybrid OR | 0.558 | 0.934 | 0.698 | 0.137 | |
| Hybrid AND | 0.834 | 0.777 | 0.805 | 0.029 | |
| RF with IP inputs (comparison) | 0.890 | 0.836 | 0.862 | 0.019 | |

Reproduced on 4 Dec 2026 with identical confusion counts. Among the model families, Random Forest was chosen by leave-one-network-out mean F1 (0.731 ± 0.129). Extra Trees, gradient boosting, calibrated RF, logistic regression and Isolation Forest were compared (`docs/evaluation/model_comparison.md`). Calibrated RF has a higher PR-AUC (0.927 vs 0.743) but was not better under the selection rule. Per-network F1 ranges from 0.556 (wardbeck) to 0.955 (harrison). Attack types the model misses: password cracking (recall 0.01-0.03), dirb (0.72 train-only, 0.35 deployed), wpscan (0.42-0.45). About 99.5% of RF false positives are flows labelled "benign DNS" that resemble the exfiltration. Combining RF and rules did not improve F1, and the project says so.

## 6. Rule-based detection

Tuning the rule thresholds on the non-test networks raised rules-only F1 from 0.437 to 0.645. The Phase 4 audit found that `R-DNS-LARGE-QUERY` describes the host rather than the flow being scored. Every flow a host sends within five minutes of large DNS inherits the value, so the rule fired 104,591 times on HTTPS flows in the test networks. Counting it only on port-53 flows would raise non-test rules-only F1 from 0.496 to 0.572 (mean over networks). That change is proposed to the Detection owner, not deployed, because it changes every published number. Encrypted DNS (DoH) is invisible to these features. Source: `docs/evaluation/phase4_decisions.md` §3.

## 7. Behavioural anomaly detection

Label-free baselines were fitted on the training networks without labels: robust z-scores, quantile tails, robust covariance, Isolation Forest, and LOF per service group (flow level and 15-minute host windows). They are **not** used to raise alerts. They produce *findings*: model observations that an analyst can compare with the alerts. Results:

* Flow LOF ranks attacks well on validation (PR-AUC 0.691). The Phase 4 controlled experiments show this comes mostly from the same exfiltration cluster being present in the training networks. A benign-only reference reaches only 0.130 on santos (0.629 mean over leave-one-network-out rotations). This is recognition of a known attack pattern, not evidence of a learned model of normal DNS (`phase4_decisions.md` §4).
* Window LOF on 15-minute host windows has window F1 0.31-0.53 depending on the evaluation. On test it produced 815 findings from 2,150 anomalous windows.
* **LOF does not improve attack detection.** Only 10 of 815 test findings (1.2%) contain an attack flow the detector had not already alerted. Of the 125 findings not explained by any alert, none holds an attack flow. Source: `docs/evaluation/investigation_quality_evaluation.md`.
* Sliding windows (15 minutes, every 5) would make findings available sooner (test median 16.6 → 4.6 min) but would double benign episodes. The default stays tumbling (`phase4_decisions.md` §2).

## 8. Evidence correlation

Each finding is linked to alerts by `direct` (same flows), `same_host_time` or `target_host_time` relations, each with a strength and the reasons for it. Links through hub hosts (DNS servers, gateways) are rejected. Agreement with labels, pooled over the five test networks:

| Link | Links | Consistent with labels |
|---|---:|---:|
| direct, strong | 297,065 | 99.7% |
| same host and time, strong | 18,836 | 96.2% |
| target host and time, weak | 45,863 | 5.3% |

Weak links are shown as weak and never raise severity. Source: `docs/evaluation/phase3_evaluation.md` §3.

## 9. Multi-agent investigation

The four agents communicate only through append-only SQLite shared memory, routed by the Orchestrator (`docs/architecture.md`). On all five test networks and santos, the chain ran with 0 contract errors, and 20 of 20 integrity checks passed per run: IDs, scores, references, idempotent restart, recovery from agent failure, missing evidence, read-only serving. Fox: 107,778 alerts → 35 incidents (re-run 4 Dec, identical to the 2 Dec published run; Phase 3 had 107,775 / 36 from a bundle trained on another machine). Over the test networks, 93.2% of alerted attack flows reach an incident (99.8-100% on four networks; harrison's exfiltration falls under the size rule). The investigation workflow produces a ten-step record per incident. Each statement is labelled Observed fact, Verified detection, Model observation, Statistical deviation, Hypothesis or Analyst conclusion, with conflicts, missing evidence and an uncertainty level. Source: `docs/evaluation/phase3_evaluation.md` §2, §7; `docs/evaluation/investigation_agent_evaluation.md`.

## 10. Severity assessment

The Response Agent applies the agreed O-4 policy. Recomputing all 133 real incidents from the policy table gives 0 discrepancies. Every real incident is **Low**: flow alerts produce only weak technique evidence (T1048, T1595) and no Kill Chain stage. Medium needs one strong finding or two linked stages, and High needs three stages including Actions on Objectives. Scenario 1 shows that the policy can go higher: Medium on IDS evidence, High after reviewed evidence. Source: `docs/evaluation/severity_audit.md`, `docs/specs/4_response_agent.md`.

## 11. Investigation quality

Investigation quality is separate from detection. It asks whether an analyst gets correct, traceable and non-redundant context. Measured on the test networks:

* References: 100% of findings have complete evidence, and every alert, incident and flow reference resolves.
* Attribution: 100% host and time consistency; no flow appears in two findings.
* Precision of findings (≥ 1 attack flow): 0.7-17.3% per network (sustained findings 3.6-40%).
* Redundancy: 63-75% of findings repeat the same host and main deviation. The Phase 4 roll-up groups these without hiding any finding (`phase4_decisions.md` §1, §6).
* Timing: alerts arrive with the flow (median 0.0 min). A 15-minute finding arrives when its window closes (about 11 min after attack onset).

Source: `docs/evaluation/phase3_evaluation.md` §5-6.

## 12. Performance

Measured on the fox run (`outputs/final_live/accounting.json`):

| Stage | Time |
|---|---:|
| detection | 10.1 s |
| orchestration | 16.8 s |
| reporting | 17.9 s |
| reference checks | 5.5 s |

Peak reporting memory is 390 MB. The largest report is 18 KB, plus a complete evidence CSV; before grouping it was 35 MB. RF scoring costs 0.07 s per 100k flows. Window LOF scoring takes 4-6 s per test network; sliding windows would triple this.

## 13. Limitations

* AIT is simulated, and every network runs the same attack. Results are not real-world accuracy, and the LOF results partly reflect that repetition.
* There is one validation network. The RF threshold does not transfer across networks (leave-one-network-out best 0.02-0.06 vs 0.40).
* Flow records hold no DNS query names, payloads or host activity. Exfiltration and ATT&CK techniques are hypotheses from sizes, counts and ports.
* All real incidents are Low under the policy. A higher rating needs evidence that flows cannot give.
* Harrison's exfiltration (397 bytes on average) is below the size rule. The size rule also fires on non-DNS flows (see section 6).
* Behavioural findings add little detection value and are often redundant.
* There are two parallel research code paths for host behaviour (`investigation/behavior.py` deployed; `investigation/behaviour.py` and `investigation/anomaly.py` research). They are documented, not merged.

## 14. Future research

* Restrict `R-DNS-LARGE-QUERY` to DNS flows and add a separate host-level DNS rule (measured gain on non-test networks; needs the Detection owner's decision).
* Add DNS resolver logs or a DoH resolver list to see query names and encrypted DNS.
* Validate on a second dataset with different attacks, to test whether the label-free baselines generalise beyond the AIT scenario.
* Calibrate the RF threshold per deployment, using a small labelled sample or score quantiles.
* Add endpoint telemetry (process, authentication) so incidents can reach strongly supported stages without analyst input.
