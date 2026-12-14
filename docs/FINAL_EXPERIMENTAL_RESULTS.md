# SentinelAI: final experimental results

This page collects the headline numbers in one place. Each row names the document that explains the number and the script that produced it. If a number here disagrees with its source, the source is right and this page is out of date.

**Data.** AIT-LDSv2 NetFlow, eight simulated company networks. Labels come from AIT's attack timeline and are read only by the offline evaluation scripts, never by the agents.

**Split.**

| Role | Networks | Flows |
|---|---|---:|
| train | russellmitchell, shaw | 830,303 |
| validation | santos | 288,537 |
| test, evaluated once | fox, harrison, wardbeck, wheeler, wilson | 2,345,550, of which 365,810 are attack |

## 1. Detection Agent (test networks)

Source: `docs/specs/2_detection_agent.md` (M-6 table), produced by `scripts/run_malak_pipeline.py`. The confusion counts are reproduced exactly by `scripts/evaluate_detection.py` and by the 4 Dec re-run (`docs/evaluation/phase4_decisions.md` §5).

| Approach | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|
| Rules only, thresholds tuned on the non-test networks | 0.545 | 0.789 | 0.645 | 0.122 |
| **Random Forest, no IP inputs (deployed model)** | 0.796 | 0.922 | **0.854** | 0.044 |
| **Hybrid OR, RF + rules (the agent's alert policy)** | 0.558 | 0.934 | 0.698 | 0.137 |
| Hybrid AND | 0.834 | 0.777 | 0.805 | 0.029 |

* **Per network (RF, F1):** fox 0.799, harrison 0.943, wardbeck 0.565, wheeler 0.884, wilson 0.896.
* **The agent alerts on Hybrid OR.** The rules add explainable reasons, but they cost about 184,000 false positives, so F1 drops from 0.854 to 0.698. This is reported as it is.
* **Model comparison** (`docs/evaluation/model_comparison.md`): no other model family beat the forest under a selection rule fixed before running. Calibrated scores rank better (mean PR-AUC on the non-test networks 0.752 vs 0.640), but they were not adopted without a team decision.

## 2. Four-agent runs on real data (six networks)

Sources:
* the four agents: `scripts/run_live_pipeline.py`;
* the integrity checks: `scripts/verify_four_agent_integration.py`;
* the findings: `scripts/build_live_findings.py`.

Runs are in `outputs/phase3/live_<network>/`. Details are in `docs/evaluation/investigation_agent_evaluation.md` §2.

| Network | Alerts | Incidents | Findings | Finding groups (roll-up) | Integrity checks |
|---|---:|---:|---:|---:|---:|
| fox | 107,778 | 35 | 178 | 70 | 20/20 |
| harrison | 114,202 | 15 | 114 | 35 | 20/20 |
| wardbeck | 72,846 | 28 | 114 | 35 | 20/20 |
| wheeler | 177,964 | 23 | 133 | 41 | 20/20 |
| wilson | 139,669 | 32 | 276 | 95 | 20/20 |
| santos (validation) | 53,029 | 23 | 121 | 60 | 20/20 |

* The five test networks give 612,459 alerts. This equals Hybrid OR's TP + FP in the M-6 table.
* A run on another machine (Phase 3) gave 612,164 alerts because the model was retrained there. Explanation: `investigation_agent_evaluation.md` §2.
* Every incident is rated **Low**. That follows the severity policy: flow evidence alone cannot reach Medium or High (`docs/evaluation/severity_audit.md`).

## 3. Investigation Agent

Source: `docs/evaluation/investigation_agent_evaluation.md` (§3-§12), produced by `scripts/evaluate_investigation_agent.py`. Outputs are in `outputs/phase4/investigation_agent_final/`.

**Label-free checks: exact. A failure here would be a defect.**

| Check (six networks) | Result |
|---|---|
| alerts preserved in incidents or as routine | 665,488 of 665,488; 0 lost, 0 duplicated |
| workflow statements with resolvable evidence | 2,131 of 2,131 |
| statements claiming telemetry the platform does not have | 0 |
| incidents that declare their missing telemetry | 156 of 156 |
| reports consistent with their incident | 6 of 6; 0 untagged claim lines |
| findings reached only by weak links shown without their level (after the fix in §12.2) | 0 (before the fix: 54, unnamed) |
| behavioural support claimed from weak links alone (after the fix) | 0 (before the fix: 28 incidents) |

**Label-based proxies.** AIT labels attack steps, not incidents, so these measure consistency, not correctness.

| Measure | Result |
|---|---|
| incident purity, per network (fox, harrison, wardbeck, wheeler, wilson, santos) | 0.85 / 0.97 / 0.73 / 0.87 / 0.83 / 0.75 |
| T1048 hypotheses: share of evidence alerts that are exfiltration | 37.4%; 6 of 141 incidents hold exfiltration |
| T1595 hypotheses: share of evidence alerts that are scans | 99.6%; 8 of 8 incidents |
| benign-only incidents on the test networks | 121 (51,938 alerts); 84% of their alerts come from the DNS size rule on HTTPS flows (§12.5) |
| "high" uncertainty incidents that are benign | 135 of 136 |

## 4. Alert-to-finding links

Source: `scripts/evaluate_evidence_links.py`, six networks (`investigation_agent_evaluation.md` §6).

| Relation / level | Links | Consistent with labels |
|---|---:|---:|
| direct / strong | 317,208 | 99.7% |
| same host / strong | 20,393 | 96.5% |
| same host / moderate | 412 | 77.2% |
| same host / weak | 824 | 17.1% |
| target host / weak | 56,410 | 4.4% |
| rejected candidates | 31,636 | 6.1% |

The levels order the links by reliability as intended. Weak links are leads, not support. Since the fix in §12.2 the workflow says so.

## 5. Behavioural findings

Source: `docs/evaluation/investigation_quality_evaluation.md` and Phase 2/3 research.

* Behavioural findings mostly repeat what the alerts already show. Only 10 of 815 test findings add an attack flow that no alert covered.
* The window LOF reaches F1 0.654 on wilson, and does better there than per-flow models.
* The contaminated-reference LOF ranks DNS exfiltration well because the same attack is in the training networks (santos PR-AUC 0.691 vs 0.130 with a benign-only reference; `phase4_decisions.md` §4). This is recognition of a known pattern, not proof of a learned model of normal behaviour.

## 6. Research measurements (not deployed)

| Question | Result | Source |
|---|---|---|
| sliding vs tumbling windows | time to detect 16.6 → 4.6 min; benign episodes 33 → 64 per day; 3× compute. Kept tumbling | `phase4_decisions.md` §2 |
| DNS size rule on port 53 only (V1) | rules-only F1 on the non-test networks 0.496 → 0.572; benign alerts in incidents 240,986 → 115,623; benign-only incidents 121 → 148. Not deployed; this is the Detection owner's decision | §3 there; `investigation_agent_evaluation.md` §12.5 |
| `dns_rule_match="all"` for T1048 | 0 T1048 hypotheses on all six networks, because `R-DNS-VOLUME-HIGH` never fires | `investigation_agent_evaluation.md` §12.4 |
| join exfiltration and intrusion incidents by shared host | 1 relevant pair among 18-28 candidates per intrusion incident. Not added | §12.3 there |
| contextual second-stage alert policy (13 Dec, opt-in) | test F1 0.749 vs Hybrid OR 0.698 (RF-only 0.854); recall 0.953; benign alerts inside incidents 240,988 → 107,398; attack steps in incidents 94 → 104; incidents 133 → 292. Not the default; Detection owner's decision | `docs/research/agent_intelligence_upgrade.md` §3-§4 |
| incident triage (advisory) | P1 queue of 10-15 incidents holds 72-91% of attack alerts; ranks no better than mean RF score (ROC-AUC 0.917 vs 0.992 on the OR runs) | same, §5 |
| learned correlation (pairwise linker, 13 Dec) | incidents 133 → 80, incidents with attack 12 → 17, but mean purity 0.85 → 0.82 and mean incident objective 0.82 → 0.80; 2 of 5 networks worse. Not adopted | `agent_intelligence_upgrade.md` §7a |
| second sensor: AIT-ADS IDS alerts + NetFlow (13 Dec, separate databases) | 0 contract errors on 2.6M IDS alerts; severity still Low everywhere (no reviewed evidence); the new risk block marks 10 incidents high-confidence suspicious, 7 containing attack (precision 0.70, 95% CI 0.40-0.89; recall 0.41, 0.22-0.64), including the main intrusion of all 5 test networks. NetFlow only: 0 | `docs/research/severity_and_telemetry.md` |

## 7. Reproducibility

* `scripts/reproduce_final_validation.py` reruns the chain into a new folder. It refuses the published folders and any folder that is not empty.
* The full re-run on 4 Dec reproduced:
  * the M-6 confusion counts;
  * all alert, incident and finding counts above;
  * 20/20 integrity checks on every network.

  Database files are not byte-identical between runs: message timestamps and report-request IDs are new each run. Alert and incident IDs are deterministic. The isolated reproduction of the final validation is recorded in `FINAL_VALIDATION_CHECKLIST.md`.
