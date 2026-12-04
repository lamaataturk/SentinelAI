# SentinelAI: final research report

SentinelAI is a multi-agent network-security analysis platform evaluated on real flow data. This report states the research question, what was built, what the evidence supports and what it does not support. It is a summary: every number comes from the document it cites, and the companion pages hold the detail.

| Page | Content |
|---|---|
| `FINAL_SYSTEM_ARCHITECTURE.md` | components and the boundaries between them (diagram in `architecture.md`) |
| `FINAL_EXPERIMENTAL_RESULTS.md` | all headline numbers, each with its source |
| `FINAL_LIMITATIONS_AND_FUTURE_WORK.md` | measured limitations, open team decisions, future work |
| `GRADUATION_DEMO_GUIDE.md` | the demo scenario |
| `FINAL_VALIDATION_CHECKLIST.md` | what was checked for this release and how |
| `project_narrative.md` | the project's story, topic by topic |

## 1. Question

Can a set of cooperating agents turn NetFlow records into incidents that an analyst can check, where every statement:
* cites its evidence;
* says what kind of statement it is (fact, detection, model observation, hypothesis or human conclusion);
* states what the data cannot show?

And how well does this hold on networks never used for training or tuning?

## 2. Method

* **Data.** AIT-LDSv2: eight simulated company networks, each running the same multi-step attack (scans, web compromise, local reconnaissance, DNS exfiltration). Labels come from AIT's attack timeline and are read only by offline evaluation scripts.
* **Split, fixed before modelling.**
  * train: russellmitchell, shaw;
  * validation: santos;
  * test: fox, harrison, wardbeck, wheeler, wilson, evaluated once.
* **Agents.**
  * Detection: Random Forest without IP inputs, plus three tuned rules.
  * Investigation: rule-based correlation and an evidence-labelled investigation workflow.
  * Response: severity policy, advice-only recommendations.
  * Reporting: tagged Markdown reports.
  * The agents exchange messages through a shared SQLite store under an Orchestrator.
* **Behavioural findings.** Robust baselines and window LOF produce findings, which are model observations and never alerts.
* **Evaluation.** Two kinds of check:
  * *exact, label-free* checks: integrity, evidence preservation, every statement's references;
  * *label-based proxies*: purity, technique support, link consistency. Their limits are stated each time (`investigation_agent_evaluation.md` §12.1).

## 3. Findings

1. **Detection generalises to unseen networks.** The Random Forest reaches F1 0.854 on the five test networks (per network 0.565-0.943). Rules alone reach 0.645. The agent's alert policy, RF OR rules, reaches 0.698: the rules add explainable reasons at a measured cost in precision.
2. **The chain loses nothing and invents nothing.**
   * All 665,488 alerts on six networks are preserved.
   * The 20 integrity checks pass on every network.
   * 2,131 of 2,131 workflow statements cite resolvable evidence.
   * There are 0 claims of telemetry the platform does not have.
   * All 156 incidents state their missing telemetry.
3. **Incidents follow the attack, in two parts.** On every network that has an exfiltration incident, the intrusion forms one high-purity incident (fox: 52,935 alerts, 98.3% attack). The DNS exfiltration forms a separate, mixed incident that ends 10.5-55 hours earlier. No rule in the system can justify joining them from flow data (`investigation_agent_evaluation.md` §12.3).
4. **Technique hypotheses are as reliable as their evidence, and are labelled that way.** T1595 (scanning) is backed by 99.6% scan alerts. T1048 (exfiltration) is backed by 37.4% exfiltration alerts, because DNS sizes alone cannot separate tunnels from large benign DNS. Both are always shown as "weak".
5. **Uncertainty is informative.** 135 of the 136 "high" uncertainty incidents are benign, and "medium" covers 8 of the 9 attack-majority incidents.
6. **Benign incidents come from one detection heuristic.**
   * 121 benign-only test incidents; 84% of their alerts are the host-level DNS size rule firing on HTTPS flows.
   * Restricting the rule to DNS flows halves the benign alerts but does not reduce the number of benign incidents (121 → 148).
   * The open research problem is therefore per-host DNS baselining, not correlation (§12.5).
7. **Behavioural models mostly confirm the alerts.** Only 10 of 815 test findings add an attack flow that no alert covered. The LOF's DNS strength reflects the same attack being in the training data (`phase4_decisions.md` §4).

## 4. Corrections made during final validation

| Issue | Fix | Evidence |
|---|---|---|
| 54 findings reached only through weak links (4.4% consistent with labels) were presented without their level, and 28 incidents counted them as behavioural support | the workflow names them as weak leads and never counts them as support | `investigation_agent_evaluation.md` §12.2; regression test |
| a cross-host workflow statement did not cite findings | the statement now cites them | `phase4_decisions.md` §7 |
| two different "confidence" fields were shown with the same label | renamed to "Link confidence" (incident) and "Anomaly confidence" (finding) | `FINAL_SYSTEM_ARCHITECTURE.md` §4 |
| the demo guide's live step wrote into the published run folder, which the pipeline refuses | the live steps now write into `outputs\demo\live_fox` | `demo_guide.md` step 3 |

Detection thresholds, model weights, published detection results and published databases were not changed (`FINAL_VALIDATION_CHECKLIST.md`).

## 5. What the evidence does not support

* That the system confirms DNS exfiltration: flows carry no query contents.
* That the behaviour models learned "normal" and would catch a different exfiltration method.
* That high link confidence means an attack: 19 of the 22 high-link-confidence incidents are benign.
* Anything about analyst time or usefulness: there was no user study.
* Generalisation beyond AIT's single attack scenario.

## 6. Conclusion

On held-out networks the platform:
* produces evidence-traceable incidents;
* separates facts, detections, model observations and hypotheses;
* reports its own uncertainty in a way that matches the labels.

Its main weakness is a detection heuristic (absolute DNS size), not the multi-agent design. The measured way forward is per-host DNS baselines and richer telemetry (`FINAL_LIMITATIONS_AND_FUTURE_WORK.md` §4). Two team decisions remain open, the DNS rule scope (Detection) and the T1048 match mode (Investigation); the evidence for both is documented there.
