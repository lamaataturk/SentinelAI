# Agent intelligence upgrade (13 Dec 2026)

Branch `reem/phase4-integration`. Scope: make the agents reason from context and evidence instead of adding rules, and measure each change against the baseline under the project's existing protocol (network split, decisions written before the test networks are read). Nothing published was overwritten. The default alert policy and the severity policy are unchanged. Every new behaviour is opt-in or advisory.

Evidence files: `docs/research/agent_intelligence_evidence/`. To reproduce, run the commands in §9.

## 1. Inputs used

**Course labs (what was taken from them):**

| Lab | Concept | Used here |
|---|---|---|
| 5.1 Basic RAG | answers cite their sources | Every new statement (alert context factors, triage reasons) carries `evidence_refs`; the report tags each line |
| 5.2 Graph RAG | entity graph, multi-hop retrieval, evaluation against gold | Host-over-time context (a host's own recent neighbourhood of flows) instead of a full knowledge graph; evaluated against labels only after the fact |
| 7 Multi-agent | typed messages, shared board vs direct messages, verify claims in code | The shared-memory blackboard and typed contract are kept; new optional typed blocks (`Alert.context`, `Assessment.triage`) are validated in code |
| 8 Securing agents | least privilege decided in code, structured output, human approval, hash-chained audit log, fail closed | New: code-enforced action allow-list in the Response Agent, hash-chained message log with a verifier; extended: contract validation of the new blocks; kept: `requires_human_approval` on all advice |

**Not used, and why:**

* **LLMs.** No task here has a measurable benefit that outweighs the risk of unverifiable text. Reports must stay evidence-checkable, and there is no labelled text task to evaluate one on (`llm_assistant_proposal.md` still applies).
* **Contract Net / planner.** There is one agent per role, so there are no competing bidders. It would add nondeterminism and no capability.
* **GNN / knowledge graph.** There are 40-65 hosts per network, no edge or subgraph labels, and host identities do not transfer between networks. Joining incidents by shared host was already measured at 4-5% precision (`investigation_agent_evaluation.md` §12.3).

## 2. Intelligence assessment (before)

| Agent | Component | Kind |
|---|---|---|
| Detection | Random Forest, 11 flow/window features | supervised ML (per flow, no context) |
| Detection | 3 threshold rules; alert policy = RF **OR** rules | rules |
| Investigation | burst merge, routine baseline, shared-entity linking, order and long-gap checks | rules + a statistical heuristic |
| Investigation | ATT&CK / Kill Chain mapper | knowledge rules |
| Investigation | behavioural findings (window LOF / IF), workflow statements | unsupervised ML offline; deterministic templates |
| Response | O-4 severity table, advice catalogue | policy rules |
| Reporting | template + evidence validation | deterministic |
| Orchestration | blackboard routing, retries | deterministic |

**Largest measured weaknesses** (published numbers, test networks):

1. The OR policy costs precision. F1 falls from 0.854 (RF alone) to 0.698. The rules add 184,165 rule-only false positives, and those false positives become the 121 benign-only incidents.
2. Flow-level models cannot see the attacker's earlier behaviour. The encrypted intrusion steps look like ordinary HTTPS: RF recall is 0.35 on dirb scans and 0.03 on online cracking.
3. Every incident is Low. This is correct under the policy, but it leaves the analyst with no ranked queue.

## 3. Detection: contextual second stage (`sentinelai/detection/context.py`)

**Approach: stacked generalisation.** A calibrated gradient-boosting model (monotone in the RF score) sees what stage one says: the RF score and the three rule decisions. It also sees past-only context of the same source host:

* how many of the host's flows in the previous 15 and 60 minutes the RF already found suspicious, and their mean score;
* in how many separate 5-minute windows of the last hour this happened (persistence vs a one-off);
* the flow's DNS size relative to the host's own previous hour, and relative to the network's other hosts in the previous 15 minutes.

Labels are refused. IP addresses are only used as grouping keys, never as inputs.

**Protocol, fixed before the validation network was scored:**

* Stage-one scores on the training networks are **cross-fitted**: an RF trained on russellmitchell scores shaw, and the reverse. The second stage therefore learns from out-of-sample scores.
* Calibration (isotonic) and the threshold are chosen on santos only, using the same max-F1 rule as the RF.
* The primary configuration (`full`) and the adoption rule were written to `decision.json` before the test networks were read: test F1 above Hybrid OR, and recall at least RF-only recall − 0.01.

**Reproduction check.** The deployed RF recipe retrained here gives TP 337,422 (identical to the published value) and FP 86,673 (published 86,639; sklearn version difference). Test F1 is 0.8543 vs 0.8544.

**Test networks, flow level (read once):**

| Approach | Precision | Recall | F1 | FPR | False positives |
|---|---:|---:|---:|---:|---:|
| RF only | 0.796 | 0.922 | **0.854** | 0.044 | 86,673 |
| Hybrid OR (**deployed alert policy**) | 0.558 | 0.934 | 0.698 | 0.137 | 270,838 |
| Hybrid AND | 0.834 | 0.777 | 0.805 | 0.029 | 56,510 |
| **Contextual (primary, pre-registered)** | 0.617 | **0.953** | 0.749 | 0.109 | 216,506 |
| ablation: stage one only, calibrated | 0.638 | 0.992 | 0.776 | 0.104 | 206,250 |
| ablation: + host context, no DNS context | 0.801 | 0.753 | 0.776 | 0.035 | 68,550 |

* **Verdict under the pre-registered rule: adopted as an opt-in policy.** Against the deployed OR policy it is better on all four measures. It is **not** better than RF alone on F1; it trades F1 for recall.
* The ablations are reported, not selected. The stage-one-only row scores higher on test, but choosing it now would be test-set selection.

**Where the gain comes from (recall per attack step, test):**

| Step | Flows | RF only | Hybrid OR | Contextual |
|---|---:|---:|---:|---:|
| dirb_scan | 38,401 | 0.348 | 0.440 | **0.974** |
| wpscan | 729 | 0.447 | 0.647 | **0.797** |
| online_cracking | 2,210 | 0.028 | 0.180 | **0.475** |
| upload_rce_shell | 21 | 0.286 | 0.857 | **1.000** |
| check_wp_config / list_web_dir | 11 / 15 | 0.36 / 0.27 | 0.73 / 0.53 | **1.00 / 1.00** |
| data exfiltration | 93,597 | 0.995 | **0.996** | 0.845 |
| vpn_connect | 16 | 0.000 | **0.625** | 0.250 |

Host context recovers the encrypted intrusion and post-exploitation steps that flow-level models miss. It does this because the same host was already scanning. The cost is DNS exfiltration recall, mostly on harrison, whose exfiltration sits below every size threshold (`FINAL_LIMITATIONS_AND_FUTURE_WORK.md` §2.3).

**Per network.** F1 improves on fox (0.746 → 0.920), wardbeck (0.420 → 0.694), wheeler (0.752 → 0.872) and wilson (0.546 → 0.576). It drops on harrison (0.849 → 0.676): FPR there rises from 0.068 to 0.193 and recall falls from 0.908 to 0.843.

**Stability.** On santos the primary configuration is unstable across seeds (F1 0.42-0.50; threshold 0.25-0.40). Santos is a single, hard validation network: even the RF reaches only 0.645 there. Treat the test numbers as one draw.

## 4. End to end: both policies through the real four agents (test networks)

`scripts/compare_alert_policies_end_to_end.py` runs Detection → Orchestrator → Investigation → Response into new databases. Labels are joined afterwards. Under the OR policy, fox reproduces the published run exactly (107,778 alerts, 35 incidents).

| Totals, 5 test networks | OR (deployed) | Contextual |
|---|---:|---:|
| alerts | 612,476 | 565,302 |
| benign alerts | 270,838 | 216,506 |
| **benign alerts inside open incidents** (analyst load) | 240,988 | **107,398** (−55%) |
| **attack steps alerted / in an incident** (of 110) | 96 / 94 | **107 / 104** |
| open incidents | 133 | 292 |
| benign-only incidents | 121 | 279 |
| attack-majority / mixed incidents | 6 / 6 | 7 / 6 |

* **Comparison with the earlier option.** The team's port-53 DNS-rule variant (V1, `phase4_decisions.md` §3) cut benign alerts inside incidents to 115,623 but lost 4,115 attack alerts. The contextual policy cuts them further and adds attack-step coverage: wheeler 8 → 15 steps, harrison 14 → 17.
* **Fragmentation.** The policy more than doubles the number of incidents. The removed alerts had bridged benign activity into a few large incidents; without them, the remaining activity splits. V1 showed the same effect (121 → 148). Fewer alerts to read, but more incident objects to dismiss. §5 measures how well triage handles that.
* **Integrity.** 0 contract errors on all 10 runs. `verify_four_agent_integration.py` passes 20/20 on the wardbeck contextual run, including restart idempotency.

## 5. Investigation: evidence-weighted incident triage (`sentinelai/investigation/triage.py`)

**Why not a learned incident classifier.** AIT yields ~150 incidents in total, with 12-13 containing attack. That is far too few to train and test an incident-level model.

**Approach.**

* Each alert gets a calibrated attack probability:
  * the context score when the contextual policy produced it;
  * otherwise an isotonic curve over the RF score, with and without a rule hit. The curves are fitted on the three non-test networks with out-of-sample scores (`configs/incident_triage.json`, JSON knots, no pickle).
  * Pooling three networks instead of santos alone was decided before any test incident was scored: santos had only 28 attack alerts without a rule hit.
* The incident's expected attack share is the mean of those probabilities. Its 90% interval comes from a cluster bootstrap over (host, 15-minute) groups, because alerts in a burst are not independent evidence.
* Assessment and priority (cut-offs fixed in advance, mirroring the evaluation's 90% / 10% definitions):
  * **P1** `likely_attack`: estimate ≥ 0.5;
  * **P3** `likely_benign_noise`: interval upper bound < 0.10;
  * **P2** otherwise.
* IDS-only incidents are reported as `not_estimated`, never guessed.

**Test incidents** (positive = more than 10% attack alerts):

| | OR runs (133 incidents, 12 positive) | Contextual runs (292, 13 positive) |
|---|---:|---:|
| P1 queue: incidents / containing attack | 10 / 9 | 15 / 9 |
| share of all attack alerts that sit in P1 incidents | 72% | 91% |
| ROC-AUC: triage / workflow uncertainty / mean RF score / alert count | 0.917 / 0.950 / **0.992** / 0.852 | 0.896 / 0.891 / **0.948** / 0.873 |
| PR-AUC: triage / workflow uncertainty / mean RF score | 0.886 / 0.783 / **0.942** | **0.669** / 0.328 / 0.306 |
| mean abs. error of the share, alert-weighted | 0.301 | 0.144 |

**Honest reading:**

* The triage puts most attack activity in a short P1 queue: 10-15 incidents hold 72-91% of attack alerts. It gives a calibrated share with an interval and cites its evidence.
* As a **ranker** it does not beat the simple mean RF score on ROC-AUC. It only leads on PR-AUC under the contextual policy.
* `likely_benign_noise` almost never fires. Rule alerts with low RF scores are ~10% attack on the non-test networks but ~2% on the test networks; that base-rate shift is a transfer limit of the calibration.
* It underestimates large mixed incidents. Example: the wardbeck intrusion incident is 72% attack, estimated at 37%.
* It was not re-tuned on these results.

## 6. Response, Reporting and audit

**Response Agent** (`response/response_agent.py`):

* With `ResponseAgent(triage=IncidentTriage())`, each Assessment carries the optional `triage` block and triage-aware advice (P1: review first, confirm with host/IDS evidence; P3: verify the usual behaviour before closing).
* **Severity is computed exactly as before.** A test asserts identical severity and policy rule with and without triage.
* `enforce_action_policy` drops any recommendation that would change systems (block, isolate, delete, disable …) or that lacks human approval. This is Lab 8's "code decides what is allowed".

**Reporting Agent:** §6 gains "Triage priority (model estimate, not a verdict)". Each line is labelled *Observed fact*, *Model estimate* or *Hypothesis (to check)*, cites its evidence, and states that severity is unchanged. Section numbering is unchanged.

**Tamper-evident message log** (`platform/shared_memory.py`):

* Every write appends `chain = SHA-256(previous | message_id | SHA-256(body))` in the same transaction.
* `verify_chain()` (read-only, also `GET /api/audit`) reports edited, deleted, unchained or reordered messages.
* `run_live_pipeline.py` stores the chain head in the run summary as an external anchor.
* Databases written before this change report `no_chain`; they are not flagged and not modified.

**API / dashboard:**

* `/api/incidents` adds `triage_priority`, `triage_assessment` and `expected_attack_share`; timeline events add `context_score`.
* The incident picker orders the queue by priority when a run has triage, and the Assessment view shows a triage card.
* Alert detail shows the context score and its top three factors ("raised/lowered the score by …"), as explanations of the model, not of the attack.

**Contract:** additive and v1.0-compatible.

* `Alert.context` (optional), and a new detector value `context`: raised only by host context, neither RF nor rule.
* `Assessment.triage` (optional).

## 7. What remains rule-based

* The correlation rules (burst, routine, linking, order, long gap), the ATT&CK / Kill Chain mapper, the O-4 severity table and the advice catalogue are unchanged. They encode policy and analyst knowledge, and no labelled data exists to learn them from.
* The rules still run under the contextual policy: they are inputs to the second stage and keep supplying technique evidence (T1595, T1048) to the mapper.

## 7a. Investigation: learned correlation (research only, not adopted)

Correlation Rules 3–5 decide which alert groups are linked into one incident. In this experiment they were replaced by a pairwise model: `sentinelai/investigation/learned_linking.py`, run by `scripts/research_learned_correlation.py`.

**Design**
* The deterministic parts are kept: candidates must share a host or IP and lie within 72 h of each other. Rules 1–2 are unchanged.
* The model scores 26 pair features. Identities are never used as features.
* Training used russellmitchell and shaw (50,887 pairs). The threshold, 0.9, was chosen on santos, where the pair AUC was 0.95. The decision was written to file before the test networks were read.

**Test pair AUC**

| Network | AUC |
|---|---|
| fox | 0.999 |
| harrison | 0.764 |
| wardbeck | 0.997 |
| wheeler | 0.997 |
| wilson | 0.995 |

**Incident quality** (harmonic mean of purity and attack concentration, rules → learned)

| Network | Rules | Learned |
|---|---|---|
| fox | 0.81 | 0.84 |
| harrison | 0.98 | 0.86 |
| wardbeck | 0.75 | 0.82 |
| wheeler | 0.85 | 0.79 |
| wilson | 0.71 | 0.69 |
| **Mean** | **0.82** | **0.80** |

**Totals (rules → learned)**

| Measure | Rules | Learned |
|---|---|---|
| Incidents | 133 | 80 |
| Benign-only incidents | 121 | 63 |
| Incidents containing attack | 12 | 17 |
| Mean purity | 0.85 | 0.82 |

**Verdict:** mixed. The learned linker produces fewer and more attack-concentrated incidents, but purity falls, and two of the five networks get worse. That does not meet the bar for replacing the rules. The rules stay in production. The module and its tests (`tests/test_learned_linking.py`) are kept so the experiment can be reproduced. Evidence: `outputs/research_linking/`.

## 7b. Status of the remaining brief items

| Item | Status | Why |
|---|---|---|
| A. Intelligent correlation | studied, not adopted | §7a: no consistent improvement on the test networks |
| B. Learned ATT&CK mapping with confidence | not built | AIT labels name attack steps, not techniques. A step→technique table would be hand-written, and learning it from two training networks with about 10 steps each is not defensible. CAM-LDS (technique-labelled) is the data that would make it possible; see `severity_and_telemetry.md` §3 |
| C. Severity with uncertainty | built as a separate `risk` block | `severity_and_telemetry.md`; O-4 unchanged |
| D. Context-aware recommendations | built | triage-based advice (§5), plus the risk block's list of missing telemetry; always advisory, human-approved |
| E. Evidence-grounded LLM reporting | built | `rag_assistant.md`: structured output, claim verification, extractive fallback |
| F. Cross-network generalisation | partly | test networks read once; seed instability and calibration shift are reported (§3, §5); leave-one-network-out is not done (§8.3) |
| G. Learning-to-rank triage | evaluated as a ranking | §5: triage PR-AUC 0.67 under contextual, but under OR the mean RF score ranks better (ROC-AUC 0.99 vs 0.92). No separate ranker was trained: 133–292 incidents across 5 networks is too few |

## 8. Limitations and open team decisions

1. **Adopting `--decision-policy contextual` as default is a Detection-owner decision.**
   * In favour: +10 attack steps in incidents, −55% benign alerts inside incidents, higher recall.
   * Against: lower F1 than RF-only, harrison regresses, DNS exfiltration recall 0.996 → 0.845, about twice as many incidents, unstable on the single validation network.
   * Every published number would need republishing.
2. Calibration transfers imperfectly between AIT networks (§5). The triage is advisory and labelled as an estimate everywhere.
3. One validation network. A leave-one-network-out selection over the three non-test networks would make the threshold choice more stable; it is not done here.
4. The hash chain detects changes made by anyone who cannot also rewrite the run summary; a full-file rewrite needs the external head to be detected.
5. The pickled context model is only for files you trained yourself, as with the RF bundle.

## 9. Reproduce

```
python scripts/research_contextual_detection.py --out outputs/research_context            # ~5 min, 2 cores
python scripts/fit_alert_calibration.py                                                   # writes configs/incident_triage.json
python scripts/compare_alert_policies_end_to_end.py --model <your RF bundle> \
    --context-model outputs/research_context/context_model.joblib --out outputs/research_context_e2e
python scripts/evaluate_incident_triage.py --runs outputs/research_context_e2e
python scripts/run_live_pipeline.py --features data/processed/features_wardbeck.csv.gz --model <RF bundle> \
    --decision-policy contextual --context-model outputs/research_context/context_model.joblib --triage \
    --out outputs/research_context_live/wardbeck
```

The scripts refuse a non-empty output folder, so published runs cannot be overwritten. The RF bundle must use threshold 0.40, as the deployed one does; the Detection Agent checks this.

Tests: `tests/test_context_detection.py`, `tests/test_incident_triage.py`, `tests/test_audit_chain.py`, `tests/test_triage_dashboard.py`, `tests/test_learned_linking.py`, `tests/test_risk_assessment.py`, `tests/test_ait_ads_messages.py`. Full suite: 488 passed, 4 skipped.
