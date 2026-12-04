# Presentation updates (slide by slide)

**Applied on 2 Dec 2026** to a copy of the deck, `SentinelAI_Final_Presentation.pptx` (slides 4, 11, 13, 14, 17, 18, 19 and their speaker notes; the original file is unchanged). The deck is kept outside the repository with the other proposal files; the table below records what was changed and why.

Checked on 2 Dec 2026 against the newest SentinelAI deck available, `SentinelAI_Proposal_3 (1) (1).pptx` (19 slides, 23 Nov 2026; it is the proposal deck, no later "final" deck was found). The file was not edited. Slide numbers are the deck's file order (the number printed on each slide is one lower). Every number below comes from the repository's runs; sources are given so each can be checked.

| Slide | Says now | Status | Change to |
|---|---|---|---|
| 4 Detection scope | "Finding unusual behaviour without labels … (e.g. Isolation Forest)" | Not implemented | Remove the row, or mark it "not done". |
| 7 Architecture | Train once, then four agents over shared memory | Matches the code | No change. |
| 8 Dataset strategy | "about 274 MB", 8 networks, train on some/test on others | Matches (8 archives verified against official MD5s) | Optional: add "Split: train russellmitchell + shaw (830,303 flows), validation santos (288,537), test fox, harrison, wardbeck, wheeler, wilson (2,345,550)". |
| 9 AIT datasets | "IP addresses differ per network, so they are not used as features" | Correct (decision kept, `USE_IP_AS_MODEL_INPUT = False`) | No change. |
| 10 Feature engineering | "IP addresses and times are not used as features"; feature list | Correct: the model reads 11 features (6 flow + 5 window); no IP, time, network or label column (`outputs/evaluation/leakage_audit.json`) | No change. |
| 11 Dataset limitations | "Remove IP addresses and timestamps from the features"; train/tune/test on different networks | Correct | Add one row: "10 santos flows end before they start → left out and listed (`invalid_time_santos.csv`)". |
| 12 Four agents | Agent goals, policies | Matches | No change. |
| 13 AIT and the agents | Investigation tested on AIT alerts | Matches; it now also runs live on Detection Agent alerts | Optional: "and live on Detection Agent alerts (93% of alerted attack flows over the five test networks reach an incident, 99.8–100% on four of them; harrison 75%, its exfiltration is below the size rule)". |
| 14 Example scenario | "Linked alerts across several stages, ending in possible data theft = **High** severity" | **Contradicts the agreed policy** | "With IDS or detector evidence alone the incident is **Medium** (scenario 1) or **Low** (real fox run): High needs strongly supported Actions on Objectives. After an analyst confirms the exploit and the DNS exfiltration, the same policy rates the new incident version **High**." (`docs/specs/4_response_agent.md`) |
| 15 ATT&CK and Kill Chain | Strong / weak / unknown | Matches | No change. |
| 16 Tools and plan | Phases 1–6 | Matches | Optional: mark phases done. |
| 17 How we will test it | Comparison table "to be measured" | **Outdated** | Replace with the table below and one confusion matrix. |
| 18 Risks | "keep trees small" | **Contradicts**: the deployed forest has `max_depth=None` (leaves of ≥ 3 flows, 50 trees); depth 16 was not better on validation | "Split by network; tune on validation only; test once; leave-one-network-out check". |
| 19 Conclusion | "No accuracy or F1 results yet" | **Outdated** | "RF (no IP) F1 0.854 on five unseen networks; tuned rules 0.645; hybrid OR 0.698, hybrid AND 0.805. Combining did not help F1, and we say so." |

## Slide 17: table to use
Test set: 5 unseen networks, 2,345,550 flows, 365,810 attacks. Source: `docs/specs/2_detection_agent.md` (`outputs/m6_three_way_comparison.csv`).

| Metric | Rules-only (tuned) | RF-only (no IP, deployed) | Hybrid OR | Hybrid AND | RF with IP (comparison) |
|---|---:|---:|---:|---:|---:|
| Precision | 0.545 | 0.796 | 0.558 | 0.834 | 0.890 |
| Recall | 0.789 | 0.922 | 0.934 | 0.777 | 0.836 |
| F1 | 0.645 | 0.854 | 0.698 | 0.805 | 0.862 |
| False-positive rate | 0.122 | 0.044 | 0.137 | 0.029 | 0.019 |

Confusion matrix, RF-only (no IP): TP 337,422 · FP 86,639 · FN 28,388 · TN 1,893,101. Rules with the original thresholds: F1 0.437 (FPR 0.451).

Points to say with it (all measured):
* Tuning the rules on the non-test networks (never the test networks) raised their F1 from 0.44 to 0.645. Rules = 10+ ports, 1000+ DNS flows or 450+ bytes average DNS size per 5 minutes.
* The hybrid did not beat the Random Forest on F1: OR adds about 184,000 rule false positives; AND cuts false positives but loses recall.
* 99.5% of the RF false positives are flows labelled "benign DNS" that look like the DNS exfiltration and mostly go to the exfiltrating host (likely other legs of the same tunnel; interpretation, metrics unchanged).
* Weak spots: password cracking (recall 0.03), dirb (0.35), wpscan (0.45).
* IP inputs: F1 about equal on unseen networks (0.862 vs 0.854); with IP, higher precision but only 73% of the exfiltration found (99.5% without). A leave-one-network-out check on the non-test networks was inconclusive, so IPs stay context only.

## Agent results to show (slides 13–14 or a new slide)
* All 5 test networks ran through all four agents with 0 errors; every alert accounted for on each (`docs/integration_checklist.md`). Fox: 107,778 alerts, 35 incidents, every alert in exactly one incident or filtered as routine, 0 contract errors, evidence validation passed with every flow reference checked. Main incident: 52,935 alerts on 18 Jan (the attack day), weak T1595 (scanning) and weak T1048 (exfiltration over DNS), rated Low (`SEV-LIMITED-EVIDENCE`). Source: `docs/integration_checklist.md`.
* Scenario 1: Medium on IDS evidence, High (version 2) after reviewed evidence. Scenario 2: every incident Low.

## Final check against the implementation (4 Dec 2026)

Checked `SentinelAI_Final_Presentation.pptx` (19 slides, 2 Dec) text against the code and the reproduced results. The deck file was not edited. Detection numbers on slides 13, 17 and 19 match the M-6 table, which was re-run on 4 Dec with identical confusion counts.

| Slide | Says now | Status | Change to |
|---|---|---|---|
| 1 Title | "COURSE PROJECT PROPOSAL" | Outdated | "COURSE PROJECT · FINAL PRESENTATION" |
| 4 Detection scope | "Finding unusual behaviour without labels … Not done (future work)" | **Contradicts the implementation** | "Label-free behaviour baselines (LOF on host windows): implemented as *findings* for the analyst, not as alerts; they add little detection (1.2% of findings hold an unalerted attack flow)" |
| 7 Architecture | Train once, four agents, shared state | Matches | Optionally add the findings layer beside the Investigation Agent (`docs/architecture.md`) |
| 10-11 Features, limitations | IPs and timestamps are not features | Correct, decision unchanged | No change |
| 12 Four agents | Goals, rules, actions | Matches | No change |
| 13 AIT and the agents | 93% of alerted attack flows reach an incident | Matches (Phase 3 re-run) | No change |
| 14 Example scenario | Detector/IDS evidence alone gives Medium or Low | Matches the policy | No change |
| 16 Tools | Python, scikit-learn, SQLite, FastAPI, Streamlit, pytest | Matches | No change |
| 17 Testing | M-6 table and confusion matrices | Matches exactly | No change |
| 19 Conclusion | Measured results | Matches | Optionally add: "Behavioural findings explain alerts; they did not find new attacks" |

### Content for the new material (one slide each, if time allows)

**A. Behavioural intelligence (after slide 13).** Label-free models were fitted on the training networks without labels: robust z, quantile tails, Isolation Forest, and LOF per service group and per 15-minute host window. Output: 815 findings on the test networks, each sorted into one of five categories (explained by alerts, overlaps alerts, unexplained suspicious, unusual but likely benign, insufficient evidence). Negative result, said plainly: only 10 findings (1.2%) contain an attack flow that the detector missed, and none of the 125 unexplained findings holds an attack. LOF's strong ranking of DNS exfiltration comes from the same attack being in the training networks. A benign-only reference falls from PR-AUC 0.691 to 0.130 on santos. Source: `docs/evaluation/investigation_quality_evaluation.md`, `docs/evaluation/phase4_decisions.md` §4.

**B. Evidence correlation.** Findings are linked to alerts with a relation, a strength and reasons. Strong direct links agree with the labels 99.7% of the time, strong same-host links 96.2%, and weak target-host links 5.3%. Weak links are shown as weak and never raise severity. Source: `docs/evaluation/phase3_evaluation.md` §3.

**C. Real-data integration.** Five test networks plus santos, all four agents, 0 contract errors, 20/20 integrity checks per run (IDs, scores, references, restart, agent failure, missing evidence, read-only). Fox: 351,908 flows → 107,778 alerts → 35 incidents, all Low. Source: `docs/evaluation/investigation_agent_evaluation.md` §2 (re-run 4 Dec).

**D. Investigation example.** `inc-fox-77b7075fdda3`: about 52,900 alerts on 4 hosts. The incident has:
* repeated pattern: 172.17.130.196 port scanning on 443 in 3 periods;
* weak T1595 + T1048;
* 6 linked findings;
* uncertainty medium (two independent sources agree).

Severity is Low under the agreed policy (no stage, no strong finding). Say why: flows do not show DNS query contents or what ran on the host.

**E. Phase 4 decisions.** Every decision was made on non-test data only:
* roll-up of repeated findings (view only, no finding hidden);
* tumbling windows kept (sliding is faster, 16.6 → 4.6 min, but doubles benign episodes);
* `R-DNS-LARGE-QUERY` scope fix proposed to Malak (rules F1 0.496 → 0.572 on non-test networks, not deployed);
* LOF limitation documented.

**F. Contributions (closing).** The contributions are:
1. A fair, network-level evaluation of RF vs rules vs hybrid, including the negative result.
2. Four agents over traceable shared memory, run end to end on real data.
3. Evidence typed by kind (fact, detection, model observation, deviation, hypothesis, analyst conclusion).
4. A measured, honest account of what flow data cannot show.
