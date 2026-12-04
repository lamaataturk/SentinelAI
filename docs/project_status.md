# Project status and tracker reconciliation (updated 4 Dec 2026)

This page is the authoritative status record. The team spreadsheet should be updated from it. A task is marked Done only with evidence in the repository; team decisions are listed separately and are not marked done.

## Completed (with evidence)

| Task | Status | Evidence |
|---|---|---|
| H-5 Feature files | **Done** | All 8 networks build (`scripts/build_features.py --networks all`), match the H-1 attack counts, pass `check_contracts.py`. 10 santos rows that end before they start are left out and listed. Builds are byte-reproducible (`docs/specs/1_data_pipeline.md`). |
| H-6 Split by network | **Done** | `sentinelai/data/split.py`; train 830,303 flows, validation 288,537, test 2,345,550 (checked against the built files); every split has attacks; no network in two splits. |
| H-7 End-to-end tests | **Done** | `tests/test_h7_end_to_end.py` (15), `tests/test_r2_routine_baseline.py` (15), `tests/test_reporting_scale.py` (4); all pass. |
| M-3 Tuning on validation | **Done** | RF tuned on santos (validation); rule thresholds tuned across the three non-test networks (mean F1 per network, DNS size 450; the santos-only result 500 is kept as a comparison row); leave-one-network-out check over the non-test networks (`scripts/lono_model_selection.py`) found no better configuration under a rule fixed in advance. |
| M-4 Test once, repeated runs, saved model | **Done** | Saved bundles reproduce the M-6 confusion counts exactly (`scripts/evaluate_detection.py`). |
| M-6 Comparison (slide 17) | **Done** | `docs/specs/2_detection_agent.md`: comparison table, per-network confusion matrices, recall per attack type, false-positive analysis. Test F1: RF (no IP) 0.854, rules 0.645, hybrid OR 0.698, hybrid AND 0.805. |
| ALL-3 Real data through all agents | **Done, with documented limits** | All 5 test networks through Detection → Investigation → Response → Reporting, 0 errors, every alert accounted for; 93.2% of alerted attack flows reach an incident (`docs/integration_checklist.md`). |
| Scenario 1 / 2 severity | **Done** | Scenario 1: Medium on IDS evidence, High after reviewed evidence, Critical only with confirmed exploitation of a critical asset. Scenario 2: all Low, and shown not to be a stuck path (reviewed sudo abuse raises that incident to Medium). |
| Reporting at scale | **Done** | Grouped report plus complete evidence export for large incidents: fox main incident 18 KB (was 35 MB), 26 s, 390 MB peak in the final run (`docs/specs/5_reporting_agent_and_platform.md`). |
| Rule 2 and attacks from the first second | **Done, one network left as a limitation** | Detector alerts with technique evidence are no longer silenced by the baseline, and the size rule tuned across the non-test networks covers the exfiltration on four of five test networks (99.8–100% of alerted attack flows in incidents). Attack alerts filtered as routine: 64,260 (18.8%) → 23,205 (6.8%), almost all on harrison (exfiltration 397 bytes, under the rule). |

## Decisions taken (2 Dec 2026, Reem; recorded here so the team can review them)
1. **Exfiltration filtered as routine**: fixed at the source. The rule thresholds are tuned across the three non-test networks instead of santos alone (DNS size 450 instead of 500), chosen by mean F1 on non-test data only. Keeping every RF-only alert was rejected: it would also keep thousands of benign alerts. Result above; harrison stays a documented limitation.
2. **T1048 from detector rules** (Omar's mapper, for Omar to review): one DNS rule on a DNS alert gives **weak** T1048 (`dns_rule_match="any"`, the default); the original "both rules" stays available as `"all"`. Support from rules is never strong, adds no stage and does not raise severity. Reason and cost: `docs/frameworks/o3-mapper.md`.
3. **IP inputs**: final, IPs stay out of the model and are used only as context (`docs/contracts/feature_contract.md`). Reopening it would need new validation-only evidence.
4. **Report format** (Lama's agent, for Lama to review): grouped summary above 50 alerts plus a complete evidence CSV is the project format; it keeps L-4 and L-5 (`docs/specs/5_reporting_agent_and_platform.md`).

## Finished on 2 Dec 2026
| Task | Status | Evidence |
|---|---|---|
| Slides | **Done** | `docs/presentation_updates.md` applied to `SentinelAI_Final_Presentation.pptx` (slides 4, 11, 13, 14, 17, 18, 19 and speaker notes). |
| Omar / Lama review material | **Done** | Decisions 2 and 4 verified against O-1/O-3/O-4/O-7 and L-4/L-5 with tests and the final run (`docs/frameworks/o3-mapper.md`, `docs/specs/5_reporting_agent_and_platform.md`). |

## Research Phases 2-4 (3-4 Dec 2026)
| Task | Status | Evidence |
|---|---|---|
| Behavioural baselines and findings (Phase 2) | **Done** | `sentinelai/investigation/behavior.py`, `findings.py`; 815 findings on the test networks; `docs/evaluation/investigation_quality_evaluation.md` |
| Evidence links, investigation workflow, four-agent real-data check (Phase 3) | **Done** | `evidence_links.py`, `workflow.py`, `scripts/verify_four_agent_integration.py`: 20/20 checks on five test networks and santos; `docs/evaluation/phase3_evaluation.md` |
| Local telemetry/anomaly work merged with Phase 2/3 | **Done (local branch, not pushed)** | `reem/phase4-integration`, merge `e613f42`; `docs/evaluation/phase4_decisions.md` §0 |
| Findings roll-up per host and behaviour | **Done** | `/api/findings/rollup`, findings page "Grouped" view, `tests/test_findings_rollup.py` |
| Sliding vs tumbling windows | **Decided: keep tumbling** | `scripts/research_sliding_windows.py`; `phase4_decisions.md` §2 |
| `R-DNS-LARGE-QUERY` scope audit | **Measured; change proposed, not deployed** | `scripts/audit_dns_large_query.py`; `phase4_decisions.md` §3 (Malak to decide) |
| Benign-only LOF explanation | **Done** | `scripts/research_lof_benign_only.py`; `phase4_decisions.md` §4 |
| Project narrative, architecture, demo guide | **Done** | `docs/project_narrative.md`, `docs/architecture.md`, `docs/demo_guide.md` |

## Owner sign-off (only the owners can give it)
* Omar: T1048 rule (decision 2). Sign-off: ____
* Lama: report format (decision 4). Sign-off: ____
* Malak: restrict `R-DNS-LARGE-QUERY` to DNS flows (`phase4_decisions.md` §3). Decision: ____
* Team: whether to commit and push the Phase 4 branch (`phase4_decisions.md` §8). Decision: ____

## Known limitations
* Harrison's DNS exfiltration (average 397 bytes) is below the size rule, so 23,104 of its attack alerts are filtered as routine; a lower threshold is not supported by the non-test networks.
* The Random Forest threshold does not transfer across networks (leave-one-network-out best 0.02–0.06 vs 0.40); needs per-deployment calibration.
* Weak attack types in flows: password cracking (recall 0.03), dirb (0.35), wpscan (0.45).
* Weak T1048 also appears on incidents of large-but-benign DNS (mostly the hosts that carry the tunnel); all stay Low.
* Every real attack incident is rated Low: detector alerts give only weak evidence; this follows the agreed policy.
* About 99.5% of the model's false positives are AIT "benign DNS" flows that look like other legs of the DNS exfiltration (interpretation; metrics use the labels unchanged).
* One validation network; repeated seeds and the leave-one-network-out check show that model selection is unstable.
* AIT is a simulated network; results do not claim real-world accuracy.
* `R-DNS-LARGE-QUERY` scores the host's recent DNS, so it also fires on the host's HTTP/HTTPS flows (104,591 HTTPS firings on test); encrypted DNS is not visible.
* Behavioural findings add little detection: 10 of 815 test findings hold an unalerted attack flow; the LOF's DNS ranking relies on the same attack being in training.

## Reproduce
See README, "Shared project commands": download the AIT archives to `data/raw/ait/downloads/`, then `build_features.py`, `run_malak_pipeline.py`, `evaluate_detection.py`, `lono_model_selection.py`, `run_live_pipeline.py` per network, and `pytest`.
