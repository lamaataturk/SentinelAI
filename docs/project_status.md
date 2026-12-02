# Project status and tracker reconciliation (updated 2 Dec 2026)

This page is the authoritative status record. The team spreadsheet should be updated from it. A task is marked Done only with evidence in the repository; team decisions are listed separately and are not marked done.

## Completed (with evidence)

| Task | Status | Evidence |
|---|---|---|
| H-5 Feature files | **Done** | All 8 networks build (`scripts/build_features.py --networks all`), match the H-1 attack counts, pass `check_contracts.py`. 10 santos rows that end before they start are left out and listed. Builds are byte-reproducible (`docs/specs/1_data_pipeline.md`). |
| H-6 Split by network | **Done** | `sentinelai/data/split.py`; train 830,303 flows, validation 288,537, test 2,345,550 (checked against the built files); every split has attacks; no network in two splits. |
| H-7 End-to-end tests | **Done** | `tests/test_h7_end_to_end.py` (15), `tests/test_r2_routine_baseline.py` (15), `tests/test_reporting_scale.py` (4); all pass. |
| M-3 Tuning on validation | **Done** | RF and rule thresholds tuned on santos only; leave-one-network-out check over the non-test networks (`scripts/lono_model_selection.py`) found no better configuration under a rule fixed in advance. |
| M-4 Test once, repeated runs, saved model | **Done** | Saved bundles reproduce the M-6 confusion counts exactly (`scripts/evaluate_detection.py`). |
| M-6 Comparison (slide 17) | **Done** | `docs/specs/2_detection_agent.md`: comparison table, per-network confusion matrices, recall per attack type, false-positive analysis. |
| ALL-3 Real data through all agents | **Done, with documented limits** | All 5 test networks through Detection → Investigation → Response → Reporting, 0 errors, every alert accounted for (`docs/integration_checklist.md`). |
| Scenario 1 / 2 severity | **Done** | Scenario 1: Medium on IDS evidence, High after reviewed evidence, Critical only with confirmed exploitation of a critical asset. Scenario 2: all Low, and shown not to be a stuck path (reviewed sudo abuse raises that incident to Medium). |
| Reporting at scale | **Done** | Grouped report plus complete evidence export for large incidents: fox main incident 16 KB (was 35 MB), 37 s, 371 MB peak (`docs/specs/5_reporting_agent_and_platform.md`). |
| Rule 2 and attacks from the first second | **Partly done** | Detector alerts with technique evidence are no longer silenced by the baseline (fox: 14,663 alerts recovered). Exfiltration flagged only by the Random Forest is still filtered on harrison, wheeler and wilson (see open item 1). |

## Remaining engineering work
1. **Rule 2 and RF-only exfiltration alerts** (Investigation, Reem): 64,260 alerted attack flows (18.8% over the test networks) are still routine-filtered because the exfiltration is under the size rule and only the RF flags it. Options to evaluate on validation first: keep RF-only alerts above a score, or a low-and-slow DNS rule in the Detection Agent. Not done.
2. **Threshold transfer** (Detection): the RF threshold chosen on one network does not carry over (leave-one-network-out best 0.02–0.06 vs 0.40). Needs per-deployment calibration.
3. **Weak attack types**: password cracking (recall 0.03), dirb (0.35), wpscan (0.45) are mostly missed in flows.

## Decisions needed from the team
1. **IP inputs** (team): kept out of the model. Test F1 about equal (0.862 with, 0.854 without); with IP inputs higher precision but 73% vs 99.5% of the exfiltration found; the validation-only leave-one-network-out check was inconclusive. Please confirm.
2. **T1048 from detector rules** (Omar): keep "both DNS rules" (current) or adopt the implemented, off-by-default "any one rule" option (measured effect in `docs/frameworks/o3-mapper.md`), or ask Malak for a low-and-slow DNS rule.
3. **Report format** (Lama): grouped summary above 50 alerts plus evidence CSV; confirm it meets L-4/L-5.
4. **Slides** (everyone): apply `docs/presentation_updates.md` (slides 4, 11, 14, 17, 18, 19 need changes).

## Known limitations
* Every real attack incident is rated Low: detector alerts give only weak evidence; this follows the agreed policy.
* About 99.5% of the model's false positives are AIT "benign DNS" flows that look like other legs of the DNS exfiltration (interpretation; metrics use the labels unchanged).
* One validation network; repeated seeds and the leave-one-network-out check show that model selection is unstable.
* AIT is a simulated network; results do not claim real-world accuracy.

## Reproduce
See README, "Shared project commands": download the AIT archives to `data/raw/ait/downloads/`, then `build_features.py`, `run_malak_pipeline.py`, `evaluate_detection.py`, `lono_model_selection.py`, `run_live_pipeline.py` per network, and `pytest`.
