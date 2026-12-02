# Project status and tracker reconciliation (2 Dec 2026)

The team tracker (spreadsheet) is kept outside the repository. This page records, for the tasks checked on 2 Dec 2026, the status the repository actually supports and the evidence for it, so the tracker can be updated from it. Tasks not listed here were not re-checked in this pass.

| Task | Tracker said | Status now | Evidence |
|---|---|---|---|
| H-5 First feature file | not stated | **Done** (fixed) | The full build of all 8 networks failed on santos (10 corrupt Tstat rows). Fixed: they are left out and listed. All 8 files build, match the H-1 attack counts and pass `check_contracts.py`. `docs/specs/1_data_pipeline.md`. |
| H-6 Split by network | not Done | **Done** | `sentinelai/data/split.py` (`NETWORK_SPLIT`, `assign_split`, `check_split`), `tests/test_h6_split.py`. Used for the real M-3/M-4/M-6 run: train 830,303 flows, validation 288,537, test 2,345,550; every split has attacks; no network in two splits. |
| H-7 End-to-end tests | To do | **Done** | `tests/test_h7_end_to_end.py`, 12 tests, all pass. Requires the Scenario 1 decision below (resolved). |
| M-3 Tune RF and rules on validation | Done (no numbers) | **Done** | Real data, H-6 split. RF and rule thresholds tuned on santos only: `outputs/m3_*` (git-ignored), recorded in `docs/specs/2_detection_agent.md`. Rule thresholds were never tuned before; they are now (10 / 1000 / 500). |
| M-4 Test once, repeated runs, saved model | Done (no numbers) | **Done** | Test set evaluated once per model; repeated seeds 42–44 reported (unstable on one validation network, stated); model bundle saved with its rule thresholds. |
| M-6 Comparison table (slide 17) | Done, table empty | **Done** | Table filled with real numbers in `docs/specs/2_detection_agent.md` (rules provisional/tuned, RF with/without IP, hybrid OR/AND, confusion counts, timings, per-network). |
| ALL-3 Real data through all agents | Done, adapter missing | **Done, with documented limits** | `sentinelai/investigation/live.py` (adapter), `scripts/run_live_pipeline.py`; all 7 checklist items with evidence in `docs/integration_checklist.md`. Limits: the fox attack is rated Low on detector evidence; DNS exfiltration present from the start of the capture is filtered as routine; very long reports. |
| Scenario 1 severity | Open discrepancy | **Resolved** | Policy kept; Medium on IDS evidence, High after reviewed evidence. `docs/specs/4_response_agent.md`, "Scenario 1 severity decision". Scenario 2: every incident Low. |
| IP addresses as model inputs | Open team decision | **Implemented; team to confirm** | `USE_IP_AS_MODEL_INPUT = False`; IPs kept as context. Reasoning and both result rows: `docs/contracts/feature_contract.md`. Slides 10 and 11 are now correct; slide 17 must show both RF rows. |

## Open items that need people

1. **Team: confirm the IP decision** (trade-off: with IP inputs, higher precision and lower false-positive rate; without, higher recall; F1 about equal).
2. **Omar (O-1/O-3): T1048 from detector alerts.** The mapper needs both DNS rules; the tuned volume rule is quiet on AIT (low-and-slow exfiltration). Decide whether `R-DNS-LARGE-QUERY` alone may give weak T1048, or replace the volume rule.
3. **Reem (R-2): routine filter and long-running attacks.** On fox, DNS exfiltration runs from the first second of the capture, so Rule 2 (first 24 h = normal) filters 14,663 attack alerts.
4. **Lama (L-4): report size.** A 52,214-alert incident gives a 35 MB report (one section per alert). A grouped summary would keep it readable; traceability must stay.
5. **Slides 13–17:** replace placeholder numbers with the tables in `docs/specs/2_detection_agent.md` and `docs/integration_checklist.md`.
6. **Tracker:** copy the statuses above into the team spreadsheet.
