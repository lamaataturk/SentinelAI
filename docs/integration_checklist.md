# ALL-3 · Integration week checklist (week 5)

Swap fixtures for the real parts one link at a time, and run the checker after each swap:

```
python scripts/check_contracts.py --features <file> --messages <files>   # or --sqlite shared.db
pytest
```

| # | Swap | Who | Check | ✓ | Evidence (2 Dec 2026) |
|---|---|---|---|---|---|
| 1 | Real feature file replaces `features_sample.csv` | Habiba → Malak | `check_contracts.py --features` passes; IPs present | ☑ | All 8 `features_<network>.csv.gz` built by `build_features.py --networks all` (archives match official MD5s; no-future checks pass). `check_contracts.py --features` prints OK for each; every `src_ip`/`dst_ip` is a valid IP. Santos needed a fix first (10 corrupt rows, `docs/specs/1_data_pipeline.md`). |
| 2 | Real model + rules write Alerts | Malak → Reem | Alerts pass; every `flow:` ref resolves | ☑ | `run_live_pipeline.py` on fox: 106,044 Alerts (rf 13,607 · rules 10,357 · hybrid 82,080). `check_contracts.py --features features_fox.csv.gz --sqlite …` OK; `validate_bundle` with the 351,908 fox flow IDs: 0 errors. |
| 3 | Real Investigation Agent writes IncidentUpdates | Reem + Omar → Omar | Every `alert:` ref resolves; techniques have evidence | ☑ | Live adapter via the orchestrator on all 5 test networks, 0 errors. On every network each alert is in exactly one open incident or in a routine group: none in two, none unaccounted (table below). Techniques cite the detector's `flow:` and `rule:` refs. |
| 4 | Real Response Agent writes Assessments | Omar → Lama | `incident_version` exists; all advice needs human approval | ☑ | 7 Assessments, each for an existing latest version; every recommendation has `requires_human_approval: true`. |
| 5 | Real Reporting Agent + dashboard | Lama | Traceability test (L-5) passes on real data | ☑ | `EvidenceValidator` valid on all 5 databases, every flow reference checked. API in live mode serves the fox database. Large incidents get a grouped report plus a complete evidence export (fox main incident: 16 KB report, was 35 MB). |
| 6 | End-to-end tests (H-7) | Habiba | Demo scenarios give the expected incidents and severity | ☑ | `tests/test_h7_end_to_end.py` (12 tests, all pass): scenario 1 = 2 incidents, attack Medium on IDS evidence, High on version 2 after reviewed evidence; scenario 2 = every incident Low; detector → report; restart without duplicates; batches; invalid/missing input; failing agent isolated; real AIT data. |
| 7 | Run on one full AIT test network | Everyone | No crash; report for the main incident looks sensible | ☑ | All 5 test networks, 0 crashes, 0 contract errors. Fox main incident `inc-fox-77b7075fdda3`: 52,888 alerts on 18 Jan (the attack day), includes the attacker 172.17.130.196, 98.4% of its alerts are attack flows (evaluation only), rated Low (`SEV-LIMITED-EVIDENCE`, weak T1595). Report readable (grouped sections) with full evidence export. |

Command per network: `python scripts/run_live_pipeline.py --features data/processed/features_<network>.csv.gz --model outputs/malak_random_forest.joblib`. Accounting from `outputs/final_live/accounting.json` (re-run 2 Dec 2026 with the Rule 2 exception and the new reports).

| Network | Alerts | In exactly one incident | Routine | In two / unaccounted | Incidents (all Low) | Alerted attack flows in an incident | Attack alerts filtered as routine | Detection + orchestrator + main report (s) |
|---|---:|---:|---:|---|---:|---:|---:|---|
| fox | 106,044 | 94,841 | 11,203 | 0 / 0 | 37 | 66,009 of 66,722 (98.9%) | 713 | 23 + 30 + 37 |
| harrison | 111,004 | 86,702 | 24,302 | 0 / 0 | 16 | 67,737 of 90,841 (74.6%) | 23,104 | 9 + 10 + 17 |
| wardbeck | 69,468 | 57,820 | 11,648 | 0 / 0 | 32 | 19,055 of 19,550 (97.5%) | 495 | 6 + 7 + 8 |
| wheeler | 155,079 | 114,840 | 40,239 | 0 / 0 | 41 | 90,574 of 109,276 (82.9%) | 18,702 | 32 + 40 + 37 |
| wilson | 104,449 | 79,563 | 24,886 | 0 / 0 | 43 | 33,711 of 54,957 (61.3%) | 21,246 | 13 + 17 + 24 |

### What the real runs show (read before the demo)
* **Every real attack incident is rated Low.** Detector alerts alone give only weak technique support (as IDS alerts do), the scan source cannot be declared "external" without network context, and no Kill Chain stage is supported. This is the agreed evidence-based policy, not a fault.
* **DNS exfiltration that runs from the start of the capture is only partly recovered.** The Rule 2 exception keeps detector alerts that carry technique evidence (fox: 14,663 exfiltration alerts recovered, 98.9% of alerted attack flows now in incidents). On harrison, wheeler and wilson the exfiltration flows average 397, 481 and 471 bytes, under the tuned `R-DNS-LARGE-QUERY` threshold (500), so only the Random Forest flags them; RF-only alerts are still routine-filterable, and 64,260 alerted attack flows (18.8% over the five networks, nearly all exfiltration) are still filtered. Keeping all RF-only alerts would also keep thousands of benign ones (wheeler: 21,537). Open decision in `docs/project_status.md`.
* **T1048 cannot be mapped from detector alerts** with the agreed O-3 rule (both DNS rules needed; the tuned volume rule stays quiet). Proposal and measured effect: `docs/frameworks/o3-mapper.md`.

## When something breaks
1. Find the first message that fails `check_contracts.py`. The writer of that message type fixes it.
2. If the contract itself has to change, update `messages.py`/`features.py`, the docs and the fixtures in one pull request, and tell everyone.
3. Write the bug and the fix in the log below. Problems found here are good material for the report.

## Problems log
| Date | Problem | Fixed by | How |
|---|---|---|---|
| 2 Dec 2026 | H-5 build stopped on santos: 10 flows end before they start | H-5 | Rows left out and listed (`invalid_time_santos.csv`), default still refuses |
| 2 Dec 2026 | Investigation Agent could not consume Detection alerts (no `run(message, memory)`; `incident_updates` rebuilt alerts as IDS alerts and dropped rule hits and flow refs) | ALL-3 | `sentinelai/investigation/live.py`; mapper now reads the original Alerts |
| 2 Dec 2026 | Evidence validation took over 10 minutes on 106k messages (`ids.count()` per ID in `validate_bundle`, one query per alert in the validator and the report) | ALL-3 | Linear duplicate count; one read instead of one query per ID: 2.7 s |
| 2 Dec 2026 | Detection Agent wrote one SQLite transaction per alert | ALL-3 | `SharedMemory.write_many()` (all or nothing) |
