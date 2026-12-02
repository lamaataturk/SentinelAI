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
| 4 | Real Response Agent writes Assessments | Omar → Lama | `incident_version` exists; all advice needs human approval | ☑ | Final run: 133 Assessments on the 5 test networks, each for the incident's latest version; all 127 recommendations have `requires_human_approval: true`. |
| 5 | Real Reporting Agent + dashboard | Lama | Traceability test (L-5) passes on real data | ☑ | `EvidenceValidator` valid on all 5 databases, every flow reference checked. API in live mode serves the fox database. Large incidents get a grouped report plus a complete evidence export (fox main incident: 17 KB report, was 35 MB; every export matches its incident's alerts exactly). |
| 6 | End-to-end tests (H-7) | Habiba | Demo scenarios give the expected incidents and severity | ☑ | `tests/test_h7_end_to_end.py` (12 tests, all pass): scenario 1 = 2 incidents, attack Medium on IDS evidence, High on version 2 after reviewed evidence; scenario 2 = every incident Low; detector → report; restart without duplicates; batches; invalid/missing input; failing agent isolated; real AIT data. |
| 7 | Run on one full AIT test network | Everyone | No crash; report for the main incident looks sensible | ☑ | All 5 test networks, 0 crashes, 0 contract errors. Fox main incident `inc-fox-77b7075fdda3`: 52,935 alerts on 18 Jan (the attack day), includes the attacker 172.17.130.196, 98.3% of its alerts are attack flows (evaluation only), weak T1595 and weak T1048, rated Low (`SEV-LIMITED-EVIDENCE`). Report readable (grouped sections) with full evidence export. |

Command per network: `python scripts/run_live_pipeline.py --features data/processed/features_<network>.csv.gz --model outputs/malak_random_forest.joblib`. Accounting from `outputs/final_live/accounting.json` (final run 2 Dec 2026: rules tuned across the non-test networks, T1048 from one DNS rule, Rule 2 exception, grouped reports).

| Network | Alerts | In exactly one incident | Routine | In two / unaccounted | Incidents (all Low) | Alerted attack flows in an incident | Attack alerts filtered as routine | Detection + orchestrator + main report (s) |
|---|---:|---:|---:|---|---:|---:|---:|---|
| fox | 107,778 | 100,648 | 7,130 | 0 / 0 | 35 | 66,725 of 66,727 (99.997%) | 2 | 17 + 31 + 26 |
| harrison | 114,202 | 89,900 | 24,302 | 0 / 0 | 15 | 68,007 of 91,111 (74.6%) | 23,104 | 12 + 11 + 17 |
| wardbeck | 72,846 | 65,100 | 7,746 | 0 / 0 | 28 | 19,548 of 19,550 (99.99%) | 2 | 6 + 18 + 10 |
| wheeler | 177,964 | 166,319 | 11,645 | 0 / 0 | 23 | 109,282 of 109,282 (100%) | 0 | 13 + 19 + 26 |
| wilson | 139,669 | 137,452 | 2,217 | 0 / 0 | 32 | 54,871 of 54,968 (99.8%) | 97 | 10 + 16 + 19 |
| **all five** | 612,459 | 559,419 | 53,040 | 0 / 0 | 133 | 318,433 of 341,638 (93.2%) | 23,205 (6.8%) | |

Before the final tuning (rules tuned on santos alone, T1048 only from both DNS rules) 64,260 alerted attack flows (18.8%) were filtered as routine; now 23,205 (6.8%), almost all on harrison.

### What the real runs show (read before the demo)
* **Every real attack incident is rated Low.** Detector alerts alone give only weak technique support (as IDS alerts do), the scan source cannot be declared "external" without network context, and no Kill Chain stage is supported. This is the agreed evidence-based policy, not a fault.
* **DNS exfiltration that runs from the start of the capture is recovered on four of five networks.** The Rule 2 exception keeps detector alerts that carry technique evidence, and the size rule (450 bytes, tuned across the three non-test networks) now covers the exfiltration on fox, wardbeck, wheeler and wilson (99.8–100% of alerted attack flows in incidents). **Harrison is the remaining gap:** its exfiltration averages 397 bytes, under 450, so only the Random Forest flags it and 23,104 of its attack alerts stay filtered as routine. Lowering the rule to reach harrison is not supported by the non-test networks: best mean F1 is 0.496 at 450, 0.494 at 400 and 0.476 at 350 (reaching a 397-byte average needs about 350), so the choice would come from harrison, i.e. from the test set. Keeping all RF-only alerts was rejected because it would also keep thousands of benign ones (wheeler: 21,537 in the earlier run).
* **T1048 is now mapped from detector alerts (weak)**: one DNS rule on a DNS alert is enough (`dns_rule_match="any"`, `docs/frameworks/o3-mapper.md`). Every main attack incident names weak T1048 next to weak T1595. Cost: smaller incidents of large-but-benign DNS (mostly the hosts that carry the tunnel) also get weak T1048 (e.g. 30 of 35 fox incidents). All stay Low; weak means "possible".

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
