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
| 3 | Real Investigation Agent writes IncidentUpdates | Reem + Omar → Omar | Every `alert:` ref resolves; techniques have evidence | ☑ | Live adapter `InvestigationAgent.run()` via the orchestrator: 7 incidents, 0 errors. Every alert is in exactly one open incident (52,227) or routine (53,817); none in two, none lost. T1595 cites detector alerts, `flow:` and `rule:R-MANY-PORTS-5MIN` refs. |
| 4 | Real Response Agent writes Assessments | Omar → Lama | `incident_version` exists; all advice needs human approval | ☑ | 7 Assessments, each for an existing latest version; every recommendation has `requires_human_approval: true`. |
| 5 | Real Reporting Agent + dashboard | Lama | Traceability test (L-5) passes on real data | ☑ | `EvidenceValidator`: valid, 106,065 messages, flow references checked. API in live mode on this database: `/api/validation` valid with 351,908 flow IDs; `/api/incidents`, `/api/reports` serve the agent output (`is_demo_data: false`). |
| 6 | End-to-end tests (H-7) | Habiba | Demo scenarios give the expected incidents and severity | ☑ | `tests/test_h7_end_to_end.py` (12 tests, all pass): scenario 1 = 2 incidents, attack Medium on IDS evidence, High on version 2 after reviewed evidence; scenario 2 = every incident Low; detector → report; restart without duplicates; batches; invalid/missing input; failing agent isolated; real AIT data. |
| 7 | Run on one full AIT test network | Everyone | No crash; report for the main incident looks sensible | ☑ with limits | fox, 351,908 flows, about 8 min, 0 errors. Main incident `inc-fox-59be42bd3b1c`: 52,214 alerts, 18 Jan 11:59–13:14 UTC (the attack day), includes the attacker 172.17.130.196, 99.7% of its alerts are attack flows (evaluation only). Rated Low (`SEV-LIMITED-EVIDENCE`): only T1595 (weak). The report is correct and fully traceable but 35 MB (one section per alert): readable summaries are open work. |

Command: `python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model outputs/malak_random_forest.joblib` (summary in `outputs/all3_live/all3_live_summary.json`).

### What the real run shows (read before the demo)
* **The real attack is rated Low.** Detector alerts alone give only weak technique support (as IDS alerts do), and the scan source cannot be declared "external" without network context, so no Kill Chain stage is supported.
* **DNS exfiltration does not reach an incident on fox.** AIT labels DNS exfiltration from 192.168.255.254 from the first second of the capture (15 Jan 00:00 to 17 Jan 09:04), so the Investigation Agent's routine filter (Rule 2: present in the first 24 h) treats those 14,663 alerts as routine. Rule 2 also removes 99.5% of the false-positive alerts, which is what it is for.
* **T1048 cannot be mapped from detector alerts** with the tuned rules (the DNS volume rule stays quiet on AIT; O-3 needs both DNS rules). Team decision for Omar: `docs/specs/2_detection_agent.md`, "Rules".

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
