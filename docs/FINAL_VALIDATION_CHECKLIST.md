# Final validation checklist (4 Dec 2026)

Every item was executed on this machine on the date shown. "Not done" items are stated as such.

## Tests

| Check | Command | Result |
|---|---|---|
| full suite | `.venv\Scripts\python.exe -m pytest -q` | **433 passed, 4 skipped**, 0 failed. Baseline before this round: 426 passed, 4 skipped. The 7 new tests are listed below. The 4 skipped are the opt-in real-data tests |
| real-data tests | `SENTINELAI_REAL_DATA=1 pytest tests/test_phase3_real_data.py` (reads `outputs/phase3` read-only) | 4 passed |
| new: weak links named, never counted as support | `tests/test_investigation_agent_eval.py` | passed |
| new: workflow never changes incident, alerts or findings; only humans write analyst conclusions | `tests/test_agent_boundaries.py` (2) | passed |
| new: reproduction script refuses published and non-empty folders | `tests/test_reproduce_script.py` (4) | passed |

No test was skipped, weakened or deleted to obtain this result.

## Six-network integration

| Check | Result |
|---|---|
| 20 integrity checks per network | 20/20 on fox, harrison, wardbeck, wheeler, wilson, santos |
| counts | `FINAL_EXPERIMENTAL_RESULTS.md` §2 |
| Investigation evaluation | 0 preservation failures, 0 unsupported statements, 0 weak links presented without their level (`outputs/phase4/investigation_agent_final/`) |

## Reproducibility

The reproduction was isolated in a new folder; a full six-network rerun was not needed.

```
.venv\Scripts\python.exe scripts\reproduce_final_validation.py --skip-training --networks santos --out outputs\repro_final_santos
```

| Step | Result |
|---|---|
| four agents | OK: 53,029 alerts, 23 incidents (published: 53,029 / 23) |
| findings | OK: 121 (published: 121) |
| integrity checks | 20/20, including `original_database_unchanged` |
| Investigation evaluation | all 35 per-network metrics identical to the published santos run |
| link evaluation | santos rows identical to the published run |

* The database checksum differs from the published run. That is expected: message timestamps and report-request IDs are new each run (script docstring).
* The full six-network rerun from scratch was done earlier on 4 Dec (`phase4_decisions.md` §5).

## Database safety

| Database | SHA-256 (first 16 hex digits), after all work | Unchanged |
|---|---|---|
| `outputs/final_live/fox-reviewed` | 95f0be7da6b2ae68 | yes; last modified 3 Dec |
| `outputs/final_live/fox` | 524310c12dcf1a44 | yes |
| `outputs/final_live/harrison` | 7ce42ce35556e2fa | yes |
| `outputs/final_live/wardbeck` | 2ac088aa38cfe74d | yes |
| `outputs/final_live/wheeler` | 6664596481895acb | yes |
| `outputs/final_live/wilson` | b6d8cbc3bb262755 | yes |
| `outputs/phase3/live_fox` | dd92796a95582110 | yes |
| `outputs/phase3/live_harrison` | 73223ad66eaf1005 | yes |
| `outputs/phase3/live_wardbeck` | f4ee4ced5732c8f5 | yes |
| `outputs/phase3/live_wheeler` | 07cfcc74ed64beff | yes |
| `outputs/phase3/live_wilson` | 028815ddc5baf78d | yes |
| `outputs/phase3/live_santos` | 881a7c68fe227633 | yes |

* Reads use `mode=ro`; `tests/test_db_read_safety.py` checks that opening a store creates nothing.
* Experiments that change data ran in memory (`research_dns_rule_incidents.py`) or in new folders.

## Dashboard

* **Checked:** Streamlit AppTest against the live API serving `outputs/phase3/live_fox` read-only. All 7 pages, all 8 incident tabs and both findings views rendered with 0 exceptions. Empty states explain themselves, missing telemetry is listed, and the confidence labels were renamed.
* **Not done:** testing in a real browser. Layout and visual rendering were not checked in one.

## Not changed (by design)

* Detection thresholds, model weights, published detection results.
* Published databases and runs.
* `dns_rule_match` (`any`).
* The scope of the DNS size rule.
* The routine filter and correlation rules: in particular, fragmented incidents were not merged.

## Git

| Check | Result |
|---|---|
| branch | `reem/phase4-integration`, HEAD `e613f42` |
| commits / staging / push | none; nothing staged; the branch has no remote |
| stashes | `stash@{0}` "refact cache changes" and `stash@{1}` "backup before stage commits …" untouched |
| `git diff --check` | clean |
| generated outputs | under `outputs/` (git-ignored), never in the working tree diff |
