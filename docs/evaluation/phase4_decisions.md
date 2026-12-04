# Phase 4 decisions (4 Dec 2026)

Every number here comes from a script named in its section; labels are used only by those offline scripts. Historical results of earlier phases are not changed.

## 0. Branch integration (before any Phase 4 work)

The Phase 4 brief assumed all Phase 2/3 work was uncommitted on `11e6d9a`. The repository showed otherwise:

| Ref | Commit | Content |
|---|---|---|
| local `reem/dashboard-original` | `f9e2ff4` "pus" (3 Dec 18:57) | telemetry contract and ingestion, flow anomaly model, host-window experiment, signal grouping, read-only stores |
| `origin/reem/dashboard-original` | `600aa86` (3 Dec 20:59) | Phase 2/3: robust baselines, LOF, findings, evidence links, investigation workflow, findings page, five research documents |
| `origin/main` | `a7f2f5e` | merged `600aa86` (PR #36); does **not** contain `f9e2ff4` |

With the owner's approval, a new local branch `reem/phase4-integration` was created from `600aa86` and `f9e2ff4` was merged into it (`e613f42`). Five files conflicted, all in read-only database access and the incident page; the Phase 2/3 `sqlite_access` helpers are used throughout, `sqlite_read` forwards to them, the reviewed-observation tables are kept, and the incident page keeps every tab from both sides. `reem/dashboard-original` and both commits are untouched; nothing was pushed. Full suite after the merge: 420 passed, 4 skipped (opt-in real-data tests), 0 failed.

## 1. Per-host roll-up of findings (implemented)

`GET /api/findings/rollup` and a "Grouped by host and behaviour" view on the Behavioural Findings page. A group = same network, source host, finding category and primary deviation (feature and direction), so findings are not combined just because they share a host. It is a view: findings are not changed or merged, every finding ID is listed under its group, and each finding stays available through `/api/findings` (filters, paging, `/api/findings/{id}`). Groups show occurrences, first/last time, services, supporting and alerted flows, sustained occurrences and incidents; an analyst expands a group and opens any occurrence as the full finding card. Tests: `tests/test_findings_rollup.py` (nothing lost or duplicated; a different deviation on the same host stays separate; filters and paging; no file means empty). Measured reduction on the real runs: section 6.

## 2. Sliding vs tumbling host windows (`scripts/research_sliding_windows.py`)

Design A is the current 15-minute tumbling window. Design B is a 15-minute window evaluated every 5 minutes (offsets 0, 5 and 10 minutes). Both use the same window LOF, fitted once on the training networks without labels. Each design gets its own threshold, chosen on santos (A 5.06, B 5.49). To stop the overlap from inflating B, coverage is counted per flow. Overlapping anomalous windows of one host are merged into one episode, and the false-positive load is counted on those episodes.

| Measure | santos (validation) A → B | test mean A → B |
|---|---:|---:|
| median time from first attack flow to an anomalous window | 14.8 → 9.8 min | 16.6 → 4.6 min |
| attack flows inside an anomalous window | 95.7% → 98.4% | 84.0% → 86.2% |
| benign episodes per day | 38.5 → 55.6 | 33.4 → 64.1 |
| attack hosts flagged | 2 → 3 of 6 | same hosts on 4 of 5 networks (harrison Jaccard 0.86) |
| windows scored / scoring time | ×3 / ×3.1 | 24.8 s → 72.9 s in total; peak memory +6% |

**Decision: keep tumbling windows as the default.** Sliding windows detect sooner: the delay drops from about 15 minutes to about 5 on test, and the gain also shows on validation. Coverage improves only by 2-3 points, and on test it flags the same attack hosts. The cost is that the analyst would see roughly twice as many benign episodes per day, with three times the compute. That is not a clear overall benefit for an analyst-facing findings list. `host_windows(frame, window_s, offset_s)` already supports offsets, so sliding windows can be switched on later, together with the roll-up, if alerting latency becomes the priority.

## 3. R-DNS-LARGE-QUERY audit (`scripts/audit_dns_large_query.py`)

**What the rule is.** It fires when `win5_dns_avg_bytes >= 450`. That feature is the source host's mean byte count over its port-53 flows in the previous five minutes (`sentinelai/data/features.py`, `_HostWindow`). It is a property of the host, so every flow the host sends in the next five minutes inherits it, whatever its port. It is therefore a host-level "recent large DNS" heuristic, not a test of the flow being scored. It cannot see encrypted DNS: DNS over HTTPS goes to port 443 and is never counted as DNS by this feature.

**Where it fires.** On the test networks: 184,893 times on DNS flows, 104,591 on HTTPS, 5,651 on HTTP, 18,937 on other ports. Precision of the size rule alone is 0.21-0.30 on most networks and 0.02 on harrison.

**Variant measured.** V1 counts the rule only on the DNS flows themselves (port 53), same 450-byte threshold, other two rules unchanged.

| Rules-only F1 | V0 (current) | V1 (DNS flows only) |
|---|---:|---:|
| russellmitchell (train) | 0.316 | 0.334 |
| shaw (train) | 0.654 | 0.770 |
| santos (validation) | 0.517 | 0.612 |
| **mean over non-test networks (selection criterion)** | **0.496** | **0.572** |
| fox / harrison / wardbeck / wheeler / wilson (test, information only) | 0.760 / 0.538 / 0.458 / 0.767 / 0.548 | 0.810 / 0.602 / 0.607 / 0.843 / 0.707 |

**Decision:** not switched on. V1 meets the selection criterion on every non-test network, but enabling it changes every downstream number (alerts, incidents, the M-6 table, slide 17) and is the Detection owner's call. Proposed rule architecture for that decision:

| Rule | Scope | Purpose |
|---|---|---|
| `R-DNS-LARGE-QUERY` | port-53 flows only (V1) | traditional DNS with unusually large queries/responses |
| `R-HOST-DNS-HEAVY` (renamed current behaviour) | any flow of a host whose recent DNS is large | host context, kept as a weaker signal |
| encrypted DNS | not detectable from these features | needs a list of DNS-over-HTTPS resolver addresses or resolver logs (not available) |

The volume rule (`win5_dns_count`) has the same host-level scope but never fires at its tuned threshold (1,000).

## 4. Why a benign-only LOF reference ranks attacks worse (`scripts/research_lof_benign_only.py`)

Santos (validation) only; one factor changed at a time; Phase 2's flow LOF (log1p 9 features, per service group, 20,000-row sample, k = 35).

| Condition | PR-AUC | DNS group | TCP group |
|---|---:|---:|---:|
| contaminated (Phase 2 choice) | 0.691 | 0.857 | 0.199 |
| benign-only reference | 0.130 | 0.153 | 0.401 |
| benign-only, 50k rows | 0.244 | 0.238 | 0.810 |
| contaminated, 50k rows | 0.823 | 0.930 | 0.679 |
| contaminated / benign-only, k = 10 | 0.774 / 0.329 | 0.872 / 0.289 | 0.749 / 0.807 |
| contaminated / benign-only, k = 60 | 0.677 / 0.274 | 0.840 / 0.296 | 0.274 / 0.238 |
| contaminated, exact duplicates removed | 0.460 | 0.914 | 0.082 |

(Phase 3's 0.629 for the benign-only reference is a mean over leave-one-network-out rotations, `research_lof_network_validation.py`; same direction.)

**Explanation (measured).** In the contaminated fit, 96% of the training neighbours of a santos DNS attack flow are attack flows, and those neighbours are about ten times denser than the neighbours of benign DNS flows (median local reachability density 28.6 vs 2.8). The training networks' DNS exfiltration is a tight cluster of near-identical flows. LOF scores a point by the density of its neighbours relative to its own, so a new exfiltration flow just outside that cluster gets a high score. Without the attack flows, exfiltration looks like ordinary DNS and ranks low. On TCP, where attacks are scans, the benign-only fit is better whenever it has enough rows (0.810 with 50k), and k matters more than contamination.

**Consequence.** The contaminated LOF's strength on DNS comes from the same attack being present in the training networks (AIT runs the same scenario everywhere); it is recognition of a known pattern, not evidence that a label-free baseline learned normal DNS. It would not be expected to hold for a different exfiltration method. The deployed choice stays as Phase 2 decided (it is used only for findings, never for alerts), and this limitation is recorded.

## 5. Reproduction and fox verification

`outputs/phase4_repro/run_all.sh` re-ran everything from scratch on this machine:
* the Detection pipeline;
* the behaviour baselines;
* for each of the six networks: the four agents, the findings build and the 20 integrity checks;
* the real-data tests.

Results:
* **Detection:** the M-6 confusion counts are reproduced exactly.
* **Integrity:** 20/20 checks on every network, and every database is byte-identical afterwards.
* **Real-data tests:** 4 passed.
* **Findings:** the counts equal Phase 3's (178 / 114 / 114 / 133 / 276 / 121).

Alert and incident counts equal the 2 Dec published run exactly (fox 107,778 / 35) and differ slightly from Phase 3's (fox 107,775 / 36). Phase 3 used a bundle retrained on another machine. Details and the fox database verification: `investigation_agent_evaluation.md` §2.

## 6. Roll-up on the real findings

| Network | Findings | Groups | Fewer rows |
|---|---:|---:|---:|
| fox | 178 | 70 | 61% |
| harrison | 114 | 35 | 69% |
| wardbeck | 114 | 35 | 69% |
| wheeler | 133 | 41 | 69% |
| wilson | 276 | 95 | 66% |
| santos | 121 | 60 | 50% |

Every finding ID stays listed under its group, so no finding is lost (`tests/test_findings_rollup.py`).

## 7. Security and software quality audit

| Area | Finding | Action |
|---|---|---|
| Database writes | Writes happen only in explicit write methods: `SharedMemory.write`, `EvidenceStore.append`, `AnomalySignalStore.append`, `ReviewStore`, `metadata.set_meta`. Every API and dashboard read goes through `sqlite_access.connect_readonly` (`mode=ro`). Live databases `outputs/final_live/*` are unchanged since 3 Dec (timestamps and table lists checked read-only). | none |
| Earlier side effect | `outputs/final_live/fox` gained two empty tables (`investigation_observations`, `evidence_observations`) on 3 Dec 14:42, when a pre-merge version of `SharedMemory` (which created its schema on open) was pointed at that database during local work. In the merged code the schema is created only by `SharedMemory.initialize()`, and readers use `connect_readonly`. The empty tables do not change any message and were left in place, because removing them would itself modify the database. | documented |
| Credentials | No hard-coded secrets, keys or user paths in `sentinelai/` or `scripts/`. | none |
| Network exposure | API and dashboard bind `127.0.0.1`. Host-header allow-list (DNS-rebinding guard); `0.0.0.0` is never added to it. Errors return no stack traces. No authentication: local prototype, documented in README. | none |
| SQL | Values are always parameters. The only f-strings are constant column lists (`reviews.py`). | none |
| Input validation | Every path ID has a regex pattern. Query limits are bounded. Categories are `Literal`. The new `/api/findings/rollup` has the same bounds (a bad category gives 422; tested). | added with the roll-up |
| Duplicate logic | Two host-behaviour code paths (`investigation/behavior.py` deployed, `investigation/behaviour.py` + `anomaly.py` research). `sqlite_read.py` is a forwarder to `sqlite_access.py`. | documented; not refactored (no behavioural defect, and refactoring would touch both teams' code just before the presentation) |
| Dashboard evidence classes | "Model observation" and "Statistical deviation" used the same colour, which went against the requirement that the six evidence kinds look distinct. | fixed: deviation is now pink (`views/incidents.py`) |
| Dependencies | No new dependency added in Phase 4. | none |
| Workflow traceability | The cross-host statement of the investigation workflow had no evidence references (2 fox incidents) | fixed: it cites its findings (`investigation/workflow.py`); regression test `tests/test_investigation_agent_eval.py` |
| Incident header wording | "Confidence: high/medium/low" is the linking confidence (no weak links); 19 of 22 "high" incidents are benign, so it read like attack confidence | fixed: badge renamed "Link confidence" (`views/incidents.py`) |

## 8. Final validation (later on 4 Dec)

The findings are in `investigation_agent_evaluation.md` §12; the open decisions are in `docs/FINAL_LIMITATIONS_AND_FUTURE_WORK.md` §3.

* Weak-link wording fixed in the workflow (§12.2).
* Fragmentation measured and left as designed (§12.3).
* T1048 `all` would remove the technique entirely; `any` kept, no decision changed (§12.4).
* Benign-only incidents traced to the size rule on HTTPS; V1 would not reduce their number (§12.5).
* `scripts/reproduce_final_validation.py` added. Its isolated santos run (`outputs/repro_final_santos`) reproduced 53,029 alerts, 23 incidents, 121 findings and 20/20 checks. All 35 investigation metrics and the link metrics are identical to the published run.
