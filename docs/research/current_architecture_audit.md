# SentinelAI technical audit (3 Dec 2026)

Scope: the code on branch `reem/dashboard-original` plus the uncommitted telemetry / investigation-anomaly work in the working tree, read against the code rather than earlier summaries. Measurements come from the saved runs and from offline scripts named below; labels are used only by those offline scripts.

## 1. Architecture as implemented

```
AIT NetFlow (8 networks, tcp_complete / tcp_nocomplete / udp_complete)
  -> sentinelai/data/features.py: 6 flow + 5 past-only 5-minute source-host window features, labels kept apart
  -> Detection Agent (sentinelai/detection): Random Forest (50 trees, no IP inputs, threshold 0.40) OR 3 rules -> Alert
  -> SharedMemory (SQLite, append-only `messages`) -> Orchestrator.run_once
  -> Investigation Agent (sentinelai/investigation): bursts, routine baseline, links on shared host/IP, order and
     long-gap rules -> versioned IncidentUpdate; O-3 mapper (sentinelai/frameworks) adds ATT&CK techniques and Kill
     Chain stage hypotheses with weak/strong support
  -> Response Agent: O-4 severity policy + advice -> Assessment (requires_human_approval)
  -> Reporting Agent: evidence validation + Markdown report (+ evidence CSV for large incidents)
  -> FastAPI (read model in sentinelai/platform/service.py + insights.py) -> Streamlit dashboard -> human review table
```

Uncommitted additions (another session; preserved and audited, not rewritten):

| Component | What it does |
|---|---|
| `sentinelai/contracts/evidence.py`, `docs/contracts/normalized_evidence_contract.md` | Normalised telemetry events with provenance (`origin`, `verification_status`, `source_id`, optional SHA-256); label fields rejected |
| `sentinelai/telemetry/` (`EvidenceStore`, `TelemetryIngestor`, `NetflowFeatureAdapter`) | Append-only `evidence_events` + `evidence_links` correlation to incident versions (exact alert/flow ID, else same network + shared host + within 15 min; delayed / ambiguous kept, never merged) |
| `sentinelai/investigation/anomaly.py` (`FlowAnomalyModel`, `AnomalySignalStore`, `AnomalyInvestigationAgent`) | Label-free flow Isolation Forest; opt-in scorer appends `investigation_signals` (`anomaly_only`, `no_attack_mapping`) |
| Mapper / live adapter / SharedMemory changes | Provenance-tagged reviewed observations (`evidence_observations`); only verified analyst observations can give strong support |
| API / dashboard | `/evidence`, `/signals` per incident version; "Correlated telemetry" and "Behavioral signals" tabs |

## 2. Machine-learning capabilities

| Model | Where | Status |
|---|---|---|
| Random Forest, 11 features | `sentinelai/detection` | Deployed. Test F1 0.854 (fitted on train + santos), 0.864 fitted on train only |
| Rules (ports / DNS volume / DNS size) | `sentinelai/detection/rules.py` | Deployed, tuned on non-test networks; F1 0.645 |
| Model families (ET, HGB, calibrated RF, LR, IF) | `scripts/compare_model_families.py` | Offline comparison; no replacement. Its Isolation Forest fitted on benign rows only, i.e. used training labels to choose the fit population (correctly flagged by the newer experiment) |
| Flow Isolation Forest (label-free) | `sentinelai/investigation/anomaly.py` | Experimental investigation triage: P 0.820, R 0.369, F1 0.509, FPR 0.015, PR-AUC 0.649 |
| Host-window Isolation Forest | `sentinelai/investigation/behaviour.py` | This audit's experiment; negative result (section 8) |

Serialization: joblib bundles in `outputs/` (git-ignored) with configs in `configs/` and manifests with SHA-256.

## 3. Data availability and limitations
* Only AIT NetFlow is present (3 CSVs per network). No DNS resolver, web/WAF, endpoint, authentication or firewall logs, and no AIT IDS alert set (AIT-ADS) on this machine.
* 3,464,390 labelled flows; split train russellmitchell + shaw (830,303), validation santos (288,537), test fox, harrison, wardbeck, wheeler, wilson (2,345,550).
* **Training networks are heavily attacked: 45% (russellmitchell) and 14% (shaw) of flows are attacks** (132,078 host-discovery and 76,676 exfiltration flows). Any label-free model fitted on them sees attacks as normal.
* Attacks come from few hosts: 5-7 attacking source hosts per network; only 5.5% / 8% of 15-minute source-host windows on the training networks contain an attack.
* Encrypted web steps (exploit, web shell, commands) appear only as ordinary HTTPS flows; DNS exfiltration flows differ from benign DNS only moderately (481 vs 174 bytes median, 1 vs 7 destinations).
* Labels are per flow and include contested cases (benign-labelled legs of the DNS tunnel).

## 4. Leakage risks
| Risk | Status |
|---|---|
| Labels at runtime | Agents and the anomaly scorer read no label columns; `NetflowFeatureAdapter` and `host_window_profiles` refuse/exclude them; `/api/flows` strips them. Tested |
| IP identity as model input | RF without IP inputs; anomaly models exclude IPs (host address is a grouping key only in the host-window experiment) |
| Network-level split | Preserved everywhere; LONO checks never read test networks |
| Test-set selection | Model-family decision written before test is read; thresholds chosen on santos |
| Label use for training curation | `compare_model_families.AnomalyModel` fits on benign rows (uses labels): documented, not deployed |
| Ground truth inside agent databases | None; evaluation outputs are separate files |

## 5. Integration weaknesses (found)
1. **Opening a database changed it.** `SharedMemory.__init__`, `EvidenceStore`, `AnomalySignalStore`, `ReviewStore` and the metadata reader ran `CREATE TABLE IF NOT EXISTS` on open. Serving a real run database through the API added tables to it: `outputs/final_live/fox/sentinelai_live.db` gained two empty observation tables at 14:42 (agent messages unchanged: 107,883). **Fixed** in this work: tables are created on the first write only, reads tolerate their absence (tests: `tests/test_investigation_behaviour.py::test_opening_and_reading_a_run_database_changes_nothing`, `::test_serving_a_messages_only_run_database_creates_no_table`). The two empty tables already added to fox were left as they are (removing them would be another modification).
2. **Anomaly signals only re-score already-alerted flows.** The NetFlow adapter imports, by default, only flows cited by alerts, so the anomaly model cannot surface behaviour the detector missed.
3. **Signal flood.** 38,449 flow-level signals on fox, 38,439 in one incident, 38,429 driven by one deviation (`win5_distinct_dst_ports`): one scan seen thousands of times.
4. **No second sensor.** Without IDS or host logs, no Kill Chain stage beyond (declared-external) reconnaissance can be supported, so all 133 real incidents are Low (`docs/evaluation/severity_audit.md`).

## 6. Performance bottlenecks
* Parsing all alerts per API call (1.7 s for 107k alerts): cached per message count (committed earlier).
* Telemetry ingestion + scoring of 107,778 fox flows: 54 s; anomaly scoring of 2.35 M test flows: seconds.
* `findings_for_incident` reads all signals of a version (38,439 rows) and groups them in ~1 s.

## 7. Investigation Agent limitations
* Correlation links on shared host/IP and time; it does not model per-host behaviour over time or compare against a host's own history.
* Technique evidence comes only from detector rules (T1595, T1048) and reviewed/IDS observations; anomaly output is deliberately excluded.
* Ordering checks use Kill Chain positions of mapped techniques only; RF-only alerts have no stage, so most of an attack's order is invisible to the ordering rules.

## 8. Research opportunities (evidence-ranked)
1. **Group model output into behavioural findings** (implemented): 38,449 fox signals -> 34 findings; sustained findings 99.9% attack, isolated 27% (offline labels).
2. **Second sensor** (AIT-ADS IDS alerts) to give independent stage evidence: highest expected investigation value, needs the data.
3. **Training on a clean baseline** for label-free models: an oracle fit on benign training flows raises scan recall to 0.98-1.00, so contamination is the main limit; a label-free way to obtain a clean baseline (e.g. a known-quiet capture period) is the open problem.
4. Host-window representation: tested here, negative as a detector (section 9 of the experiment plan).
5. Deep sequence / graph models: not supported by the current data and environment (plan document).

## 9. Recommended sequence
1. Keep the database-isolation fix and the findings view (done, tested).
2. Obtain AIT-ADS (or any IDS/host log) and ingest it through the normalised evidence contract.
3. Re-run the severity audit with two sensors.
4. Only then revisit learned models, starting from a clean-baseline experiment.
