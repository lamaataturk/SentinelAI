# Severity, telemetry and a second dataset (13 Dec 2026)

Question: every incident is Low. Is that a fault of the severity logic, or a sign that NetFlow cannot show what O-4 needs to see? And can a second, properly separated data source plus an uncertainty-aware assessment help, without loosening the severity rules or treating missing data as low risk?

Short answer:
- O-4 is behaving as designed. Its Medium, High and Critical branches need strong (analyst-reviewed) evidence or linked Kill Chain stages. NetFlow cannot provide either, and on our data the IDS alone does not either.
- Adding the AIT-ADS host and network IDS alerts gives a separate risk assessment something to work with.
  - The main intrusion in each of the 5 test networks is rated `high_confidence_suspicious`.
  - With NetFlow alone, every incident with mapped evidence is `insufficient_evidence`.
  - The sample is small, so the uncertainty is large (below).
- Severity is unchanged: still Low everywhere. No threshold, rule or published result was modified.

## 1. The AIT labels, and what they do not say

- **Flow labels.** AIT-LDSv2 NetFlow labels (Zenodo 13168643) give, per flow, attack yes/no plus the attack step (e.g. `dirb`, `dnsteal`). They record *what happened*. They contain no severity, impact or analyst judgement. This study therefore never uses an attack label as a severity label, and no severity model is trained: there is nothing to train it on.
- **IDS phase windows.** AIT-ADS `labels.csv` gives one time window per attack phase per network (scenario, attack, start, end). These are time ranges, not per-alert labels. An IDS alert inside a window may still be background, so IDS "attack evidence" below is approximate:
  - the alert must fall inside a window (±30 s), **and**
  - it must involve an IP seen in that network's labelled attack flows.

## 2. What NetFlow cannot answer

| Question an analyst / O-4 needs answered | NetFlow | AIT-ADS (Wazuh, Suricata, AMiner) |
|---|---|---|
| Was a web exploit attempted? | port/size patterns only | Wazuh "Common web attack", 400-error bursts |
| Did a command run / privilege change? | no | AMiner audit `user_cmd`, Wazuh sudo |
| What DNS names were queried (exfiltration content)? | no (sizes, counts) | AMiner DNS-name anomalies (weak, see §4) |
| Who is the user / which process? | no | partly (Wazuh `srcuser`, audit lines) |
| Did the exploit succeed (analyst-reviewed)? | no | no: an alert name is never confirmation |

The last row is why severity stays Low. That is the correct outcome: a "Critical" result needs reviewed evidence, and neither dataset contains analyst reviews.

## 3. Candidate datasets

| Dataset | Licence | Content | Labels | Time / identifiers | Joins with AIT NetFlow? |
|---|---|---|---|---|---|
| **AIT-ADS** (Zenodo 8263181) | CC BY 4.0 | Wazuh + Suricata + AMiner alerts, same 8 AIT networks, 96 MB | phase time windows | absolute UTC, real testbed IPs | **yes**: same testbed, same IPs (§5) |
| AIT-LDSv2 raw logs (Zenodo 5789064) | CC BY-NC-SA 4.0 | raw host logs (Apache, audit, DNS, auth…) | line labels | absolute, same IPs | yes, but 14–39 GB per network and non-commercial licence; not used |
| LANL Comprehensive (2015) | CC0 | auth, process, flows, DNS; 58 days | red-team auth events | relative seconds, de-identified names | **no**: different network, anonymised IDs, no shared time base |
| DARPA OpTC | public domain | ~1 TB Windows eCAR endpoint telemetry | red-team report | absolute, own hosts | **no**: different environment |
| CAM-LDS (Zenodo 18861762) | see record | log dataset with ATT&CK technique labels | per technique | — | not evaluated; noted as the best future source for a *learned* ATT&CK mapping |

Joining unrelated datasets would mean inventing links between hosts that never talked to each other, so LANL and OpTC are kept out. Only AIT-ADS shares the testbed. It is ingested **separately**:
- its own parquet files;
- its own alert IDs (`alert-<net>-ads-…`);
- its own evidence references (`raw_log:<net>/ads/<source>/<line>`);
- new output databases.

No published run or database was touched.

## 4. Ingestion and checks (`scripts/ingest_ait_ads.py`)

- **Integrity.** MD5 verified for `ait_ads.zip` and `labels.csv`. Parsed counts match the published totals exactly: 2,600,263 Wazuh+Suricata and 55,558 AMiner alerts, with 0 missing timestamps. The earlier reader missed 19% of records (mostly Apache access and audit lines); the parser now uses Wazuh's UTC `@timestamp`.
- **No labels during ingestion.** Labels are read only by the evaluation scripts.
- **Signature census, training networks only** (russellmitchell, shaw). It was done before any test network was looked at; see `severity_evidence/mapped_signature_census_train.csv`.
  - Scan, web-attack and sudo signatures fall entirely inside attack windows.
  - **"AMiner: New characters in DNS domain" is 93% outside attack windows, yet the existing knowledge table maps it to T1048.** That mapping is weak. It is reported here and left unchanged, because the table is a team artefact (O-1/O-3).
  - DNS exfiltration content and password cracking leave no specific IDS signature.

## 5. Two-sensor run (`scripts/run_two_sensor_pipeline.py`)

Per test network, a **new** database receives two inputs: the stored NetFlow alerts (copied read-only from the OR-policy run) and every AIT-ADS alert. The unchanged Investigation and Response Agents then process it.

| Network | NetFlow alerts | IDS alerts | Contract errors | IDS alerts whose IP appears in NetFlow |
|---|---:|---:|---:|---:|
| fox | 107,778 | 473,104 | 0 | 100% |
| harrison | 114,202 | 593,948 | 0 | 100% |
| wardbeck | 72,846 | 91,257 | 0 | 92% |
| wheeler | 177,966 | 616,161 | 0 | 100% |
| wilson | 139,684 | 634,246 | 0 | 100% |

- **The IP join works.** Alerts end up together only through the correlation rules (shared host or IP within the time window). No relationship is assumed.
- **Mixing of the two sensors:**
  - 54 of 325 incidents mix both sensors;
  - 10 of the 17 incidents that contain attack activity mix both sensors, and so do 44 of the 308 benign ones.
- **Stage hypotheses:** 0. No technique ever has two independent IDS signatures supporting it, so O-4 still answers Low.

**Memory note.** The 600k-alert networks need the investigation to be called once per network directly. That is the same call the Orchestrator makes on the first alert; it avoids holding the alerts twice in an 8 GB workspace.

## 6. Uncertainty-aware risk assessment (`sentinelai/response/risk.py`)

The risk assessment is an additive `risk` block on the Assessment. It is opt-in (`ResponseAgent(risk=True)` or `run_live_pipeline.py --risk`), and severity and O-4 are untouched. It answers three separate questions:

- **Evidence confidence.** How many independent sensor families (network_flow, network_ids, host_ids) carry mapped technique evidence, and for how many techniques.
  - high = ≥2 families and ≥2 techniques;
  - moderate = one of the two conditions, or triage P1;
  - low = some technique evidence.
- **Potential impact.** The furthest Kill Chain consequence among the candidate techniques: limited (reconnaissance), elevated (exploitation/installation) or severe (C2, objectives, sudo). This says what the activity *would* mean, not that it happened.
- **Category.**
  - `confirmed_malicious`: only with analyst-reviewed (strong) evidence, never automatic.
  - `high_confidence_suspicious`: evidence confidence is high.
  - `insufficient_evidence`: some signal but not enough. The block lists the missing telemetry that would decide it. **Missing telemetry is never scored as low risk.**
  - `unclassified`: nothing mapped.

Every reason is typed as `observed_fact` or `hypothesis`. The report and the dashboard show the block next to severity, never instead of it.

**When the rules were fixed.** The thresholds were written after seeing the wardbeck two-sensor incident structure, and before fox, harrison, wheeler and wilson were run with them. Results are therefore also reported without wardbeck.

## 7. Results (`scripts/evaluate_risk_assessment.py`, labels joined afterwards)

"Contains attack" means more than 10% of the incident's evidence is attack activity.

| Setup | Incidents | With attack | Severity | high_confidence_suspicious | insufficient_evidence | unclassified |
|---|---:|---:|---|---:|---:|---:|
| NetFlow only | 133 | 12 | 133 Low | 0 | 122 (11 with attack) | 11 (1) |
| NetFlow + AIT-ADS | 325 | 17 | 325 Low | 10 (7 with attack) | 102 (4) | 213 (6) |

| high_confidence_suspicious as a detector of attack incidents | Precision (95% Wilson CI) | Recall (95% Wilson CI) |
|---|---|---|
| All 5 test networks | 7/10 = 0.70 (0.40–0.89) | 7/17 = 0.41 (0.22–0.64) |
| 4 networks unseen when the rules were written | 6/8 = 0.75 (0.41–0.93) | 6/13 = 0.46 (0.23–0.71) |

What these numbers show:
- **NetFlow only.** The assessment honestly says "insufficient evidence" for almost everything, attack and benign alike. That is truthful, but it does not separate them.
- **With the second sensor:**
  - the main multi-stage intrusion of every test network is `high_confidence_suspicious`, with 2–5 techniques from 2–3 sensor families and 2–9 AIT attack phases;
  - these incidents hold 98% of the attack evidence (by alert count);
  - attack incidents carry 1.71 mapped techniques on average (NetFlow only: 1.33) and 2.6 AIT attack phases (NetFlow only: 0).
- **Errors:**
  - 3 benign incidents are flagged (600–3,800 alerts each). All three pair a NetFlow DNS-rule T1048 hypothesis with a Wazuh sudo event (T1548.003), which here is most likely routine administration. Two independent sensors agreeing that "something" is happening is not the same as agreeing on an attack.
  - The 6 missed attack incidents are tiny (1–40 alerts) with no mapped signature.
  - The flagged incidents also hold 49% of the benign alerts, because the large intrusion incidents absorb surrounding background. The category says "look here", not "everything inside is malicious".
- **Statistical caution.** n = 17 attack incidents across 5 networks. The intervals are wide, and this is not evidence of a general improvement in severity accuracy. It shows that a second, independent sensor turns "insufficient evidence" into a defensible "high-confidence suspicious" for the main intrusions, and that without it the system correctly declines to say so.

## 8. Domain shift and limitations

- Same testbed, same simulated company, one attack chain repeated per network. Results on AIT do not transfer to a real network without new calibration and a new census of signatures.
- IDS attack evidence comes from time windows plus attack IPs, so it is noisier than the flow labels.
- The risk rules are hand-fixed principles, not a learned model. No severity labels exist to learn from, so calling them "learned" would be false.
- O-4 cannot reach Medium or above on any of this data without analyst review. That is a property of the data and the policy, not a bug, and it was not changed.
- The knowledge table's DNS-name → T1048 mapping is weak (§4). Fixing it is a team decision for O-1/O-3.

## 9. Reproduce

```bash
# 1. IDS alerts -> one parquet per network (about 1 minute; totals 2,600,263 + 55,558)
python scripts/ingest_ait_ads.py --raw data/raw/ait/ads/ait_ads --out data/processed/ads --networks fox,harrison,russellmitchell,santos,shaw,wardbeck,wheeler,wilson

# 2. Dashboard-ready two-sensor runs with the risk block. NetFlow alerts are read (read only) from the
#    published runs in outputs/final_live; their alerts equal the study's OR runs (rf_score within 2e-16).
python scripts/run_two_sensor_pipeline.py --netflow-runs outputs/final_live --ads data/processed/ads \
    --labels data/raw/ait/ads/labels.csv --risk --platform-layout --out outputs/two_sensor_live
python scripts/run_platform.py --network wardbeck --runs outputs/two_sensor_live

# 3. The study numbers in section 7 (NetFlow only vs NetFlow + AIT-ADS)
python scripts/evaluate_risk_assessment.py --netflow-runs outputs/final_live \
    --two-sensor-runs outputs/two_sensor_live --labels data/raw/ait/ads/labels.csv --out outputs/risk_eval
```

Step 2 needs about 4 GB of memory on the four large networks. Evidence files are in `docs/research/severity_evidence/`.
