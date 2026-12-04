# Investigation Agent evaluation (final validation, 4 Dec 2026)

The question is not whether the agent runs. It is whether its investigations are accurate, backed by evidence, traceable, and useful to an analyst. Each statement below is one of two kinds:

* **measured**: produced by a script, with the command given;
* **analyst assessment**: a judgement, marked as such.

## 1. Method

**Data.** The four agents were re-run from scratch on 4 Dec, starting from the retrained Detection bundle, on the five test networks and santos (validation). The runs were written to `outputs/phase3/live_<network>/` (`outputs/phase4_repro/run_all.sh`). Labels were dropped before the Detection Agent.

| Script | What it checks |
|---|---|
| `scripts/verify_four_agent_integration.py` | the 20 Phase 3 integrity checks per run (IDs, scores, references, restart, agent failure, missing evidence, read-only) |
| `scripts/evaluate_investigation_agent.py` (new) | the Investigation Agent's output, in two groups (below) |
| `scripts/evaluate_evidence_links.py` (Phase 3) | alert-to-finding link accuracy against labels, plus two naive linkers |

`evaluate_investigation_agent.py` reads each run database read-only and runs the investigation workflow on the latest version of every open incident. Its checks fall into two groups:

* **Label-free:** does every claim rest on stored evidence?
  * Detection fields survive into incidents, assessments and reports.
  * Every workflow statement has references that resolve.
  * Statement kinds are used correctly.
  * No statement claims telemetry that flows do not contain.
  * Technique evidence stays inside the incident.
  * Reports equal the stored messages.
* **Label-based:** AIT labels are joined only after the agents have run.
  * Incident purity and fragmentation.
  * Attack steps covered.
  * Whether each technique's evidence carries the attack step the technique describes.

```
.venv\Scripts\python.exe scripts\evaluate_investigation_agent.py
.venv\Scripts\python.exe scripts\evaluate_evidence_links.py --networks fox harrison wardbeck wheeler wilson santos --out outputs\phase4\links
```

Outputs, git-ignored: `outputs/phase4/investigation_agent/` (`per_network.csv`, `per_incident.csv`, `investigation_agent_eval.json`) and `outputs/phase4/links/`.

**What the labels cannot validate.** AIT labels are per flow and name the attack step. They do not say which incident an alert "should" belong to. The evaluation therefore uses purity and fragmentation, not a grouping accuracy. Techniques are judged only where a technique maps to known steps: T1048 → data exfiltration; T1595 → host discovery, service scan, dirb, wpscan, DNS brute force.

## 2. Four-agent integration on six networks (measured)

| Network | Alerts | Incidents | Outside any incident | Findings | Integrity checks | DB SHA-256 unchanged | Phase 3 (alerts / incidents) | 2 Dec published run |
|---|---:|---:|---:|---:|---|---|---|---|
| fox | 107,778 | 35 | 7,130 | 178 | 20/20 | yes | 107,775 / 36 | **identical** |
| harrison | 114,202 | 15 | 24,302 | 114 | 20/20 | yes | 114,201 / 15 | **identical** |
| wardbeck | 72,846 | 28 | 7,746 | 114 | 20/20 | yes | 72,847 / 27 | **identical** |
| wheeler | 177,964 | 23 | 11,645 | 133 | 20/20 | yes | 177,717 / 23 | **identical** |
| wilson | 139,669 | 32 | 2,217 | 276 | 20/20 | yes | 139,624 / 32 | **identical** |
| santos | 53,029 | 23 | 0 | 121 | 20/20 | yes | 53,029 / 23 | n/a |

The real-data tests (`SENTINELAI_REAL_DATA=1 pytest tests/test_phase3_real_data.py`) gave 4 passed.

**Why the counts differ from Phase 3 (investigated, not forced).** The retrained Detection bundle reproduces the published M-6 confusion counts exactly (RF TP 337,422 / FP 86,639 / FN 28,388 / TN 1,893,101). It produces 612,459 test alerts, which is the hybrid-OR count of M-6 and of the 2 Dec integration run (`docs/integration_checklist.md`). Every per-network alert, incident and outside-incident count of that run is reproduced exactly.

Phase 3's live runs total 612,164 alerts (295 fewer). They were produced with a bundle retrained on another machine, using the Linux `.venv/bin/python` commands in `phase3_evaluation.md` §9. *Hypothesis (not tested here):* the difference comes from platform or library differences in Random Forest training. The difference is 0.05% of alerts. Every check holds on both sets, and the 7,130 / 24,302 / 7,746 alerts outside incidents match on fox, harrison and wardbeck.

**Fox database incident.** The database Phase 3 rebuilt is not on this machine, so it cannot be compared byte for byte. What can be verified:

* The fox run regenerated here is deterministic: its alert IDs are hashes of flow IDs, checked for all 107,778 alerts.
* All 20 checks pass.
* Its schema is `messages`, `platform_meta`, `human_reviews`, as created by the pipeline.
* The published fox database (`outputs/final_live/fox`, 3 Dec) and every other `final_live` database are unchanged: their timestamps are the same as before Phase 4.

Phase 3's own record of the incident stands as written: an accidental overwrite of a fresh run output, which was deleted and re-run.

## 3. Evidence preservation (measured, label-free)

Across the six networks, 665,488 alerts, 156 open incidents and their assessments and reports had **0 failures** on the following checks.

**Alerts:**
* flow reference resolves;
* `first_seen` equals the flow's start time;
* the alert's network equals the flow's;
* every RF or hybrid alert carries its score;
* every rules or hybrid alert carries its rule hits.

**Incidents:**
* the network is correct;
* no incident holds another network's alert;
* the time span contains all of its alerts;
* `entities.ips` keeps every alert source IP.

**Messages:**
* every assessment cites only evidence of its own incident version;
* no alert is in two open incidents;
* no incident version has two assessments.

The integrity checks also confirm that stored RF scores equal the bundle recomputed on the flow (maximum difference 2.2e-16), and that rule references equal rule hits.

## 4. Investigation quality (measured, label-free)

`investigate_incident` was run on all 156 open incidents (2,131 statements).

| Check | Result |
|---|---|
| statements whose evidence references do not resolve | **0** (after the fix below; 2 on fox before) |
| hypotheses that name an ATT&CK technique or Kill Chain stage | 0 |
| statements claiming DNS query names, payloads, processes, logins, user accounts or files | 0 |
| findings presented as facts or detections | 0 |
| incidents declaring DNS, endpoint, authentication, process and payload telemetry as unavailable | 156 / 156 |
| incidents with all ten steps, facts, detections, timeline and missing-evidence list | 156 / 156 |
| workflow summaries rated "low" uncertainty | 0 |
| machine-written analyst conclusions | 0 |
| workflow time per network (all incidents) | 2.7-7.4 s |

**Defect found and fixed.** The cross-host statement ("N hosts show behavioural findings within one hour of the incident") carried no evidence references, so an analyst could not see which findings it meant. It occurred in 2 fox incidents. It now cites the findings (`sentinelai/investigation/workflow.py`). Regression tests: `tests/test_investigation_agent_eval.py`.

**Uncertainty is informative (measured with labels).**

| Workflow uncertainty | Incidents | Attack-majority (≥ 90% attack alerts) | Mixed | Benign (≤ 10% attack alerts) |
|---|---:|---:|---:|---:|
| medium | 20 | 8 | 7 | 5 |
| high | 136 | 1 | 0 | 135 |

"Medium" needs two independent sources to agree on the same flows. It covers 8 of the 9 attack-majority incidents. "High" is almost only benign incidents.

## 5. Incident grouping (measured with labels)

| | fox | harrison | wardbeck | wheeler | wilson | santos |
|---|---:|---:|---:|---:|---:|---:|
| open incidents | 35 | 15 | 28 | 23 | 32 | 23 |
| attack-majority / mixed / benign | 1 / 1 / 33 | 1 / 0 / 14 | 2 / 2 / 24 | 1 / 2 / 20 | 1 / 1 / 30 | 3 / 1 / 19 |
| attack alerts in an incident | 66,725 / 66,727 | 68,007 / 91,111 | 19,548 / 19,550 | 109,282 / 109,282 | 54,871 / 54,968 | 18,782 / 18,782 |
| share in the largest attack incident | 78% | 100% | 77% | 82% | 61% | 68% |
| benign alerts inside attack-majority incidents | 878 | 2,938 | 2,192 | 2,785 | 2,176 | 377 |
| alert-weighted purity | 0.85 | 0.97 | 0.73 | 0.87 | 0.83 | 0.75 |
| attack steps: in flows / alerted / in incidents | 22 / 22 / 22 | 20 / 15 / 14 | 39 / 38 / 38 | 15 / 8 / 8 | 14 / 13 / 12 | 37 / 37 / 37 |

Reading:

* **Related activity is kept together, in two parts.** On every network except harrison, the attack splits the same way (`per_incident.csv`):
  * one **intrusion incident** with the scans, exploitation and command steps: 90-98% attack alerts, for example `inc-fox-77b7075fdda3` with 21 attack steps;
  * one separate **exfiltration incident**: "mixed", with 22-35% attack alerts.

  The exfiltration incident is diluted by the same hosts' benign DNS, which resembles the tunnel. *Hypothesis (not measured here):* the two parts are not linked because exfiltration and intrusion are not within 45 minutes on a shared host, and a Rule 5 long-gap join needs a Kill Chain order that flow alerts do not provide. (Measured later the same day; confirmed in §12.3: the exfiltration incident precedes the intrusion by 10.5-55 h.) On harrison no exfiltration incident exists, because its exfiltration is filtered as routine. The six incidents in which T1048 has matching evidence (section 7) are exactly these exfiltration incidents. The remaining attack incidents are small (1-596 alerts).
* **Unrelated alerts that get combined** are a small share of the attack incidents: 377-2,938 benign alerts against tens of thousands of attack alerts. They come from the same hosts in the same period (e.g. benign DNS of the exfiltrating host).
* **Benign-only incidents dominate the count**: 121 of 133 on the test networks. They come from detector false positives, mostly large benign DNS, not from wrong grouping: the Investigation Agent groups the alerts it receives.
* **Missed related activity:**
  * harrison: 23,104 alerted attack flows are filtered as routine (exfiltration below the size rule, documented);
  * attack steps never alerted: harrison 5, wheeler 7, wilson 1, wardbeck 1. That is a detection gap, which grouping cannot repair.
* "Link confidence" `high` means no weak link. It says nothing about whether the incident is an attack: 19 of the 22 high-link-confidence incidents are benign. The dashboard badge was renamed from "Confidence" to "Link confidence" so it is not read as attack confidence.

## 6. Alert-to-finding correlation (measured with labels; all six networks)

| Relation / level | Links | Consistent with labels |
|---|---:|---:|
| direct / strong | 317,208 | 99.7% |
| same host and time / strong | 20,393 | 96.5% |
| same host and time / moderate | 412 | 77.2% |
| same host and time / weak | 824 | 17.1% |
| target host and time / weak | 56,410 | **4.4%** |
| candidates the model rejected | 31,636 | 6.1% |

Comparison with a naive linker (same host, ± time margin, no service, hub or category checks): 338,837 links, 99.3% consistent.

* The model's **strong** links are as reliable as that naive linker.
* Its added value is separating levels. The strength label tracks reliability monotonically, from 99.7% down to 4.4%, and the candidates it rejects are almost all wrong (6.1% consistent).
* **Weak links are mostly wrong.** They are always shown as weak and never raise severity. The workflow's "behaviour independently flagged" hypothesis uses only direct links. An analyst should treat weak links as leads only.

Per network, overall link consistency ranges from 0.55 (wardbeck, many weak target-host links) to 0.99 (wilson).

## 7. ATT&CK mapping (measured)

**Label-free:**
* 149 candidate techniques; every one has alert evidence inside its incident;
* none is `strong` on detector or IDS evidence alone;
* no Kill Chain stage is hypothesised.

**Against labels:**

| Technique | Incidents | Evidence alerts carrying a matching step | Incidents with any matching step |
|---|---:|---:|---:|
| T1595 Active Scanning (weak) | 8 | 220,217 / 221,002 (**99.6%**) | 8 / 8 |
| T1048 Exfiltration over alternative protocol (weak) | 141 | 82,511 / 220,846 (**37.4%**) | **6 / 141** |

T1595 is well supported. T1048 is the main unsupported hypothesis: 135 incidents carry a weak T1048 without a single exfiltration flow. These are hosts with large but benign DNS, under the agreed `dns_rule_match="any"` setting (Omar's decision 2, `docs/frameworks/o3-mapper.md`). It stays weak, adds no stage and does not raise severity, so every one of these incidents is Low. It is still a hypothesis the analyst will usually reject. The original `"all"` setting and the DNS-only size rule (`phase4_decisions.md` §3) are the two levers. Both are owner decisions and were not changed here.

## 8. Reporting (measured)

The six main incident reports (one per network) were checked:

* the incident, version and assessment IDs, severity and technique list equal the stored messages;
* every alert ID mentioned belongs to the incident;
* the evidence CSV has exactly one row per incident alert;
* every claim line in sections 1-8 carries an `[Incident: …]`, `[Assessment: …]` or alert reference;
* sections 8 (uncertainty and missing evidence), 9 (benign explanations) and 10 (human review) are present.

Result: **6 / 6 consistent, 0 untagged claim lines.** Only the main incident of each network gets a report in these runs (`--reports main`). Other incidents get one on request from the dashboard.

## 9. Analyst assessment (qualitative, from the dashboard on the real fox run)

The dashboard API was run in live mode on `outputs/phase3/live_fox` (port 8010). All seven pages, all eight incident tabs and both findings views rendered with no errors (Streamlit AppTest against the real API). For the main fox incident, an analyst can answer:

1. what happened: alert types in order, possible T1048/T1595 (weak), no stage;
2. which hosts: 172.17.130.196 and others, with counts;
3. which alerts: paged, with RF score and rule;
4. what was unusual: 6 findings on incident hosts, typed as model observations;
5. how strong the links are: per relation and level;
6. what supports it: every statement has evidence references;
7. what is uncertain: "medium", with reasons, and unavailable telemetry is listed;
8. what to check next: the hypotheses list, each with a "Check:" line.

The incident is labelled "Possible incident, not confirmed", and severity is Low. Behavioural findings are never shown as alerts or verdicts.

*Assessment:* the record is traceable and honest about its limits. It is long for very large incidents, and its technique hypotheses (T1048) are often wrong on benign DNS. That is the main thing an analyst would have to work around.

## 10. Conclusions

* **Working and verified:**
  * evidence is preserved end to end;
  * every workflow statement is traceable (after one fix);
  * kinds of knowledge are kept apart;
  * unavailable telemetry is declared, and no statement claims it;
  * uncertainty discriminates attack from benign incidents;
  * reports equal the stored messages;
  * strong correlations are reliable;
  * six networks pass 20/20 integrity checks with unchanged databases.
* **Unreliable, and documented rather than hidden:**
  * weak target-host links (4.4% consistent);
  * T1048 on benign DNS (6 of 141 incidents have exfiltration);
  * 121 benign-only incidents from detector false positives;
  * the attack split over 2-4 incidents by time gaps;
  * harrison's exfiltration filtered as routine;
  * attack steps that no detector alerts.
* **Not measurable with this data:**
  * whether an analyst would reach the right conclusion faster (no user study);
  * grouping accuracy against a reference grouping (AIT labels steps, not incidents);
  * anything needing DNS names, payloads or host logs.

## 11. Remaining limitations

1. Flow records only. Exfiltration and techniques are inferred from sizes, counts and ports, and every incident stays Low under the agreed policy.
2. T1048 is hypothesised on most benign large-DNS incidents (`dns_rule_match="any"`, an owner decision).
3. Weak target-host links are mostly wrong and are shown only as leads.
4. Benign-only incidents (121 / 133 on test) reflect the detector's false positives on benign DNS.
5. Harrison's exfiltration (about 397 bytes) is below the size rule, and 23,104 of its alerted attack flows are filtered as routine.
6. The 45-minute link window splits the attack into 2-4 incidents. A Rule 5 long-gap join exists but needs Kill Chain order, which flow alerts do not give.
7. Phase 3's alert counts came from a bundle trained on another machine. This document uses the reproduced counts, which match the 2 Dec published run.

## 12. Final validation (4 Dec 2026, later the same day)

### 12.1 What each metric can and cannot show

| Metric | Ground truth | Status |
|---|---|---|
| evidence preservation, reference resolution, report consistency, duplicates | the stored messages and the feature files themselves | **exact**: a failure is a defect by definition |
| unsupported statements, forbidden telemetry claims, kind misuse, weak-link wording | the record's own references, plus fixed text patterns | **exact for what the patterns cover**: a claim phrased differently would not be caught (pattern list in the script) |
| alert-to-finding link consistency | AIT per-flow step labels on both ends | **proxy**: "both sides carry the same attack step" is consistency, not proof that the link is causal |
| incident purity, fragmentation, steps covered | AIT per-flow labels | **proxy**: AIT labels steps, not incidents, so there is no reference grouping; purity also depends on what the detector alerted |
| technique support (T1048, T1595) | the step-to-technique mapping in the script | **proxy**: defined only for these two techniques |
| benign incident generation | per-flow labels of incident alerts | **exact count**; its cause is traced in 12.5 |
| uncertainty usefulness | purity of the incident | **proxy** |
| analyst usefulness, time to conclusion | none (no user study) | **not measured** |

**Methodology change from the first version.** Three counters were added:
* findings reached only by weak links;
* weak links presented without their level;
* behavioural support claimed from weak links alone.

All earlier counters are unchanged, and re-running gives identical values for them (`outputs/phase4/investigation_agent_final/`).

### 12.2 Weak correlations (defect found and fixed)

**Where weak target-host links can and cannot act** (traced in the code and on the six runs):

| Can weak links … | Answer | Why |
|---|---|---|
| change incident grouping? | no | `correlation.py` reads only alerts |
| change severity? | no | the Response Agent reads only IncidentUpdates |
| set a finding's `incident_refs`? | no | built from the incident's own alerts on the finding's flows (direct) |
| raise the workflow's uncertainty to "medium"? | no | that needs hybrid alerts or a direct link |
| feed hypotheses? | no | 0 hypotheses cited weak-only findings |

**What was misleading.**
* 54 findings, in 35 incidents, entered investigation records only through weak links. Their statement said "a host linked to the incident's alerts" without the level.
* 28 incidents reported behavioural support "single-window" based only on such links. (This count comes from a trace over each record's linked-findings list, which shows at most 20 findings.)

Weak target-host links agree with the labels 4.4% of the time, so that wording presented a 4%-reliable lead as support.

**Fix** (`investigation/workflow.py`):
* such findings now say "linked to the incident's alerts by weak link(s) only. A weak link is a lead to check, not evidence that the finding is related." and carry `strongest_link`;
* behavioural support is "weak links only" when nothing stronger exists.

Weak links are still shown, because they are legitimate leads. After the fix, on all six networks: 0 weak links presented without their level, and 0 support claimed from weak links alone. Regression test: `test_weak_links_alone_are_named_and_never_count_as_behavioural_support`.

### 12.3 Attack fragmentation (behaving as designed; not changed)

On all five networks that have an exfiltration incident, that incident **precedes** the intrusion incident. It starts at the beginning of the capture, and AIT labels DNS exfiltration from the first hours. It ends 10.5 h (wilson), about 24 h (fox, wheeler), 27 h (santos) or 55 h (wardbeck) before the intrusion starts. The two incidents share 1-2 hosts.

Why no rule joins them:
* Rule 3 links only within 45 minutes.
* Rule 5 (long-gap join, ≤ 24 h) requires Kill Chain stages, and no incident has any. Even with stages, the order is reversed: exfiltration before reconnaissance.
* A host-only join is not justified. Between 18 and 28 incidents share a host with each intrusion incident, and only one of them is the related exfiltration incident (4-5%, the same reliability as a weak link).

The split is kept, and it is documented as a limitation. A future join needs evidence that flows do not provide, for example DNS logs that tie the tunnel to the compromised host.

### 12.4 DNS, T1048 and harrison (measured; no decision changed)

* **T1048's evidence** is the size rule on port-53 alerts (the mapper already ignores non-DNS ports). 36-40% of those alerts are exfiltration; the rest are "benign DNS", and on harrison 0 of 2,873 are exfiltration.
* **`dns_rule_match="all"` would remove T1048 entirely.** `R-DNS-VOLUME-HIGH` fired 0 times on all six networks at its tuned threshold (1,000), so no alert carries both rules, and the 6 real exfiltration incidents would lose it too.
* **Harrison's exfiltration is not separable by size.** Its exfiltration flows are 394-403 bytes (10th-90th percentile of the 5-minute host mean), against a 450-byte rule. Harrison's benign DNS has a 90th percentile of 398 bytes. On the other networks the exfiltration median is 459-550 bytes. No size threshold can catch harrison's exfiltration without also flagging at least 10% of its benign DNS, and harrison is a test network, so tuning on it is not allowed.

### 12.5 Benign-only incidents (traced to the Detection Agent's output)

The 121 benign-only test incidents (51,938 alerts):

| Alert type in benign-only incidents | Alerts | Share |
|---|---:|---:|
| rules: `R-DNS-LARGE-QUERY` on HTTPS | 43,791 | 84.3% |
| rules: `R-DNS-LARGE-QUERY` on DNS | 5,262 | 10.1% |
| rules: `R-DNS-LARGE-QUERY` on HTTP / other | 2,858 | 5.5% |
| Random Forest (any port) | 18 | 0.0% |

102 of the 121 incidents are dominated by the size rule firing on HTTPS flows of hosts whose recent DNS was large (decision 3's host-level scope). The Random Forest contributes almost nothing.

**What-if, in memory** (`scripts/research_dns_rule_incidents.py`; the same correlation code, with alerts whose only reason is the size rule on a non-DNS port removed; no database written):

| Test networks | Current | Size rule on port 53 only |
|---|---:|---:|
| alerts | 612,459 | 483,380 |
| benign alerts inside incidents | 240,986 | 115,623 |
| **benign-only incidents** | **121** | **148** |
| attack-majority incidents | 6 | 6 |
| attack alerts removed | | 4,115 (0.9%) |

Restricting the rule halves the benign alerts an analyst sees, but it does **not** reduce benign-only incidents. Without the HTTPS alerts that bridged them, the remaining benign DNS alerts split into more incidents. The incident count is driven by benign hosts whose DNS exceeds an absolute 450-byte mean, the same cause as the false T1048 hypotheses.

**Research recommendation (detection, future work; not implemented):**
* compare DNS size with each host's own history instead of an absolute threshold;
* require the size pattern to persist, as a tunnel does, before alerting;
* add resolver logs, which would give query names and lengths;
* tune any of these on the non-test networks only.
