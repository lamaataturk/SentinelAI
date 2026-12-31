# Spec · Response Agent (rule-based policy)

**Owner:** Omar · **Tasks:** O-4 to O-6 · **Slides:** 12, 14

O-4 implements severity assessment in `sentinelai/response/response_agent.py`. O-5 adds the defensive catalogue in `sentinelai/response/recommendations.py`.

| | |
|---|---|
| **Goal** | Decide how serious an incident is, advise safely, and contain it on a simulated enforcement layer |
| **Observes** | Latest `IncidentUpdate`: evidence strength, stages reached, number of linked stages, which hosts are involved |
| **State** | Asset inventory and reviewed observations as input. Assessments already written are stored in shared memory. |
| **Decision policy** | Select the first matching severity rule and advisory recommendations for supported techniques. |
| **Actions** | Writes one `Assessment` for the latest incident version with rationale, evidence references, and recommendations for analyst review. Since 14 Dec 2026 (with a `ContainmentEngine`, as in `scripts/run_live.py`) it then also **acts**: catalogue actions written as `ContainmentAction` messages and applied to the **simulated** enforcement layer. |
| **Reads** | `IncidentUpdate` |
| **Writes** | `Assessment`, `ContainmentAction` |
| **Autonomy limit** | Acts automatically only on the simulated layer (tables in the shared-memory file): it never changes a real firewall, host or network. (In a live lab run started with `--respond firewall`, `run_capture.py`, not the agent, copies the block of the listed lab address to its own laptop's firewall.) Every action is reversible and logged with its reason and evidence; the analyst can undo any of them, and isolating a critical asset waits for the analyst's confirmation. Recommendations stay advice: `requires_human_approval` is always true. |

## Severity policy

The first applicable row decides severity.

| Rule ID | Condition | Severity |
|---|---|---|
| `SEV-CRITICAL-ASSET-EXPLOIT` | Strong Exploitation hypothesis and reviewed log evidence of successful exploitation tied to that alert and an affected critical asset | Critical |
| `SEV-MULTISTAGE-OBJECTIVE` | At least 3 linked stages, including Actions on Objectives with strong support in the same linked group | High |
| `SEV-STRONG-EVIDENCE` | At least one evidence-backed technique or stage with strong support | Medium |
| `SEV-MULTISTAGE-WEAK` | At least 2 linked stages and the strongest support is weak | Medium |
| `SEV-CORROBORATED-SCAN` (31 Dec 2026) | One source reached at least 10 different host and port targets on which **both** the scan rule and the Random Forest agree. Counts targets, not alerts, so repeating one alert changes nothing | Medium |
| `SEV-SINGLE-WEAK` | 1 alert with a weak technique or stage hypothesis | Low |
| `SEV-SINGLE-UNMAPPED` | 1 alert with no evidence-backed technique or stage hypothesis | Low |
| `SEV-LIMITED-EVIDENCE` | All other valid updates | Low |

A technique or stage contributes support when it cites an incident alert, a flow, or a raw log. A stage counts toward a linked group when it cites an alert in that group. Groups are the connected components of `link_reasons` among the incident's own alert IDs. At least two distinct cited alerts must support the group, and each stage counts once. Weak links can connect stages and are disclosed in the reasons. A strong stage in a separate component cannot raise the support of the linked group. Later stages are recorded as hypotheses.

## Scenario 1 severity decision (2 Dec)

Scenario 1's author wrote "High" for the web attack; the pipeline rated it Medium. Tracing the run:

* Detection/IDS: the attack alerts are IDS signatures (Wazuh, Suricata, AMiner). An IDS alert name alone is only "suspected" evidence (`sentinelai/investigation/knowledge.py`).
* Investigation: one incident holds the whole attack; all five techniques are **weak**; only Reconnaissance and Actions on Objectives have a stage hypothesis (each needs two independent alert types), both **weak**.
* Response: no strong finding, so `SEV-MULTISTAGE-OBJECTIVE` (High) cannot apply; 2 weakly supported linked stages give `SEV-MULTISTAGE-WEAK` = Medium.

**Decision: the policy stays as written.** The four quantities stay separate:

| Quantity | Where it lives | Scenario 1 attack |
|---|---|---|
| Evidence confidence | technique/stage `support`, incident `confidence` | weak techniques; incident confidence medium |
| Technique support | `candidate_techniques` | 5 weak, T1505.003 unmapped |
| Attack severity (true) | scenario ground truth `expected_severity` | High |
| Assessed severity / response priority | `Assessment.severity` | Medium on IDS evidence; High once reviewed |

Making weak IDS anomalies (for example "High entropy in DNS domain", a common false-positive source) produce High would break the rule that severity follows evidence, and even a relaxed "three weak linked stages" rule would not fire here (only two stages are supported). Instead the path to High is evidence: when an analyst confirms the WordPress exploit (`public_app_exploit_verified` + reviewed Exploitation evidence) **and** the DNS exfiltration (`alternative_exfiltration_verified` + reviewed Actions on Objectives evidence), the Investigation Agent writes version 2 and the unchanged policy rates it High (`SEV-MULTISTAGE-OBJECTIVE`). One of the two alone stays Medium (`SEV-STRONG-EVIDENCE`). Scenario 2 stays Low for every incident. The expectations are recorded in `EXPECTED[...]["expected_assessment"]` (`sentinelai/investigation/scenarios.py`) and checked in `tests/test_h7_end_to_end.py`.

## Asset importance
The default inventory covers the fixture network and sets `host:wordpress` to `high`. Supply an inventory as a mapping from network to asset keys (`host:<lowercase hostname>` or `ip:<address>`) and importance labels. Only an asset explicitly marked `critical` is eligible for the Critical rule. Its ID must be present among the incident entities.

For Critical, pass a reviewed `ExploitationConfirmation(alert_id, asset, raw_log_ref)` for the applicable incident version. The alert must already support a strong Exploitation hypothesis. The confirmation records the affected asset and a `raw_log:` reference the caller can resolve. This preserves the distinction between strong evidence of an exploit attempt and evidence of successful exploitation.

For the orchestrator adapter, pass confirmations as `exploitation_confirmations={(incident_id, version): [confirmation]}` when constructing `ResponseAgent`. An assessment records one decision per incident version, so new evidence belongs in a new incident version.

## O-5 defensive recommendation catalogue

Each supported technique in the catalogue can contribute one recommendation. Weak support prompts corroboration. Strong support prompts evidence preservation and a focused review. The reason names the technique and support level and cites up to three supporting references, reviewed logs first. A repeated technique uses its strongest evidence. Unmapped candidates, unknown technique IDs, and candidates without observational evidence are omitted.

| Technique | Analyst review | Primary reference |
|---|---|---|
| T1595 Active Scanning | Monitoring authorization and externally exposed services | [MITRE Active Scanning](https://attack.mitre.org/techniques/T1595/) |
| T1190 Exploit Public-Facing Application | Request history, service exposure, and patch status | [MITRE Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) |
| T1505.003 Web Shell | Unexpected web files and web-server process records | [MITRE Web Shell](https://attack.mitre.org/techniques/T1505/003/) |
| T1059 Command and Scripting Interpreter | Process, account, and administration records | [MITRE Command and Scripting Interpreter](https://attack.mitre.org/techniques/T1059/) |
| T1048 Exfiltration Over Alternative Protocol | Outbound traffic and approved transfer routes | [MITRE Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/) |
| T1548.003 Sudo and Sudo Caching | Approved maintenance, authentication records, and elevated access | [MITRE Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/) |

The agent writes each entry with `requires_human_approval: true` and keeps the assessment in `pending` review. The Reporting Agent displays it as a suggested action with a reason. The Response Agent has no execution path for those actions.

## Containment on the simulated layer (14 Dec 2026)

Before this change SentinelAI was **advice only**. Now, after the severity decision above (which is **unchanged**: same rules, same evidence requirements, `tests/test_containment.py::test_containment_does_not_change_severity_or_recommendations`), the Response Agent acts automatically on a simulated enforcement layer, with human override. Code: `sentinelai/response/containment.py` (catalogue, planning, analyst undo / confirmation, report) and `sentinelai/response/enforcement.py` (the simulated layer).

### Fixed action catalogue

Actions are cumulative: a higher severity also takes the actions of the lower ones. Targets come from the alerts that the incident's evidence-backed techniques cite, and every action cites those alerts.

| Severity | Action | Target | When | Catalogue rule |
|---|---|---|---|---|
| Low | `log_only` | none | always | `CONTAIN-LOW-LOG` |
| Low | `raise_monitoring` | hosts and sources named by an evidence-backed technique | at least one technique with weak or strong support (non-disruptive) | `CONTAIN-LOW-WATCH` |
| Medium | `raise_monitoring` | affected host (dst of T1190 / T1505.003 / T1059 / T1548.003 alerts, src of T1048 alerts; else the incident's most frequent source) | always | `CONTAIN-MEDIUM-MONITOR-HOST` |
| Medium | `rate_limit_dns` | src of the T1048 alerts | T1048 supported | `CONTAIN-MEDIUM-RATE-LIMIT-DNS` |
| High | `block_ip` | src of the T1595 / T1190 alerts (never the affected host itself) | T1595 or T1190 supported | `CONTAIN-HIGH-BLOCK-SOURCE` |
| High | `isolate_host` | affected host | post-exploitation technique (T1505.003, T1059, T1548.003, T1048) supported, or no source to block | `CONTAIN-HIGH-ISOLATE-HOST` |
| Critical | `isolate_host` + `alert_immediately` | affected host; page the on-call analyst | always (plus `block_ip` as for High) | `CONTAIN-CRITICAL-ISOLATE-HOST`, `CONTAIN-CRITICAL-PAGE` |

At most three targets per action type.

**Live capture only, for the one device named with `--only` (31 Dec 2026).** `CONTAIN-LIVE-BLOCK-SOURCE` blocks it automatically when that device causes a corroborated scan rated Medium or higher. With weaker evidence `CONTAIN-LIVE-PROPOSE-BLOCK` only proposes the block, and an administrator approves or declines it. Before, five alerts of any kind were enough. The list of devices that may be blocked did not change.

### From Low to higher: reviewed evidence

On the AIT test networks almost every incident is rated Low from detector evidence alone, because detector alerts only ever give *weak* technique support. The exception is a corroborated scan (Medium). The policy stays evidence-based and unchanged; two things now happen for Low incidents:

1. **Watch.** A Low incident with an evidence-backed technique also gets `CONTAIN-LOW-WATCH`: full-detail monitoring of the hosts and sources the technique names, so the evidence needed to decide is collected. Nothing is blocked, isolated or slowed.
2. **Confirm.** After checking the real log behind an alert, the analyst confirms the technique on the dashboard (*Containment* page → pick the incident → *Raise the severity with reviewed evidence*), with `POST /api/incidents/{id}/evidence`, or with `scripts/apply_reviewed_evidence.py`, naming that log as a `raw_log:` reference (and optionally a second, independent log for the Kill Chain stage). It is stored as an analyst-verified `EvidenceObservation` (`sentinelai/platform/review_escalation.py`), the route the O-3 mapper already uses for strong support. The Investigation Agent re-investigates the network, the technique becomes strong, a new incident version is written, this unchanged policy re-rates it, and containment escalates by itself. A running replay picks the evidence up on its next wake-up (≤ 0.5 s); for a finished run the API or the script applies it at once.

| Confirmed | New severity (policy unchanged) | Containment added |
|---|---|---|
| One technique (e.g. T1048 with the DNS server log) | Medium, `SEV-STRONG-EVIDENCE` | monitoring of the host, DNS rate limit (T1048) |
| Three linked stages including Actions on Objectives (e.g. T1190 + exploitation log, T1059 + command log, T1048 + egress log) | High, `SEV-MULTISTAGE-OBJECTIVE` | block the source, isolate the host |
| Exploitation of an asset marked `critical`, with an `ExploitationConfirmation` | Critical | isolate (after the analyst confirms) and page |

A scan (T1595) only becomes strong when its source is declared outside the network (`--external-sources`); a confirmed scan from an internal or undeclared source stays weak by design, and the dashboard says so.

Shown on a copy of the fox replay (14 Dec 2026), with references labelled `DEMO-not-reviewed` because nobody looked at the logs: confirming T1048 on one DNS alert of the main incident `inc-fox-77b7075fdda3` (54,334 alerts) wrote version 120, rated **Medium** (`SEV-STRONG-EVIDENCE`) instead of Low, and the containment step added monitoring and a DNS rate limit for `172.17.130.196`, in 50 s (re-investigation of 56,788 alerts and the report). `tests/test_review_escalation.py` checks the same path on synthetic flows.

### Simulated enforcement layer

Tables in the shared-memory file: `sim_containment` (the containment table: one row per action, active / held / reverted), `sim_firewall_rules` (mock firewall: isolation, perimeter blocks, DNS rate limits, monitoring; every rule text starts with `SIMULATED`), `sim_blocklist` (mock blocklist), `sim_notifications` (simulated pages) and `sim_containment_log` (every message applied). The layer is a projection of the `ContainmentAction` messages: `SimulatedEnforcement.rebuild(memory)` recreates it, applying a message twice changes nothing.

### Human override

* **Undo** (dashboard page *Containment*, or `POST /api/containment/{action_id}/undo`): writes an analyst `ContainmentAction` with operation `revert` that cites the action it undoes, and removes the simulated rule / blocklist entry. An undone action is **never re-applied automatically** for that incident, also not by a later incident version.
* **Critical assets**: isolating a host whose `ip:<address>` is `critical` in the asset inventory, or any host of an incident that contains a `host:<name>` marked `critical` (a host name cannot be tied to an IP from flow data, so this is conservative), is written as `hold` and applied only when the analyst confirms (`POST /api/containment/{action_id}/approve`) or declines it (undo).

### Containment report

`containment_report(memory, incident_id)`: what was detected (alerts, time span, hosts, techniques), the severity and why (policy rule and reasons), every action with its time, operator, reason and evidence, and how to undo each. Every line cites the message it comes from. It is shown on the dashboard, served by `GET /api/incidents/{id}/containment`, written to `reports/containment-<incident>.md` by `scripts/run_live.py`, and added to the Reporting Agent's report as section 12 when the incident has actions.

## Integration

```python
from sentinelai.response.response_agent import ResponseAgent

response_agent = ResponseAgent()
# Pass response_agent into the existing Orchestrator.

# With containment on the simulated layer (live mode):
from sentinelai.response.containment import ContainmentEngine
from sentinelai.response.enforcement import SimulatedEnforcement
acting_agent = ResponseAgent(containment=ContainmentEngine(SimulatedEnforcement(db_path), inventory))
```

Without a `ContainmentEngine` (the default) the agent only advises, exactly as before.

`ResponseAgent.run(message, memory)` is the orchestrator entry point. It uses the latest stored incident version, writes a contract-valid `Assessment`, and reuses the existing record on retries. The pure `assess_severity(incident, ...)` and `recommendations_for(incident)` functions can be used in tests or offline analysis. The catalogue applies when a new assessment is written. Existing assessments retain their recorded recommendations and review decisions.

The Response Agent skips old updates when a newer version is already queued. Reporting's handling of historical assessments and report requests across orchestrator restarts still depends on the platform.

## Tests
Run the Response Agent checks from the repository root.

```bash
python -m unittest discover -s tests -p "test_response_*.py" -v
python scripts/check_contracts.py
```

Containment is covered by `tests/test_containment.py` (catalogue against the fixtures, simulated tables only, idempotence, Low = log only, critical asset waits for confirmation, undo and its log, never re-applied, rebuild, severity unchanged, report and Reporting section) and `tests/test_live_api.py` (undo / confirm over the API). O-6 is covered by `tests/test_response_severity.py`. It checks all seven policy rules, exact repeatability under reordered or duplicated evidence, the evidence and linkage needed for High, and the asset, log, and incident-version checks needed for Critical. The existing integration checks cover assessment persistence, report generation, and human approval for recommendations.
