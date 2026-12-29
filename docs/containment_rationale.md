# Containment: why each action fits its severity and technique

**Owner:** Omar (Response Agent) · **Code:** `sentinelai/response/containment.py`, `sentinelai/response/enforcement.py` · **Spec:** `docs/specs/4_response_agent.md`, section "Containment on the simulated layer"

This page explains the reasoning behind the containment catalogue. It does not change it. Every rule, constant and limit below is quoted from the code or the spec named above; there are no measured numbers on this page.

## 1. Where containment sits

1. The Investigation Agent writes an `IncidentUpdate` with candidate ATT&CK techniques, each with support `strong`, `weak` or `unmapped` and the alerts it cites.
2. The Response Agent rates severity with the seven-rule policy. **Containment never changes that rating** (`tests/test_containment.py::test_containment_does_not_change_severity_or_recommendations`).
3. The `ContainmentEngine` then picks actions from a fixed catalogue, using two inputs only: the severity, and the techniques that have evidence (support `strong` or `weak` **and** at least one cited alert inside the incident). Unmapped techniques and techniques without an in-incident alert are ignored.
4. Each action is written as a `ContainmentAction` message and applied to the **simulated** enforcement layer.

Two design rules shape the whole catalogue:

* **Proportionality.** The more severe and the better evidenced the incident, the more disruptive the action. Disruption grows step by step: record, then slow, then block, then cut off.
* **Cumulative.** A higher severity also takes the actions of the lower ones, so escalation only ever adds actions.

## 2. The catalogue, row by row

| Severity | Action | Target | When | Catalogue rule | Why it fits |
|---|---|---|---|---|---|
| Low | `log_only` | none | always | `CONTAIN-LOW-LOG` | Low means the evidence is weak or a single alert. Acting on the network would mostly hit innocent traffic, so the incident only goes to the analyst queue. |
| Low | `raise_monitoring` | hosts and sources named by an evidence-backed technique | at least one technique with evidence | `CONTAIN-LOW-WATCH` | Non-disruptive: nothing is blocked or slowed. It records full detail of the hosts the evidence points at, which is exactly what the analyst needs to confirm or dismiss the incident. |
| Medium | `raise_monitoring` | the affected host | always | `CONTAIN-MEDIUM-MONITOR-HOST` | Medium means there is strong evidence for one finding, or several weakly linked stages. Watching the affected host closely is justified; cutting it off is not yet. |
| Medium | `rate_limit_dns` | the host sending the T1048 traffic | only when T1048 has evidence | `CONTAIN-MEDIUM-RATE-LIMIT-DNS` | T1048 (exfiltration over an alternative protocol) is the one technique where data may be leaving right now. Rate-limiting DNS to 10 queries per minute slows the leak but keeps normal name lookups working, so the cost of a false alarm stays small. |
| High | `block_ip` | the source of T1595 / T1190 activity | T1595 or T1190 has evidence | `CONTAIN-HIGH-BLOCK-SOURCE` | High needs three linked stages including strongly supported actions on objectives: the attack is real and has progressed. Blocking the scanning or exploiting address at the perimeter stops further attempts from it. The code never blocks an address that is also the affected host (the victim is not "the attacker"). |
| High | `isolate_host` | the affected host | a post-exploitation technique (T1505.003, T1059, T1548.003, T1048) has evidence, or there is no source to block | `CONTAIN-HIGH-ISOLATE-HOST` | These techniques mean the attacker is already on the host (web shell, commands, root via sudo, data leaving). Blocking one outside address is not enough then; the host itself is cut off, leaving analyst access only. |
| Critical | `isolate_host` | the affected host | always | `CONTAIN-CRITICAL-ISOLATE-HOST` | Critical requires reviewed log evidence of successful exploitation of an asset marked critical. Isolation is the strongest containment in the catalogue. |
| Critical | `alert_immediately` | on-call analyst | always | `CONTAIN-CRITICAL-PAGE` | A critical incident should not wait in a queue; a (simulated) page is written. |

Critical also takes `block_ip` of the source, as for High.

**Live lab only:** `CONTAIN-LIVE-BLOCK-SOURCE` can take `block_ip` at any severity. It is off by default and is switched on with `scripts/run_capture.py --respond block` or `firewall`. It needs 5 alerts (default) from one source that an evidence-backed technique names, and the source must be the lab address the operator listed. It fits because the target is known in advance, the block is reversible, and a repeating source should not have to wait for a human while the demo runs. It does not change the severity.

### How targets are chosen

Targets are never guessed; they come from the alerts that the technique itself cites:

* **The attacker** is the source IP (`src_ip`) of the alerts behind T1595 (scanning) and T1190 (exploiting a public application).
* **The affected host** is the destination IP (`dst_ip`) of the alerts behind T1190, T1505.003, T1059 and T1548.003: the server the attack reached.
* **For T1048 the affected host is the source IP**: the host sending the DNS traffic out.
* If no technique names a host, the fallback is the most frequent source IP among the incident's alerts.
* At most `MAX_TARGETS = 3` targets per action type, chosen by how many alerts name them.
* Loopback, link-local, multicast and unspecified addresses are never targets (`_is_ip`), so a host talking to its own local resolver can never be "isolated".

Because the targets come from cited alerts, **every action message cites those alerts** in its `evidence_refs` (up to `MAX_REFS = 5`), plus the incident and the assessment. Every action can be traced back to the flows that caused it.

## 3. Undo and analyst approval

### Undo

* Every automatic action is `reversible: true` and carries its own undo text, which names exactly what undo removes (for example "Undo removes the simulated perimeter rule and the blocklist entry for …").
* The analyst undoes an action on the dashboard (**Containment** page, button **Undo**) or with `POST /api/containment/{action_id}/undo`.
* Undo writes a **new** `ContainmentAction` message with operation `revert`, producer `analyst`, the analyst's name and comment, and `responds_to` pointing at the action it undoes. Nothing is deleted: the original action and its undo both stay in the record.
* **An undone action is never re-applied automatically** for that incident, not even when a later incident version is assessed. Every action has a stable ID (`action_id_for`: a hash of incident, action and target), and the engine skips any ID it has seen before. Without this, the analyst would be fighting the agent.
* Undoing an action that is already undone returns `409`, and an unknown action returns `404`.

### Analyst approval for critical assets

* Isolating a host that the asset inventory marks `critical` is **not done automatically**. The action is written with operation `hold` and `requires_confirmation: true`, and nothing is applied to the simulated firewall yet.
* The analyst confirms it (`POST /api/containment/{action_id}/approve`), which applies it, or declines it (undo), which records the refusal.
* The check is conservative: a host counts as critical if its `ip:<address>` is marked critical, **or** if the incident contains any `host:<name>` marked critical. Flow data cannot tie a host name to an IP, so the engine prefers asking to guessing.
* The reason: isolating a critical server (for example the company's main web or database server) can cost more than the attack itself. That trade-off is a business decision, so a person makes it.

## 4. Why everything is simulated

* **It is a course prototype on recorded data.** The AIT networks were recorded in 2022 and no longer exist, so there is nothing real to block. What can be shown honestly is that the agent picks the right action, for the right target, for the right reason, and that it can be undone.
* **Safety.** The detectors are not perfect, and false alarms happen. An automatic block on a real network after a false alarm could take down a legitimate service.
* **It is enforced by the contract, not just by convention.** The message contract refuses any `ContainmentAction` that is not marked `simulated: true` and `reversible: true`.
* **What "simulated" means concretely.** The layer is a set of tables in the shared-memory SQLite file:
  * `sim_containment`: one row per action (active, held, reverted);
  * `sim_firewall_rules`: the mock firewall (isolation, perimeter blocks, DNS rate limits, monitoring); every rule text starts with `SIMULATED`;
  * `sim_blocklist`: the mock IP blocklist;
  * `sim_notifications`: pages, written instead of paging anyone;
  * `sim_containment_log`: an append-only log of every message applied.

  No interface, firewall, DNS server or host is touched.
* **The layer can be rebuilt.** It is a projection of the stored messages: `SimulatedEnforcement.rebuild(memory)` recreates it from scratch, and applying the same message twice changes nothing. So the messages, not the tables, are the source of truth, which keeps the audit trail complete.
* **What a real deployment would change:** replace `enforcement.py` with calls to a real firewall, EDR or DNS server API, behind the same `enforce(message)` interface. The catalogue, the undo and the approval rules stay the same.

## 5. The containment report

For each incident with actions, `containment_report(memory, incident_id)` writes a short Markdown report with four sections: what was detected, the severity and why, every action with its time, who did it, its reason and evidence, and how to undo each action. Every line cites the message it comes from. It is shown on the dashboard, served by `GET /api/incidents/{id}/containment`, written to `reports/containment-<incident>.md` by `scripts/run_live.py`, and added to the Reporting Agent's report as section 12.

## 6. Tests that check these rules

`tests/test_containment.py` covers the catalogue against the fixtures, simulated tables only, idempotence, Low = log only, a critical asset waiting for confirmation, undo and its log, an undone action never re-applied, rebuild, severity unchanged, and the report. `tests/test_live_api.py` covers undo and confirmation over the API.
