# Severity audit: why all 133 real incidents are Low (3 Dec 2026)

> Since 31 Dec 2026 a scan on which both detectors agree is Medium (`SEV-CORROBORATED-SCAN`). This page describes the policy before that; see [`audit_2026-12-31.md`](audit_2026-12-31.md).

**Answer: the Response Agent applies the O-4 policy correctly (0 discrepancies in 133 incidents). Every incident is Low because the agents produce no attack stage and no strong finding from flow data alone. Nothing is lost in correlation: the real attack steps are kept together. The gap is in what flow alerts can show.**

Reproduce: `python scripts/audit_incident_severity.py` (writes `outputs/evaluation/incident_severity_audit.csv`, one row per incident, and `.json`). Ground-truth labels are read only by this offline script, never by an agent. Regression tests: `tests/test_severity_audit.py`.

## What the 133 incidents contain

| Measure | Incidents |
|---|---:|
| Any Kill Chain stage hypothesis | 0 |
| 2+ / 3+ distinct stages | 0 / 0 |
| 2+ candidate techniques | 5 |
| Any strongly supported finding | 0 |
| Any weakly supported finding | 122 |
| Actions on Objectives hypothesis | 0 |
| Techniques found | T1048 weak in 121, T1595 weak in 6 |
| Deciding rule | SEV-LIMITED-EVIDENCE 122, SEV-SINGLE-UNMAPPED 7, SEV-SINGLE-WEAK 4 |
| Severity recomputed from the policy table differs from the agent | 0 |

Medium needs one strongly supported finding or two linked stages; High needs three linked stages including strongly supported Actions on Objectives. With no stage and no strong finding, Low is what the policy gives.

## Incidents that contain real attack alerts (ground truth, evaluation only)

12 of 133 incidents hold attack alerts; the other 121 hold only benign alerts (mostly large-but-benign DNS).

| Incident | Network | Alerts | Stages | Techniques | Strong | Weak | Actions on Objectives | Severity | Policy severity | Discrepancy | Attack alerts | True stages (labels) |
|---|---|---:|---:|---:|---:|---:|---|---|---|---|---:|---|
| `inc-wilson-3ba146886853` | wilson | 94,848 | 0 | 1 | 0 | 1 | none | Low | Low | no | 22% | actions on objectives |
| `inc-wheeler-f4d1fc313385` | wheeler | 92,891 | 0 | 2 | 0 | 2 | none | Low | Low | no | 97% | reconnaissance, exploitation |
| `inc-harrison-49c8a3f3c083` | harrison | 70,945 | 0 | 2 | 0 | 2 | none | Low | Low | no | 96% | reconnaissance, delivery, exploitation, command and control |
| `inc-wheeler-8c9a9817b202` | wheeler | 63,507 | 0 | 1 | 0 | 1 | none | Low | Low | no | 30% | actions on objectives |
| `inc-fox-77b7075fdda3` | fox | 52,935 | 0 | 2 | 0 | 2 | none | Low | Low | no | 98% | reconnaissance, exploitation, command and control |
| `inc-wardbeck-a4fcc9742974` | wardbeck | 47,146 | 0 | 1 | 0 | 1 | none | Low | Low | no | 32% | actions on objectives |
| `inc-fox-32d91c4ef7d6` | fox | 42,620 | 0 | 1 | 0 | 1 | none | Low | Low | no | 34% | actions on objectives |
| `inc-wilson-b932b765fae6` | wilson | 35,828 | 0 | 2 | 0 | 2 | none | Low | Low | no | 94% | reconnaissance, exploitation, command and control |
| `inc-wardbeck-cbd5a99158c4` | wardbeck | 6,242 | 0 | 2 | 0 | 2 | none | Low | Low | no | 65% | reconnaissance, exploitation, command and control |
| `inc-wardbeck-c2db12d11da4` | wardbeck | 422 | 0 | 1 | 0 | 1 | none | Low | Low | no | 100% | reconnaissance |
| `inc-wheeler-bc094f0137da` | wheeler | 96 | 0 | 1 | 0 | 1 | none | Low | Low | no | 46% | actions on objectives |
| `inc-wardbeck-cfd932126a91` | wardbeck | 1 | 0 | 0 | 0 | 0 | none | Low | Low | no | 100% | actions on objectives |

Five incidents really span several stages (reconnaissance, exploitation, command and control). The incident boundaries follow the attack: on every network the scans, the WordPress exploit and the web-shell commands sit in one incident (fragmentation table in the `.json`). The DNS exfiltration is a separate incident because it runs from the first day of the capture, days before the exploit, and Rule 4 rightly refuses to link a step backwards in time.

## Why no stage is formed

1. **Reconnaissance** comes from the scan rule only when the scanning address is declared external (O-3). The live runs supplied no network context (`--external-sources` empty), so every scan stays weak T1595 with no stage. This is not set by default: in AIT the attacker's host receives OpenVPN (port 1194) and the labels include `vpn_connect` and `host_discover_local`, so the scans appear to come from inside through a VPN. That is Discovery (ATT&CK T1046), not Reconnaissance, and declaring the range external would be a guess.
2. **Actions on Objectives** needs a second, independent alert type supporting T1048. The two DNS rules come from the same window features, and the volume rule (1,000 DNS flows per 5 min) never fires on AIT's low-and-slow exfiltration.
3. **Exploitation, Installation, Command and Control** have no flow-level route. On fox the exploit (`upload_rce_shell`), the web shell and every command (`check_*`, `read_passwd`, `dump_wp_users`) were caught only by the Random Forest as ordinary encrypted HTTPS flows. Flow size and timing cannot show that a flow carried an exploit, so mapping them to a technique would invent evidence.

## What would legitimately raise severity

* **Network context** from the organisation (its internal ranges, its VPN pool), passed as external sources: gives a Reconnaissance stage for outside scanners (test: declared external scanner, Medium).
* **Host or IDS logs**, e.g. the AIT Alert Data Set (Wazuh, Suricata, AMiner) for the same networks, as a second sensor: independent alert types give stages. Not available on this machine.
* **An analyst's reviewed evidence**: `scripts/demo_reviewed_escalation.py` raises fox's attack incident to Medium with four strongly supported stages. High would need confirmed data theft linked to the attack, which fox's data does not contain in the same incident.

The policy was not weakened and no incident was promoted.
