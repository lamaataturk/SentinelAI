# Graduation demo: one defensible scenario

This guide presents **one** scenario on real AIT data (network fox). Every claim in it is backed by a number in `FINAL_EXPERIMENTAL_RESULTS.md`. The prerequisites, the optional live pipeline steps and the fallback are in `docs/demo_guide.md`; this page does not repeat them.

## Launch (Windows PowerShell, repository root)

```
.venv\Scripts\python.exe scripts\check_platform_env.py
.venv\Scripts\python.exe scripts\run_platform.py --runs outputs\phase3 --network live_fox
```

Then open http://127.0.0.1:8501.

* The dashboard reads the published fox run read-only.
* If ports 8000 or 8501 are taken, add `--api-port 8010 --dashboard-port 8511`.
* To show the pipeline running live, use `docs/demo_guide.md` steps 3-8. They write into a new folder, `outputs\demo\live_fox`, and never into the published run.

## Scenario: "one company network, one intrusion, and what the system can and cannot say about it"

| # | Show | Point to make | Evidence |
|---|---|---|---|
| 1 | **Overview** page | fox: 351,908 flows, 107,778 alerts, 35 incidents | `FINAL_EXPERIMENTAL_RESULTS.md` §2 |
| 2 | **Activity & Detection**: one alert | the alert carries an RF score, the rule that fired and its flow; the model has no IP inputs and never sees labels | §1 there; `FINAL_SYSTEM_ARCHITECTURE.md` §2 |
| 3 | **Incident Investigation** → `inc-fox-77b7075fdda3` → *Story*, *Relationships* | 52,935 alerts on 3 hosts grouped into one incident; 98.3% of them are labelled attack (scans, WordPress cracking, a web shell, local reconnaissance) | `outputs/phase4/investigation_agent_final/per_incident.csv` |
| 4 | same incident → *Reasoning* | every link shows its host, time gap and strength | `architecture.md` |
| 5 | same incident → *Investigation* | statements are labelled by kind (fact, detection, model observation, deviation, hypothesis); every one cites evidence (2,131 of 2,131 on six networks); missing telemetry is listed; weak links are named as leads | `investigation_agent_evaluation.md` §3, §12.2 |
| 6 | **ATT&CK & Kill Chain** | T1595 (scanning) and T1048 (exfiltration) are shown as **weak hypotheses**; T1595's evidence is 99.6% scans; T1048 is inferred from DNS sizes because flows do not contain query names | §12.4 there |
| 7 | same incident → *Assessment* | severity **Low** under policy SEV-LIMITED-EVIDENCE: flow evidence alone cannot justify a higher rating; recommendations are advice only | `severity_audit.md` |
| 8 | **Incident Reports** → this incident's report | every claim line is tagged `[Incident:]` or `[Assessment:]`; click an evidence ID back to its alert | report check 6 of 6 |
| 9 | **Incident Investigation** → `inc-fox-7069eb174c71` | the honest contrast: a 676-alert incident with a weak T1048 hypothesis whose uncertainty is **high**. It is benign (the DNS size rule on a host with large ordinary DNS). The system marks it uncertain instead of hiding it: 135 of 136 "high" incidents are benign | `investigation_agent_evaluation.md` §12.5 |
| 10 | **Behavioural Findings** → "Grouped by host and behaviour" | 178 findings in 70 groups. Findings are model observations; they never raise alerts or change severity | `phase4_decisions.md` §6 |

## What to say when asked

* **"Is the exfiltration part of the same attack?"** On fox it is a separate incident, `inc-fox-32d91c4ef7d6` (34% attack). It started about 24 hours *before* the intrusion and shares few hosts with it. The system does not join them, because a host-only join would be right about 5% of the time (§12.3).
* **"Why is everything Low?"** That is policy. Medium needs reviewed evidence (`severity_audit.md`).
* **"How good is detection?"** The Random Forest alone reaches F1 0.854 on the five unseen networks. The agent's alert policy (RF OR rules) reaches 0.698, because the rules add explanations at the cost of false positives.
* **"What does not work yet?"** There are 121 benign-only test incidents, caused by the DNS size rule, and harrison's exfiltration sits below that rule (`FINAL_LIMITATIONS_AND_FUTURE_WORK.md`).

## Do not

* Present `fox-reviewed` or `scripts\demo_reviewed_escalation.py` as an investigation result: they use synthetic placeholder observations.
* Say that the system "confirmed" exfiltration, or that it reads DNS queries.
* Present outputs prepared in advance as a live run.
