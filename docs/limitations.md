# Limitations of the live system, and future work

**Owner:** Omar · **Scope:** what live mode (`scripts/run_live.py`) and the acting Response Agent cannot do, and why. Measured results and the team's open decisions are in `docs/FINAL_LIMITATIONS_AND_FUTURE_WORK.md`, `docs/evaluation/live_latency.md` and `docs/evaluation/adaptive_rules.md`. This page quotes no measured numbers; the values it gives are settings read from the code.

## 1. Replayed flows, not live packets

*This section is about `scripts/run_live.py`. Real packets from a two-machine lab can be used with `scripts/run_capture.py` (`docs/live_capture_lab.md`); the AIT results never come from it.*

* **What it is.** The AIT dataset contains recorded Netflow (Tstat) records: one summary line per connection, with start and end times, bytes and packets. It contains no packets. Live mode therefore **replays the recorded flows as a stream**, in start-time order, at real speed or faster (for example `--speed 60` or `--speed max`).
* **What follows from that:**
  * The system cannot see inside packets: no payloads, no DNS query names, no HTTP requests. Everything it knows comes from the flow summaries (ports, sizes, durations, counts), which is why detector evidence gives only *weak* technique support.
  * A flow appears in the replay when the replay clock reaches its **start**. A real flow exporter sends a record when the flow **ends**, or at its active timeout. A real deployment would add that delay to every latency in `docs/evaluation/live_latency.md`.
  * The replay is deterministic: the same flows in the same order give the same alerts, which is good for testing but means there is no real network noise or packet loss.
* **Why it is still meaningful.** The streaming Detection Agent computes the same past-only window features, flow by flow, as the batch pipeline, and handles each flow without seeing later ones. So the agents behave as they would on live traffic, apart from the export delay above.

## 2. Simulated enforcement

* Containment runs only on a **simulated layer**: tables in the shared-memory SQLite file (mock firewall, mock blocklist, simulated pages). No real firewall, host, DNS server or network is changed. One opt-in exception: a live lab capture started with `--respond firewall` copies a block of the listed lab address to the capture laptop's own firewall (`docs/live_capture_lab.md`). The message contract refuses any containment action that is not marked `simulated` and `reversible`.
* **What this cannot show:** whether a real block or isolation would have stopped the attack, how quickly a real firewall applies a rule, or what the side effects on legitimate users would be. The two-laptop lab did show a real Windows firewall block cutting off the sender, but only for two safe test scenarios (`docs/live_capture_lab.md`).
* **What it does show:** that the agent chooses proportionate actions, on targets taken from cited evidence, with a full audit trail, undo, and analyst confirmation for critical assets. The reasoning is in `docs/containment_rationale.md`.
* **Consequence of the evidence-based policy.** On the AIT test networks, detector alerts alone only give weak support, so incidents are rated Low and containment only logs and watches (`CONTAIN-LOW-LOG`, `CONTAIN-LOW-WATCH`) until an analyst confirms evidence. Stronger actions (block, isolate) appear only after reviewed evidence raises the severity. This is deliberate: acting hard on weak evidence would block innocent hosts.

## 3. The model does not retrain

* The Random Forest is trained once, offline, on the training networks, and is **never retrained while running**. Only the three rule thresholds can move, inside hard bounds.
* **Why:** a model that learns from live traffic can be taught by an attacker that their traffic is normal, and its behaviour can no longer be reproduced or tested. A fixed model keeps every alert explainable and repeatable.
* **What it costs:**
  * New kinds of attack that look unlike the AIT attacks (scans, web attack, DNS exfiltration) may be missed.
  * The model's decision threshold does not transfer well between networks (see `docs/FINAL_LIMITATIONS_AND_FUTURE_WORK.md`), so a new network would need recalibration.
  * Analyst feedback only moves rule thresholds; it does not improve the model itself.

## 4. How the adaptive rules resist slow baseline poisoning

**The threat.** An adaptive threshold follows "normal" traffic. An attacker could raise their activity slowly, so that each step looks normal, until the threshold has risen high enough that the real attack no longer fires the rule.

**The defences** (all in `sentinelai/detection/adaptive.py`, each with a test in `tests/test_adaptive_rules.py`):

| Defence | Setting in the code | What it stops |
|---|---|---|
| Hard bounds per rule | `DEFAULT_BOUNDS`: many ports [10, 25], DNS volume [1000, 1500], DNS size [450, 540] | A rule can never become more sensitive than the validated value (the floor) and never rise past the ceiling, however long the attacker keeps going. |
| Step limit per update | `max_step_up = 0.10`, `max_step_down = 0.20`, one update per `update_every_s = 3600` s of event time | A threshold rises at most 10% per hour, so a fast push is cut into slow steps. |
| Slow-drift guard | `max_consecutive_up = 6` | After 6 rises in a row the rule stops rising, and a safety event is logged, until the analyst resets it or confirms an alert. |
| Never learn from flagged flows | a flow that raised any alert is not learned, and its host is left out for one baseline window; hosts of confirmed alerts are left out for good | Attack traffic that is detected cannot pull the baseline towards itself. |
| No single host sets the baseline | per host its own 95th percentile; the top `trim_fraction = 0.10` of hosts (at least one) are dropped before taking the maximum; at least `min_hosts = 5` hosts | One noisy or malicious host cannot move the threshold alone. |
| Analyst confirmation wins | a confirmed alert pins the threshold at or below the value that caught it | Detection wins over noise: confirming one attack alert stops the rule from drifting above it. |
| Every change is logged | `rule_threshold_log`: old value, new value, source, reason, event time, wall time; each alert records the threshold version in force | Any drift is visible on the dashboard and can be traced, and the analyst can reset to the defaults. |

**Residual risk.** Inside the band between floor and ceiling, a patient attacker can still raise a rule step by step, up to the ceiling, unless the drift guard or an analyst stops it. That is why the ceilings are kept close to the tuned values (for DNS size, +20%), and why analyst review of the threshold history matters.

## 5. Other limits of the live system

* **Investigation and reporting slow down as alerts pile up.** On each wake-up the Investigation Agent re-investigates all stored alerts of the network, and each report validates the whole database, so incident and report latency grow with the number of stored alerts (measured in `docs/evaluation/live_latency.md`).
* **One machine, one process.** The replay, the agents and the dispatcher share one machine; during an attack burst flows queue up (replay lag), which dominates the detection latency.
* **No authentication.** The dashboard and API run locally without user accounts; the analyst name on an undo or a confirmation is a free-text label.
* **The asset inventory is a demo setting.** Which hosts are "critical" (and therefore need confirmation before isolation) is configured by hand, not taken from a real asset database.

## 6. Future work

1. **Real flow export.** Read live Netflow/IPFIX from an exporter instead of replaying files, and measure latency from the flow's end.
2. **Richer evidence.** Add host logs, DNS query logs and web server logs, so techniques can reach strong support without an analyst, and the evidence-based policy can rate real attacks above Low on its own.
3. **Real enforcement behind the same interface.** Replace the simulated tables with firewall, EDR or DNS-server APIs, behind the same `enforce(message)` call, keeping undo and confirmation.
4. **Incremental investigation.** Investigate only the alerts that arrived since the last pass, so incident latency stays flat as alerts accumulate.
5. **Safe model updates.** Retrain offline, on analyst-confirmed labels, then validate on held-out networks before deploying a new model version, instead of learning while running.
6. **Per-network calibration.** Calibrate the model threshold and the rule bounds for each new network on a short labelled period.
7. **Authentication and roles,** so that only authorised analysts can undo or confirm actions, with their real identity in the log.
