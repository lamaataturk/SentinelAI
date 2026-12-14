# SentinelAI: limitations, open team decisions and future work

Every limitation listed here was measured; none is inferred. The detailed evidence is in the linked sections.

## 1. Limitations of the data

| Limitation | Consequence | Evidence |
|---|---|---|
| NetFlow only: no DNS query names, payloads, process or endpoint data | "DNS exfiltration" is inferred from sizes and counts, so T1048 is always a hypothesis. Nothing can be said about what ran on a host | `investigation_agent_evaluation.md` §5; all 156 incidents list their missing telemetry |
| AIT runs the same attack scenario on every network | models can learn the scenario rather than the behaviour; the contaminated LOF's DNS strength is recognition of that scenario | `phase4_decisions.md` §4 |
| Only one validation network (santos) | tuning is unstable: the RF validation F1 across seeds is 0.647 / 0.635 / 0.446 | `docs/specs/2_detection_agent.md` |
| Labels mark attack steps, not incidents | there is no reference grouping, so incident purity is a proxy | `investigation_agent_evaluation.md` §12.1 |
| No analyst user study | the time to reach a conclusion and the usefulness to an analyst are not measured | same |

## 2. Limitations of the system (measured)

1. **Benign-only incidents.**
   * Cause: 121 benign-only incidents on the test networks, 84% of whose alerts are the DNS size rule firing on HTTPS flows. The rule uses an absolute 450-byte host-level mean, which flags hosts whose ordinary DNS is large.
   * Restricting the rule to port 53 halves the benign alerts but raises the benign-only incident count to 148 (§12.5 of the Investigation evaluation).
   * The cause is in Detection, not in correlation.
2. **Attack fragmentation.** The exfiltration incident and the intrusion incident are never joined. They are 10.5-55 hours apart, the exfiltration comes first, and they share only 1-2 hosts. Joining by host alone would be right about 4-5% of the time (§12.3).
3. **Harrison exfiltration is below the size rule.** Its flows are 394-403 bytes, the rule fires at 450, and harrison's benign DNS reaches 398 at its 90th percentile, so no size threshold separates them (§12.4).
4. **Every incident is Low.** This is policy, not an error. Medium and High need reviewed evidence that flow data cannot provide (`severity_audit.md`).
5. **Behavioural findings add little beyond the alerts.** Only 10 of 815 test findings add an attack flow that no alert covered (`investigation_quality_evaluation.md`).
6. **The hybrid alert policy (OR) costs precision.** F1 is 0.698 against 0.854 for the forest alone. It is kept because rule hits carry explainable reasons (`2_detection_agent.md`).
7. **Byte-level reproducibility.** Databases differ between runs (timestamps, report-request IDs). Counts, IDs and evaluation metrics are identical: the isolated santos re-run matched all 35 evaluation metrics.
8. **The dashboard was checked only with Streamlit AppTest against the live API.** That rendered every page and tab without exceptions, but no real browser was used, so layout and visual rendering were not checked in one.

## 3. Open team decisions (not taken here)

### 3.1 DNS size rule scope: Detection owner (Malak)

| Option | Effect (measured) |
|---|---|
| **A. keep the current host-level rule** (default today) | the published numbers stay valid; 121 benign-only test incidents remain |
| B. V1: rule on port-53 flows only | rules-only F1 on the non-test networks 0.496 → 0.572; benign alerts inside incidents 240,986 → 115,623; benign-only incidents 121 → 148; 4,115 attack alerts lost (0.9%); every downstream number would have to be republished |
| C. V1 plus `R-HOST-DNS-HEAVY` as a weaker host-context signal | proposed in `phase4_decisions.md` §3; not measured |

Recommendation from the evidence:
* B or C improves analyst load per alert.
* None of A, B or C fixes the benign-only incident count; that needs the future work in §4.
* The choice changes published results, so it belongs to the Detection owner.

### 3.2 T1048 mapping (`dns_rule_match`): Investigation / frameworks owner (Omar)

| Option | Effect (measured on six networks) |
|---|---|
| **`any`** (current) | 141 T1048 hypotheses; 6 contain exfiltration; 37.4% of the evidence alerts are exfiltration |
| `all` | **0** T1048 hypotheses: `R-DNS-VOLUME-HIGH` fired 0 times on all six networks, so the 6 real exfiltration incidents lose the technique too |

Recommendation from the evidence: keep `any`. Under `all` the technique could never be suggested, while `any` already labels it "weak" and the workflow presents it as a hypothesis. Nothing was changed.

### 3.3 Harrison routine filtering (Investigation owner)

23,104 of harrison's alerted exfiltration flows are filtered as routine, because they look like its regular DNS (`investigation_agent_evaluation.md` §4). Changing the routine filter would change every network's incidents. Documented; not changed.

### 3.4a Contextual alert policy (Detection owner)

`--decision-policy contextual` (opt-in since 13 Dec): +10 attack steps reach an incident and benign alerts inside incidents fall 55%, but F1 stays below RF-only, harrison regresses, exfiltration recall drops to 0.845 and incidents double (`docs/research/agent_intelligence_upgrade.md` §8). Default unchanged.

### 3.4 Commit and push (team)

All work is uncommitted on `reem/phase4-integration` (see `FINAL_VALIDATION_CHECKLIST.md`). The team decides what to commit and when to merge.

## 4. Future work (hypotheses, not results)

1. **Per-host DNS baselines.** Compare each host's DNS size with its own history, and require the pattern to persist as a tunnel does, instead of using an absolute 450-byte threshold. This targets the benign-only incidents and harrison's sub-threshold exfiltration. Tune only on the non-test networks.
2. **Resolver logs** (query names, lengths, entropy) and **endpoint telemetry**. These would turn the T1048 hypotheses into checkable claims, and could justify joining the exfiltration and intrusion incidents.
3. **Calibrated RF scores.** Better ranking on held-out networks (`model_comparison.md`), adopted only with a selection criterion the team agrees in advance.
4. **Sliding windows** if alert latency becomes the priority. They cut the time to detect from 16.6 to 4.6 minutes, but double the benign episodes (`phase4_decisions.md` §2).
5. **A different exfiltration method in testing.** This would show whether the behaviour models generalise beyond AIT's single scenario.
6. **A user study** with analysts, to measure the dashboard's usefulness and the time to reach a conclusion.
