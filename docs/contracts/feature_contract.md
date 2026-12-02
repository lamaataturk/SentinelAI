# ALL-1 (a) · Feature table contract

**Owner of the producing code:** Habiba (H-4) · **Main reader:** Malak (M-1, M-3, M-5)
**Code:** `sentinelai/contracts/features.py` · **Example:** `fixtures/features_sample.csv`

One row = one network flow. Every file that goes from the feature module to the model must have these columns, with these names and types.

## Context columns (always kept)

| Column | Type | Notes |
|---|---|---|
| `flow_id` | str | Unique, e.g. `f-fox-tcp_complete-0000123` (the fixtures use short IDs such as `f-000123`). Alerts cite it as `flow:<flow_id>`. |
| `network` | str | AIT network name (fox, harrison, …). Used for the split by network. |
| `start_time`, `end_time` | str | ISO 8601 UTC ending in `Z`. |
| `src_ip`, `dst_ip` | str | **Kept.** Never dropped from the table, alerts or incidents. |
| `src_port` | int | |

## Model inputs

| Column | Type | Meaning |
|---|---|---|
| `duration_s` | float | Flow duration in seconds |
| `bytes`, `packets` | int | Size of the flow |
| `bytes_per_packet` | float | 0 when `packets` is 0 |
| `dst_port` | int | 0–65535 |
| `protocol` | int | 6 = TCP, 17 = UDP |
| `win5_conn_count` | int | Connections from `src_ip` in the 5 minutes **before** this flow |
| `win5_distinct_dst_ports` | int | Different ports contacted (scans) |
| `win5_distinct_dst_hosts` | int | Different hosts contacted |
| `win5_dns_count` | int | DNS flows from `src_ip` |
| `win5_dns_avg_bytes` | float | Mean size of those DNS flows (data theft over DNS) |
| `src_ip_int`, `dst_ip_int`, `src_is_private`, `dst_is_private` | int | IPs encoded as numbers by `add_ip_model_features()`. **Not model inputs** (`USE_IP_AS_MODEL_INPUT = False`); generated only for the M-6 "with IP inputs" comparison. |

## Labels (training and evaluation only)

| Column | Type | Notes |
|---|---|---|
| `label_raw` | str | AIT's own label (`service_scan`, `mail`, …) |
| `label` | int | 0 = normal, 1 = suspicious, from the rule in H-3 |

No agent reads `label` or `label_raw` at runtime.

## Decision on IP addresses

The team decided on 23 Nov 2026 that IP addresses stay in the data. That decision has two parts:

1. **In the data and messages:** IPs are always present. Investigation links alerts by host, and the reports name the hosts involved.
2. **As model inputs: no** (`USE_IP_AS_MODEL_INPUT = False`, decided 2 Dec 2026 from the real-data run on the H-6 split). Both settings were tuned on validation and tested once on the five unseen test networks (`docs/specs/2_detection_agent.md`, slide 17 table):
   * On unseen networks F1 is about the same: 0.862 with IP inputs, 0.854 without. It is a trade-off, not a free gain either way: with IP inputs precision is higher (0.890 vs 0.796; false-positive rate 1.9% vs 4.4%, about 49,000 fewer false alerts, mostly on harrison, wardbeck and wilson); without them recall is higher (0.922 vs 0.836, about 31,500 more attack flows found). The deployed setting was chosen on principle and validation evidence, not on these test numbers.
   * They make validation misleading: santos validation F1 is about 0.98 with IP inputs and about 0.64 without, a gap that vanishes on the test networks. `dst_ip_int` becomes the 2nd most important feature.
   * Validation-only check (leave one network out over russellmitchell, santos, shaw; test networks never read): mean F1 0.808 with IP inputs vs 0.731 without, almost all from one fold (shaw), worse on russellmitchell, within the fold spread. It did not meet the pre-stated rule for changing the deployed model, so it is inconclusive rather than support (`docs/specs/2_detection_agent.md`).
   * With IP inputs the model finds 73% of the labelled DNS exfiltration on the test networks; without, 99.5%.
   * Every AIT network has its own addresses (the attacker is `172.19.131.174` in russellmitchell, `172.17.130.196` in fox, and so on), so an address integer identifies a network, not a behaviour.

**Status: final for this project** (Reem, 2 Dec 2026). The team is informed through `docs/project_status.md`; reopening it would need new validation-only evidence (for example a second validation network), not the test numbers above.

### Where IPs are used (all as context, never as predictive input)

| Use | Code | Role |
|---|---|---|
| 5-minute windows are computed per source IP | `sentinelai/data/features.py` | grouping key (the window *counts* are model inputs, the IP is not) |
| `src_ip_int`, `dst_ip_int`, `src_is_private`, `dst_is_private` | `add_ip_model_features()` | still generated, used only by the M-6 "with IP inputs" comparison row |
| Alerts carry `src_ip` / `dst_ip` / `host_ip` | `sentinelai/detection/agent.py`, message contract | evidence, never dropped |
| Correlation links alerts that share an IP or host | `sentinelai/investigation/correlation.py` (Rule 3) | identifier |
| External / authorized scan sources | `sentinelai/frameworks/mapper.py` | network context for support levels |
| Asset importance (`ip:<address>`) | `sentinelai/response/response_agent.py` | context for severity |
| Reports and dashboard name the hosts | Reporting Agent, API | explanation |

The detection rules read only window features, never an IP.

## AIT Netflow → contract mapping (checked in H-1)

AIT gives 3 Tstat files per network. The code is in `sentinelai/data/features.py`.

| Our column | AIT column(s) | Notes |
|---|---|---|
| `flow_id` | none | `f-<network>-<file>-<row>`, e.g. `f-fox-tcp_complete-0000123` (row = 0-based data row in that CSV) |
| `start_time` | TCP `first`; UDP `min(c_first_abs, s_first_abs)` | ms since epoch → ISO 8601 UTC |
| `end_time` | TCP `last`; UDP `max(c_first_abs + c_durat, s_first_abs + s_durat)` | UDP `c_durat`/`s_durat` are in **seconds** in Tstat |
| `src_ip`, `dst_ip` | `c_ip`, `s_ip` | client = the side that sent the first packet |
| `src_port`, `dst_port` | `c_port`, `s_port` | |
| `duration_s` | `end_time − start_time` | equals TCP `durat` / 1000 |
| `bytes` | `c_bytes_all + s_bytes_all` | both directions |
| `packets` | `c_pkts_all + s_pkts_all` | both directions |
| `protocol` | file name | `tcp_complete.csv`, `tcp_nocomplete.csv` → 6; `udp_complete.csv` → 17 |
| `label_raw` | `label` | exact string |
| `label` | `label` + `label_info.txt` | rule in `docs/data/H3_labeling_rule.md`; rows with an empty/unknown label are left out |

Checked by: Habiba (H-1, 24 Nov 2026).

## Changing this contract

Open a pull request that changes `features.py` and this page together, and tag all five people. `pytest` must still pass.
