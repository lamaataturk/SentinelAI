# Spec · Data & feature pipeline

**Owner:** Habiba · **Tasks:** H-1 to H-7 · **Slides:** 8–11

> ALL-4 spec. H-1 to H-6 built; the full H-5 build of all 8 networks was first completed on 2 Dec 2026, after the santos fix below. H-7 end-to-end tests: `tests/test_h7_end_to_end.py`.

## Purpose
Turn AIT Netflow records into the feature table in `docs/contracts/feature_contract.md`. The same code runs during training and when logs are replayed, so the model always sees data in the same format.

## Inputs
- AIT Netflow Data Set, 8 networks (doi 10.5281/zenodo.13168643)
- `label_info.txt` (which labels are normal and which are attacks)

## Steps
1. Load flows for one network and map AIT columns to contract names (mapping table in `docs/contracts/feature_contract.md`).
2. Compute flow features.
3. Compute past-only 5-minute window features per `src_ip`.
4. Apply the labeling rule (H-3): exact, protocol-aware match against `label_info.txt` (13 normal + 39 attack TCP labels, 12 normal + 1 attack UDP label). Empty or unknown labels are left out, never counted as normal. Full rule: `docs/data/H3_labeling_rule.md`.
5. Keep `src_ip` and `dst_ip`; add the encoded IP columns while `USE_IP_AS_MODEL_INPUT` is on.
6. Split by network (H-6, `sentinelai/data/split.py`): train = russellmitchell, shaw; validation = santos; test = fox, harrison, wardbeck, wheeler, wilson. This is the Investigation Agent's split: Reem tuned on russellmitchell, santos and shaw, and tests once on the other five. No agent sees the five test networks before the final test, so the whole system can be tested on them. `assign_split()` adds a `split` column to a feature table; Malak's `split_by_network()` uses that column when it is there.

## Guarantees (each one has a test)
- No window looks into the future: `test_removing_the_future_changes_nothing`, `test_changing_the_future_changes_nothing`, `test_window_boundaries`, `test_ties_do_not_see_each_other` (tests/test_h4_features.py), plus a check on the real data in every `scripts/build_features.py` run
- Every split contains attack flows: `test_every_split_contains_attack_flows` (tests/test_h6_split.py, from the H-1 counts), and `check_split()` on a labelled feature table
- No network appears in two splits: `test_no_network_appears_in_two_splits`, and `check_split()`
- Same test networks as the Investigation Agent: `test_split_matches_the_investigation_agent`
- Output passes `validate_feature_frame()`: `test_output_follows_the_team_contract`, and every `scripts/build_features.py` run
- Same code for training and runtime: `test_runtime_equals_batch`
- Live replay (14 Dec 2026): the streaming Detection Agent feeds flows one at a time through the same `FlowFeatureExtractor`, and its window features equal `compute_features()` on the same flows (`tests/test_streaming.py`, two networks, many same-millisecond ties). Replaying from the feature file instead of the archive rounds start times to the millisecond, so ties can differ; `scripts/run_live.py` counts any difference against the feature file and reports it in `live_summary.json`. Measured on fox (14 Dec 2026): 351,546 of 351,908 records have sub-millisecond start times; from the feature file 42,819 of the 99,965 flows of 18 Jan get different window features (146,255 fox flows share a rounded start millisecond with another flow of the same host), from the archive none do. Replay from the archive (`--source zip`, the default when the archive exists).

## Results to report
| Network | Flows | Attack flows | Split |
|---|---:|---:|---|
| fox | 351,908 | 71,173 | test |
| harrison | 437,659 | 100,352 | test |
| russellmitchell | 377,704 | 171,028 | train |
| santos | 288,547 (10 invalid-time, left out → 288,537 in the table) | 18,785 | validation |
| shaw | 453,541 (942 unlabeled, left out) | 63,255 | train |
| wardbeck | 390,224 | 20,175 | test |
| wheeler | 536,206 | 112,570 | test |
| wilson | 629,553 | 61,540 | test |

Counts from H-1 (`docs/data/h1_evidence/ait_network_attack_counts.csv`, run of 25 Nov 2026). Split from H-6: train 830,303 labeled flows (234,283 attack), validation 288,537 (18,785), test 2,345,550 (365,810).

## Invalid timestamps (found 2 Dec 2026)
The first full build stopped on santos: `tcp_complete.csv` has 10 Tstat records whose `first` lies 1–3 days after `last` while `durat` is 0 (all labeled normal: 9 `proxy`, 1 `HTTPS`; client 172.21.129.224 or 172.21.128.119). The true time cannot be recovered, so `scripts/build_features.py` leaves them out before any window is computed and lists them in `invalid_time_<network>.csv`; the summary JSON counts them (`invalid_time_left_out`). The library default is still to refuse such rows (`read_network_zip(..., keep_bad_times=False)`). Test: `test_flows_ending_before_they_start_are_refused_or_marked`. No other network has such rows.

## Build results (2 Dec 2026, all 8 networks, every no-future and contract check passed)
`python scripts/build_features.py --data-dir data/raw/ait/downloads --networks all`. All 8 archives matched the official MD5s. `check_contracts.py --features` passes on every file.

| Network | Rows in table | Normal | Suspicious | Left out |
|---|---:|---:|---:|---|
| fox | 351,908 | 280,735 | 71,173 | 0 |
| harrison | 437,659 | 337,307 | 100,352 | 0 |
| russellmitchell | 377,704 | 206,676 | 171,028 | 0 |
| santos | 288,537 | 269,752 | 18,785 | 10 invalid time |
| shaw | 452,599 | 389,344 | 63,255 | 942 unmapped label |
| wardbeck | 390,224 | 370,049 | 20,175 | 0 |
| wheeler | 536,206 | 423,636 | 112,570 | 0 |
| wilson | 629,553 | 568,013 | 61,540 | 0 |

## Reproducibility
Feature files are written with a fixed gzip timestamp (`mtime=0`), so the same archives give byte-identical files; each `features_<network>.summary.json` records `sha256` (file) and `content_sha256` (decompressed table). Checked on 2 Dec 2026: a second santos build was byte-identical, and its content equals the first build made before this change.

## Limits
Simulated network. Password cracking and privilege escalation may not show in flows. IPs differ per network (see the IP decision in the feature contract).
