# Spec · Data & feature pipeline

**Owner:** Habiba · **Tasks:** H-1 to H-7 · **Slides:** 8–11

> ALL-4 spec. Filled in with what was built for H-1 to H-6. H-7 (end-to-end tests) is still to do.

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

## Results to report
| Network | Flows | Attack flows | Split |
|---|---:|---:|---|
| fox | 351,908 | 71,173 | test |
| harrison | 437,659 | 100,352 | test |
| russellmitchell | 377,704 | 171,028 | train |
| santos | 288,547 | 18,785 | validation |
| shaw | 453,541 (942 unlabeled, left out) | 63,255 | train |
| wardbeck | 390,224 | 20,175 | test |
| wheeler | 536,206 | 112,570 | test |
| wilson | 629,553 | 61,540 | test |

Counts from H-1 (`docs/data/h1_evidence/ait_network_attack_counts.csv`, run of 25 Nov 2026). Split from H-6: train 831,245 flows (234,283 attack), validation 288,547 (18,785), test 2,345,550 (365,810).

## Limits
Simulated network. Password cracking and privilege escalation may not show in flows. IPs differ per network (see the IP decision in the feature contract).
