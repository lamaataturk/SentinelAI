"""H-6: whole networks per split, attacks in every split, and the same test
networks as the Investigation Agent."""
from pathlib import Path

import pandas as pd
import pytest

from run_investigation import TEST, TUNE  # scripts/ is on sys.path (tests/conftest.py)
from sentinelai.data.split import NETWORK_SPLIT, NETWORKS, assign_split, check_split, split_of

H1_COUNTS = Path(__file__).resolve().parents[1] / "docs" / "data" / "h1_evidence" / "ait_network_attack_counts.csv"


def test_no_network_appears_in_two_splits():
    assigned = [network for networks in NETWORK_SPLIT.values() for network in networks]
    assert len(assigned) == len(set(assigned))
    assert sorted(assigned) == sorted(NETWORKS)


def test_every_split_contains_attack_flows():
    counts = pd.read_csv(H1_COUNTS).set_index("network")
    assert set(counts.index) - {"TOTAL"} == set(NETWORKS)
    for split, networks in NETWORK_SPLIT.items():
        assert counts.loc[list(networks), "suspicious_flows"].sum() > 0, split
        assert counts.loc[list(networks), "normal_flows"].sum() > 0, split


def test_split_matches_the_investigation_agent():
    assert set(NETWORK_SPLIT["test"]) == set(TEST)
    assert set(NETWORK_SPLIT["train"]) | set(NETWORK_SPLIT["validation"]) == set(TUNE)


def test_assign_and_check_a_feature_table():
    table = assign_split(pd.DataFrame(
        [{"network": network, "label": label} for network in NETWORKS for label in (0, 1)]))
    assert split_of("santos") == "validation"
    assert table.groupby("network")["split"].first().to_dict() == {n: split_of(n) for n in NETWORKS}
    assert check_split(table) == []

    no_test_attacks = table[~((table["split"] == "test") & (table["label"] == 1))]
    assert check_split(no_test_attacks) == ["test: no attack flows"]
    leaked = pd.concat([table, pd.DataFrame([{"network": "fox", "label": 0, "split": "train"}])])
    assert check_split(leaked) == ["fox: in more than one split"]
    with pytest.raises(ValueError):
        assign_split(pd.DataFrame({"network": ["unknown"], "label": [0]}))
    with pytest.raises(KeyError):
        split_of("unknown")
