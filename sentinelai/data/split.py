"""H-6: assign each AIT network to train, validation or test.

A network goes to one split only, so the model is always tested on networks
it never saw. The split follows the one the Investigation Agent fixed before
tuning (scripts/run_investigation.py): the detection model trains and
validates on Reem's three tuning networks, and her five final-test networks
are the test networks here too. No agent sees those five networks before the
final test, so the whole system can be tested on them once.

Within the tuning networks, russellmitchell (mostly scans) and shaw (mostly
DNS) give the model many examples of both attack kinds, and santos is left
for validation.
"""
from __future__ import annotations

import pandas as pd

NETWORKS = ("fox", "harrison", "russellmitchell", "santos", "shaw", "wardbeck", "wheeler", "wilson")

NETWORK_SPLIT = {
    "train": ("russellmitchell", "shaw"),
    "validation": ("santos",),
    "test": ("fox", "harrison", "wardbeck", "wheeler", "wilson"),
}


def split_of(network: str) -> str:
    """'santos' -> 'validation'. A network outside the split raises KeyError."""
    for split, networks in NETWORK_SPLIT.items():
        if network in networks:
            return split
    raise KeyError(f"network {network!r} is not in the H-6 split")


def assign_split(df: pd.DataFrame) -> pd.DataFrame:
    """Copy of a feature table with a 'split' column taken from its 'network' column."""
    unknown = sorted(set(df["network"].astype(str)) - set(NETWORKS))
    if unknown:
        raise ValueError(f"networks outside the H-6 split: {unknown}")
    out = df.copy()
    out["split"] = out["network"].astype(str).map(split_of)
    return out


def check_split(df: pd.DataFrame) -> list[str]:
    """Problems in a labelled table with a 'split' column; an empty list means none."""
    problems = []
    for split in NETWORK_SPLIT:
        labels = df.loc[df["split"] == split, "label"]
        if labels.empty:
            problems.append(f"{split}: no rows")
        elif not (labels == 1).any():
            problems.append(f"{split}: no attack flows")
        elif not (labels == 0).any():
            problems.append(f"{split}: no normal flows")
    splits_per_network = df.groupby("network")["split"].nunique()
    for network in splits_per_network[splits_per_network > 1].index:
        problems.append(f"{network}: in more than one split")
    return problems
