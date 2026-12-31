"""M-2: Explainable rule-based network traffic detection.

Rules use only the window features in the shared SentinelAI feature contract.
The rule IDs are the ones the O-1 knowledge base maps to ATT&CK techniques
(sentinelai/frameworks/technique_stage_mapping.json), so keep them unchanged.
The thresholds below were tuned on the non-test networks with
tune_rule_thresholds(..., by_network=True) on 2 Dec 2026; the development values are kept in
PROVISIONAL_RULE_THRESHOLDS. The model bundle stores the tuned values it was
evaluated with, and the Detection Agent applies those.
"""

from __future__ import annotations

from collections.abc import Mapping

import numpy as np
import pandas as pd


# Tuned on the three non-test networks (russellmitchell, shaw, santos), mean F1 per
# network (2 Dec 2026; outputs/m3_rule_thresholds.json). A first tuning on santos
# alone gave the same values except DNS size 500 (SANTOS_ONLY_RULE_THRESHOLDS).
# * many ports: 10 (was 20); precision on validation 0.99 from 10 up to 100.
# * DNS volume: 1000 (was 50). AIT's DNS exfiltration is low and slow (about 20
#   DNS flows per 5 minutes) while normal resolvers often pass 50, so on
#   validation this rule only added false positives at every value where it
#   fires; 1000 is above every validation value (max 641), i.e. it stays quiet.
# * DNS size: 450 (was 150). win5_dns_avg_bytes counts both directions; the
#   exfiltration averages about 459 (russellmitchell), 495 (shaw) and 550 (santos)
#   bytes, so a threshold chosen on santos alone (500) missed the other networks.
RULE_THRESHOLDS = {
    "many_ports_5min": 10,
    "dns_volume_high": 1000,
    "dns_large_query_avg_bytes": 450,
}

RULE_DEFINITIONS = {
    "R-MANY-PORTS-5MIN": {
        "description": "Many distinct destination ports in a five-minute window",
        "feature": "win5_distinct_dst_ports",
        "threshold": RULE_THRESHOLDS["many_ports_5min"],
        "operator": ">=",
    },
    "R-DNS-VOLUME-HIGH": {
        "description": "High DNS request volume in a five-minute window",
        "feature": "win5_dns_count",
        "threshold": RULE_THRESHOLDS["dns_volume_high"],
        "operator": ">=",
    },
    "R-DNS-LARGE-QUERY": {
        "description": "Large average DNS flow size (query and response bytes) in a five-minute window",
        "feature": "win5_dns_avg_bytes",
        "threshold": RULE_THRESHOLDS["dns_large_query_avg_bytes"],
        "operator": ">=",
    },
}

# The DNS features describe the source host's last five minutes, so every flow of a host with large DNS carries them.
# Until 31 Dec 2026 the DNS rules therefore also fired on that host's web traffic (104,591 HTTPS flows of the test
# networks). They now count on DNS flows only. Chosen on the non-test networks, on each of which it is better
# (mean rules-only F1 0.496 -> 0.572); docs/evaluation/audit_2026-12-31.md. dns_flows_only=False gives the old result.
DNS_RULES = ("R-DNS-VOLUME-HIGH", "R-DNS-LARGE-QUERY")
DNS_PORT = 53

RULE_COLUMNS = [definition["feature"] for definition in RULE_DEFINITIONS.values()]

# The development values above, kept by rule ID so the comparison table can
# always report them next to the thresholds tuned on validation data.
# The first tuning (2 Dec 2026), on santos alone; kept as a comparison row.
SANTOS_ONLY_RULE_THRESHOLDS = {
    "R-MANY-PORTS-5MIN": 10.0,
    "R-DNS-VOLUME-HIGH": 1000.0,
    "R-DNS-LARGE-QUERY": 500.0,
}

PROVISIONAL_RULE_THRESHOLDS = {
    "R-MANY-PORTS-5MIN": 20.0,
    "R-DNS-VOLUME-HIGH": 50.0,
    "R-DNS-LARGE-QUERY": 150.0,
}


def _get_value(row, column: str) -> float:
    """Read a numeric feature from a dictionary or pandas Series."""

    if isinstance(row, (Mapping, pd.Series)):
        value = row.get(column, 0)
    else:
        raise TypeError(
            "A rule input must be a dictionary or pandas Series."
        )

    if pd.isna(value):
        return 0.0

    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def rule_thresholds(overrides=None) -> dict[str, float]:
    """Threshold per rule ID: the defaults in RULE_DEFINITIONS, updated by overrides.

    overrides maps rule IDs to thresholds, e.g. the values tuned on validation
    data and stored in the model bundle (see tune_rule_thresholds()).
    """

    thresholds = {
        rule_id: float(definition["threshold"])
        for rule_id, definition in RULE_DEFINITIONS.items()
    }

    for rule_id, value in (overrides or {}).items():
        if rule_id not in thresholds:
            raise ValueError(f"Unknown rule ID: {rule_id}")
        thresholds[rule_id] = float(value)

    return thresholds


def _is_dns(row) -> bool:
    """False only when the row has ports and neither is 53 (a table without ports cannot be scoped)."""
    ports = [row.get("dst_port"), row.get("src_port")]
    return all(p is None for p in ports) or any(p is not None and not pd.isna(p) and int(p) == DNS_PORT for p in ports)


def detect_rule_hits(row, thresholds=None, dns_flows_only: bool = True) -> list[str]:
    """Return the IDs of all rules triggered by one flow, in rule order."""

    limits = rule_thresholds(thresholds)
    if not isinstance(row, (Mapping, pd.Series)):
        raise TypeError("A rule input must be a dictionary or pandas Series.")
    skipped = DNS_RULES if dns_flows_only and not _is_dns(row) else ()

    return [
        rule_id
        for rule_id, definition in RULE_DEFINITIONS.items()
        if rule_id not in skipped and _get_value(row, definition["feature"]) >= limits[rule_id]
    ]


def _dns_mask(df: pd.DataFrame) -> np.ndarray:
    """_is_dns() for a table."""
    ports = [pd.to_numeric(df[c], errors="coerce").eq(DNS_PORT).to_numpy() for c in ("dst_port", "src_port") if c in df]
    return np.logical_or.reduce(ports) if ports else np.ones(len(df), dtype=bool)


def _rule_matrix(df: pd.DataFrame, thresholds=None, dns_flows_only: bool = True) -> np.ndarray:
    """Boolean matrix (rows x rules, in rule order): does each rule fire on each row?

    Same semantics as detect_rule_hits(): missing or non-numeric values count as 0.
    """

    if not isinstance(df, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame.")

    missing = [column for column in RULE_COLUMNS if column not in df.columns]

    if missing:
        raise ValueError(
            "Missing rule input columns: " + ", ".join(missing)
        )

    limits = rule_thresholds(thresholds)
    dns = _dns_mask(df) if dns_flows_only else np.ones(len(df), dtype=bool)

    columns = []
    for rule_id, definition in RULE_DEFINITIONS.items():
        values = pd.to_numeric(df[definition["feature"]], errors="coerce")
        values = values.fillna(0.0).to_numpy(dtype=float)
        columns.append((values >= limits[rule_id]) & (dns if rule_id in DNS_RULES else True))

    return np.column_stack(columns) if columns else np.zeros((len(df), 0), bool)


def apply_rules(df: pd.DataFrame, thresholds=None) -> list[list[str]]:
    """Apply all detection rules to every row in a feature table.

    Returns one list of rule IDs per input row, preserving row order.
    """

    matrix = _rule_matrix(df, thresholds)
    rule_ids = list(RULE_DEFINITIONS)

    return [
        [rule_ids[i] for i in np.flatnonzero(row)] if row.any() else []
        for row in matrix
    ]


def rules_predict(df: pd.DataFrame, thresholds=None, dns_flows_only: bool = True) -> list[int]:
    """Return binary rule-only predictions: 1 if any rule fires."""

    return _rule_matrix(df, thresholds, dns_flows_only).any(axis=1).astype(int).tolist()


def get_rule_summary(df: pd.DataFrame, thresholds=None) -> dict:
    """Summarize rule activity across a feature table."""

    matrix = _rule_matrix(df, thresholds)
    flagged_rows = int(matrix.any(axis=1).sum())

    return {
        "total_flows": len(df),
        "flagged_flows": flagged_rows,
        "unflagged_flows": len(df) - flagged_rows,
        "rule_counts": {
            rule_id: int(matrix[:, i].sum())
            for i, rule_id in enumerate(RULE_DEFINITIONS)
        },
    }


# Candidate thresholds searched on validation data. They span the provisional
# value of each rule by roughly an order of magnitude in both directions.
RULE_THRESHOLD_GRID = {
    "R-MANY-PORTS-5MIN": [3, 5, 10, 15, 20, 30, 50, 75, 100, 150, 200],
    "R-DNS-VOLUME-HIGH": [5, 10, 20, 30, 50, 75, 100, 150, 200, 300, 500, 1000],
    "R-DNS-LARGE-QUERY": [100, 150, 200, 250, 300, 350, 400, 450, 500, 750, 1000, 1500, 2000],
}


def _metrics(y_true: np.ndarray, predicted: np.ndarray) -> dict:
    """Same quantities as evaluation.evaluate_predictions(), computed with numpy (fast)."""
    tp = int(np.sum(predicted & y_true))
    fp = int(np.sum(predicted & ~y_true))
    fn = int(np.sum(~predicted & y_true))
    tn = int(len(y_true) - tp - fp - fn)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"precision": precision, "recall": recall, "f1": f1,
            "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
            "accuracy": (tp + tn) / len(y_true), "tn": tn, "fp": fp, "fn": fn, "tp": tp}


def tune_rule_thresholds(validation: pd.DataFrame, grid=None, by_network: bool = False):
    """M-2/M-3: choose the rule thresholds on non-test data only.

    Every combination in the grid is scored as a rules-only detector (alert when
    any rule fires) against the labels. The best combination has the highest F1,
    then the highest precision, then the highest (most conservative) thresholds.

    by_network=False scores the rows pooled (the original single-network tuning).
    by_network=True scores each network separately and ranks by the MEAN F1 and
    mean precision over the networks, so one network cannot set the thresholds
    (2 Dec 2026: tuned on santos alone, the DNS size rule landed above the
    exfiltration size of the other networks). The table then also has per-network F1.

    Returns (thresholds by rule ID, table of every combination). The test networks
    must not be passed in; nothing here reads them.
    """

    from itertools import product

    grid = grid or RULE_THRESHOLD_GRID
    rule_ids = list(RULE_DEFINITIONS)

    if set(grid) != set(rule_ids):
        raise ValueError("The grid needs candidates for every rule ID.")

    if "label" not in validation.columns:
        raise ValueError("Validation data must contain the 'label' column.")

    if by_network and "network" not in validation.columns:
        raise ValueError("by_network tuning needs the 'network' column.")

    y_true = validation["label"].astype(int).to_numpy().astype(bool)
    values = {
        rule_id: pd.to_numeric(
            validation[RULE_DEFINITIONS[rule_id]["feature"]], errors="coerce"
        ).fillna(0.0).to_numpy(dtype=float)
        for rule_id in rule_ids
    }
    dns = _dns_mask(validation)
    fires = {
        rule_id: {t: (values[rule_id] >= t) & (dns if rule_id in DNS_RULES else True) for t in grid[rule_id]}
        for rule_id in rule_ids
    }
    groups = (
        {n: (validation["network"].astype(str) == n).to_numpy()
         for n in sorted(validation["network"].astype(str).unique())}
        if by_network else {}
    )

    rows = []
    for combo in product(*(grid[rule_id] for rule_id in rule_ids)):
        predicted = np.zeros(len(validation), dtype=bool)
        for rule_id, threshold in zip(rule_ids, combo):
            predicted |= fires[rule_id][threshold]
        row = {**dict(zip(rule_ids, combo)), **_metrics(y_true, predicted)}
        if by_network:
            per = {n: _metrics(y_true[m], predicted[m]) for n, m in groups.items()}
            row["pooled_f1"] = row["f1"]
            row["f1"] = float(np.mean([v["f1"] for v in per.values()]))
            row["precision"] = float(np.mean([v["precision"] for v in per.values()]))
            row.update({f"f1_{n}": v["f1"] for n, v in per.items()})
        rows.append(row)

    table = pd.DataFrame(rows).sort_values(
        ["f1", "precision", *rule_ids], ascending=False
    ).reset_index(drop=True)

    best = {rule_id: float(table.loc[0, rule_id]) for rule_id in rule_ids}

    return best, table
