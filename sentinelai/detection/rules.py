"""M-2: Explainable rule-based network traffic detection.

Rules use only the window features in the shared SentinelAI feature contract.
The rule IDs are the ones the O-1 knowledge base maps to ATT&CK techniques
(sentinelai/frameworks/technique_stage_mapping.json), so keep them unchanged.
The thresholds below were tuned on the H-6 validation network (santos) with
tune_rule_thresholds() on 2 Dec 2026; the development values are kept in
PROVISIONAL_RULE_THRESHOLDS. The model bundle stores the tuned values it was
evaluated with, and the Detection Agent applies those.
"""

from __future__ import annotations

from collections.abc import Mapping

import numpy as np
import pandas as pd


# Tuned on validation (santos, 2 Dec 2026; outputs/m3_rule_thresholds.json).
# * many ports: 10 (was 20); precision on validation 0.99 from 10 up to 100.
# * DNS volume: 1000 (was 50). AIT's DNS exfiltration is low and slow (about 20
#   DNS flows per 5 minutes) while normal resolvers often pass 50, so on
#   validation this rule only added false positives at every value where it
#   fires; 1000 is above every validation value (max 641), i.e. it stays quiet.
# * DNS size: 500 (was 150); win5_dns_avg_bytes counts both directions, and the
#   exfiltration averages about 550 bytes.
RULE_THRESHOLDS = {
    "many_ports_5min": 10,
    "dns_volume_high": 1000,
    "dns_large_query_avg_bytes": 500,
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

RULE_COLUMNS = [definition["feature"] for definition in RULE_DEFINITIONS.values()]

# The development values above, kept by rule ID so the comparison table can
# always report them next to the thresholds tuned on validation data.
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


def detect_rule_hits(row, thresholds=None) -> list[str]:
    """Return the IDs of all rules triggered by one flow, in rule order."""

    limits = rule_thresholds(thresholds)

    return [
        rule_id
        for rule_id, definition in RULE_DEFINITIONS.items()
        if _get_value(row, definition["feature"]) >= limits[rule_id]
    ]


def _rule_matrix(df: pd.DataFrame, thresholds=None) -> np.ndarray:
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

    columns = []
    for rule_id, definition in RULE_DEFINITIONS.items():
        values = pd.to_numeric(df[definition["feature"]], errors="coerce")
        values = values.fillna(0.0).to_numpy(dtype=float)
        columns.append(values >= limits[rule_id])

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


def rules_predict(df: pd.DataFrame, thresholds=None) -> list[int]:
    """Return binary rule-only predictions: 1 if any rule fires."""

    return _rule_matrix(df, thresholds).any(axis=1).astype(int).tolist()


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
    "R-DNS-LARGE-QUERY": [100, 150, 200, 250, 300, 400, 500, 750, 1000, 1500, 2000],
}


def tune_rule_thresholds(validation: pd.DataFrame, grid=None):
    """M-2/M-3: choose the rule thresholds on validation data only.

    Every combination in the grid is scored as a rules-only detector (alert when
    any rule fires) against the validation labels. The best combination has the
    highest F1, then the highest precision, then the highest (most conservative)
    thresholds. Returns (thresholds by rule ID, table of every combination).
    The test partition is never read.
    """

    from itertools import product

    from sentinelai.detection.evaluation import evaluate_predictions

    grid = grid or RULE_THRESHOLD_GRID
    rule_ids = list(RULE_DEFINITIONS)

    if set(grid) != set(rule_ids):
        raise ValueError("The grid needs candidates for every rule ID.")

    if "label" not in validation.columns:
        raise ValueError("Validation data must contain the 'label' column.")

    y_true = validation["label"].astype(int).to_numpy()
    values = {
        rule_id: pd.to_numeric(
            validation[RULE_DEFINITIONS[rule_id]["feature"]], errors="coerce"
        ).fillna(0.0).to_numpy(dtype=float)
        for rule_id in rule_ids
    }
    fires = {
        rule_id: {t: values[rule_id] >= t for t in grid[rule_id]}
        for rule_id in rule_ids
    }

    rows = []
    for combo in product(*(grid[rule_id] for rule_id in rule_ids)):
        predicted = np.zeros(len(validation), dtype=bool)
        for rule_id, threshold in zip(rule_ids, combo):
            predicted |= fires[rule_id][threshold]
        metrics = evaluate_predictions(y_true, predicted.astype(int))
        rows.append({**dict(zip(rule_ids, combo)), **metrics})

    table = pd.DataFrame(rows).sort_values(
        ["f1", "precision", *rule_ids], ascending=False
    ).reset_index(drop=True)

    best = {rule_id: float(table.loc[0, rule_id]) for rule_id in rule_ids}

    return best, table
