"""M-2: Explainable rule-based network traffic detection.

Rules use only the window features in the shared SentinelAI feature contract.
The rule IDs are the ones the O-1 knowledge base maps to ATT&CK techniques
(sentinelai/frameworks/technique_stage_mapping.json), so keep them unchanged.
Thresholds are provisional development values and require validation
against the real AIT dataset before final reporting.
"""

from __future__ import annotations

from collections.abc import Mapping

import pandas as pd


# Provisional thresholds from the M1-M6 development notebook. Tune them on the
# validation networks: win5_dns_avg_bytes counts both directions of each DNS
# flow (Habiba's bytes = client + server bytes), so 150 is low for real DNS.
RULE_THRESHOLDS = {
    "many_ports_5min": 20,
    "dns_volume_high": 50,
    "dns_large_query_avg_bytes": 150,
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


def detect_rule_hits(row) -> list[str]:
    """Return the IDs of all rules triggered by one flow, in rule order."""

    return [
        rule_id
        for rule_id, definition in RULE_DEFINITIONS.items()
        if _get_value(row, definition["feature"]) >= definition["threshold"]
    ]


def apply_rules(df: pd.DataFrame) -> list[list[str]]:
    """Apply all detection rules to every row in a feature table.

    Returns one list of rule IDs per input row, preserving row order.
    """

    if not isinstance(df, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame.")

    missing = [column for column in RULE_COLUMNS if column not in df.columns]

    if missing:
        raise ValueError(
            "Missing rule input columns: " + ", ".join(missing)
        )

    return [
        detect_rule_hits(row)
        for _, row in df.iterrows()
    ]


def rules_predict(df: pd.DataFrame) -> list[int]:
    """Return binary rule-only predictions: 1 if any rule fires."""

    return [
        int(bool(hits))
        for hits in apply_rules(df)
    ]


def get_rule_summary(df: pd.DataFrame) -> dict:
    """Summarize rule activity across a feature table."""

    hits_by_row = apply_rules(df)

    counts = {
        rule_id: 0
        for rule_id in RULE_DEFINITIONS
    }

    for row_hits in hits_by_row:
        for rule_id in row_hits:
            counts[rule_id] += 1

    flagged_rows = sum(
        bool(row_hits)
        for row_hits in hits_by_row
    )

    return {
        "total_flows": len(df),
        "flagged_flows": flagged_rows,
        "unflagged_flows": len(df) - flagged_rows,
        "rule_counts": counts,
    }
