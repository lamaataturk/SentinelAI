
"""M-2: Explainable rule-based network traffic detection.

Supports H5 feature contract 0.2 and legacy team feature names.
Rule thresholds remain provisional pending validation.
"""

from __future__ import annotations

from collections.abc import Mapping

import pandas as pd


RULE_THRESHOLDS = {
    "many_ports_5min": 20,
    "dns_volume_high": 50,
    "dns_large_query_avg_bytes": 150,
}

RULE_DEFINITIONS = {
    "R-MANY-PORTS-5MIN": {
        "description": "Many distinct destination ports in a five-minute window",
        "feature": "w5_distinct_dst_ports",
        "threshold": RULE_THRESHOLDS["many_ports_5min"],
        "operator": ">=",
    },
    "R-DNS-VOLUME-HIGH": {
        "description": "High DNS request volume in a five-minute window",
        "feature": "w5_dns_count",
        "threshold": RULE_THRESHOLDS["dns_volume_high"],
        "operator": ">=",
    },
    "R-DNS-LARGE-QUERY": {
        "description": "Large average DNS request size in a five-minute window",
        "feature": "w5_dns_mean_bytes",
        "threshold": RULE_THRESHOLDS["dns_large_query_avg_bytes"],
        "operator": ">=",
    },
}

FEATURE_ALIASES = {
    "w5_distinct_dst_ports": "win5_distinct_dst_ports",
    "w5_dns_count": "win5_dns_count",
    "w5_dns_mean_bytes": "win5_dns_avg_bytes",
}


def _get_value(row, column: str) -> float:
    """Read a numeric feature from a dictionary or pandas Series."""

    if isinstance(row, (Mapping, pd.Series)):
        value = row.get(column, None)
        if value is None:
            legacy_name = FEATURE_ALIASES.get(column)
            value = row.get(legacy_name, 0) if legacy_name else 0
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
    """Return the IDs of all rules triggered by one flow."""

    hits = []

    # Legacy multi-port rule retained for backward compatibility.
    if (
        isinstance(row, (Mapping, pd.Series))
        and "w5_distinct_dst_ports" in row
        and _get_value(row, "w5_distinct_dst_ports") >= 10
    ):
        hits.append("R-MULTI-PORT-SCAN")

    distinct_ports = _get_value(row, "w5_distinct_dst_ports")
    if distinct_ports >= RULE_THRESHOLDS["many_ports_5min"]:
        hits.append("R-MANY-PORTS-5MIN")

    dns_count = _get_value(row, "w5_dns_count")
    if dns_count >= RULE_THRESHOLDS["dns_volume_high"]:
        hits.append("R-DNS-VOLUME-HIGH")

    dns_average_bytes = _get_value(row, "w5_dns_mean_bytes")
    if dns_average_bytes >= RULE_THRESHOLDS["dns_large_query_avg_bytes"]:
        hits.append("R-DNS-LARGE-QUERY")

    return hits


def apply_rules(df: pd.DataFrame) -> list[list[str]]:
    """Apply rules to every row, preserving input order."""

    if not isinstance(df, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame.")

    h5_columns = [
        "w5_distinct_dst_ports",
        "w5_dns_count",
        "w5_dns_mean_bytes",
    ]

    legacy_columns = [
        "win5_distinct_dst_ports",
        "win5_dns_count",
        "win5_dns_avg_bytes",
    ]

    if all(column in df.columns for column in h5_columns):
        required_columns = h5_columns
    elif all(column in df.columns for column in legacy_columns):
        required_columns = legacy_columns
    else:
        missing = [
            column for column in h5_columns
            if column not in df.columns
        ]
        raise ValueError(
            "Missing H5 or legacy rule input columns: "
            + ", ".join(missing)
        )

    return [
        detect_rule_hits(row)
        for _, row in df.iterrows()
    ]


def rules_predict(df: pd.DataFrame) -> list[int]:
    """Return binary rule-only predictions."""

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
            if rule_id in counts:
                counts[rule_id] += 1

    flagged_rows = sum(bool(row_hits) for row_hits in hits_by_row)

    return {
        "total_flows": len(df),
        "flagged_flows": flagged_rows,
        "unflagged_flows": len(df) - flagged_rows,
        "rule_counts": counts,
    }
