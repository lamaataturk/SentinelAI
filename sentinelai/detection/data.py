
"""Data loading and validation for SentinelAI detection.

Supports both:
1. The original shared team feature contract.
2. Habiba's proposed H5 feature contract (version 0.2).

The shared team contract remains unchanged.
"""

from pathlib import Path

import numpy as np
import pandas as pd

from sentinelai.contracts.features import (
    ALL_COLUMNS,
    model_input_columns,
    add_ip_model_features,
    validate_feature_frame,
)


# Original shared team contract. Kept for backward compatibility.
FEATURE_COLUMNS = model_input_columns()
REQUIRED_COLUMNS = ALL_COLUMNS
TARGET_COLUMN = "label"

# H5 contract version 0.2.
H5_CONTRACT_VERSION = "0.2"
H5_TARGET_COLUMN = "y"

H5_FEATURE_COLUMNS = [
    "is_tcp",
    "tcp_handshake_complete",
    "dst_port",
    "dst_port_wellknown",
    "duration_ms",
    "c_pkts",
    "s_pkts",
    "c_bytes",
    "s_bytes",
    "c_bytes_per_pkt",
    "s_bytes_per_pkt",
    "c_bytes_share",
    "c_syn",
    "c_fin",
    "c_rst",
    "s_syn",
    "s_fin",
    "s_rst",
    "c_pkts_data",
    "s_pkts_data",
    "c_pkts_retx",
    "s_pkts_retx",
    "w5_conn_count",
    "w5_distinct_dst_ports",
    "w5_distinct_dst_hosts",
    "w5_dns_count",
    "w5_dns_bytes",
    "w5_dns_mean_bytes",
]

H5_METADATA_COLUMNS = [
    "flow_id",
    "network",
    "source_file",
    "event_end_ms",
    "src_ip",
    "dst_ip",
]

H5_LABEL_COLUMNS = [
    "y",
    "label_original",
]

H5_REQUIRED_COLUMNS = (
    H5_METADATA_COLUMNS
    + H5_LABEL_COLUMNS
    + H5_FEATURE_COLUMNS
)


def validate_feature_table(df: pd.DataFrame) -> list[str]:
    """Validate a legacy feature table against the shared contract."""
    if not isinstance(df, pd.DataFrame):
        return ["Input must be a pandas DataFrame."]

    return validate_feature_frame(df)


def validate_h5_feature_table(df: pd.DataFrame) -> list[str]:
    """Validate the H5 feature table without using metadata as features."""

    if not isinstance(df, pd.DataFrame):
        return ["Input must be a pandas DataFrame."]

    errors = []

    if df.empty:
        errors.append("H5 feature table is empty.")
        return errors

    missing = [
        column for column in H5_REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing:
        errors.append(
            "Missing H5 columns: " + ", ".join(missing)
        )
        return errors

    if df["flow_id"].isna().any():
        errors.append("flow_id contains missing values.")

    if df["network"].isna().any():
        errors.append("network contains missing values.")

    if df["flow_id"].duplicated().any():
        errors.append("flow_id contains duplicate values.")

    labels = pd.to_numeric(df[H5_TARGET_COLUMN], errors="coerce")

    if labels.isna().any():
        errors.append("H5 target y contains missing or non-numeric values.")
    elif not set(labels.unique()).issubset({0, 1}):
        errors.append("H5 target y must contain only 0 and 1.")

    for column in H5_FEATURE_COLUMNS:
        values = pd.to_numeric(df[column], errors="coerce")

        if values.isna().any():
            errors.append(
                f"H5 feature '{column}' contains missing or non-numeric values."
            )
            continue

        if not np.isfinite(values.to_numpy(dtype=float)).all():
            errors.append(
                f"H5 feature '{column}' contains non-finite values."
            )

    return errors


def _read_feature_file(path: Path) -> pd.DataFrame:
    """Read a supported CSV or Parquet file."""

    suffix = path.suffix.lower()

    if suffix == ".csv":
        return pd.read_csv(path)

    if suffix in {".parquet", ".pq"}:
        return pd.read_parquet(path)

    raise ValueError(
        f"Unsupported file format: {suffix}. Use CSV or Parquet."
    )


def load_feature_table(path: str | Path) -> pd.DataFrame:
    """Load and validate either an H5 or legacy feature table."""

    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(f"Feature file not found: {path}")

    df = _read_feature_file(path)

    # Identify H5 using its distinctive target and feature columns.
    is_h5 = (
        H5_TARGET_COLUMN in df.columns
        and all(
            column in df.columns
            for column in H5_FEATURE_COLUMNS
        )
    )

    if is_h5:
        errors = validate_h5_feature_table(df)

        if errors:
            raise ValueError(
                "H5 feature validation failed:\n- "
                + "\n- ".join(errors)
            )

        return df.copy()

    # Original shared-contract loading remains unchanged.
    errors = validate_feature_table(df)

    if errors:
        raise ValueError(
            "Feature contract validation failed:\n- "
            + "\n- ".join(errors)
        )

    prepared = add_ip_model_features(df.copy())

    for column in FEATURE_COLUMNS:
        prepared[column] = pd.to_numeric(
            prepared[column],
            errors="coerce",
        )

        values = prepared[column].to_numpy(dtype=float)

        if not np.isfinite(values).all():
            raise ValueError(
                f"Model input '{column}' contains missing, "
                "non-numeric, or non-finite values."
            )

    return prepared


def load_feature_csv(path: str | Path) -> pd.DataFrame:
    """Backward-compatible CSV loader."""
    return load_feature_table(path)


def get_model_features(df: pd.DataFrame) -> pd.DataFrame:
    """Return only model input columns for the detected schema."""

    if all(column in df.columns for column in H5_FEATURE_COLUMNS):
        columns = H5_FEATURE_COLUMNS
    else:
        columns = FEATURE_COLUMNS

    missing = [
        column for column in columns
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            "Missing model input columns: " + ", ".join(missing)
        )

    return df.loc[:, columns].copy()


def get_labels(df: pd.DataFrame) -> pd.Series:
    """Return the target column for the detected schema."""

    if H5_TARGET_COLUMN in df.columns:
        return df[H5_TARGET_COLUMN].astype(int).copy()

    if TARGET_COLUMN in df.columns:
        return df[TARGET_COLUMN].astype(int).copy()

    raise ValueError(
        "Dataset must contain either 'y' or 'label'."
    )
