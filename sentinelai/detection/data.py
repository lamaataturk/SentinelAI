"""Data loading and validation for the SentinelAI detection pipeline.

Uses the shared team feature contract as the single source of truth.
Habiba's H-5 build (scripts/build_features.py) writes one file per network,
features_<network>.csv.gz. This module reads one or more of those files, or a
folder of them, checks them against the contract, and then adds the generated
IP model inputs.
"""

from pathlib import Path

import numpy as np
import pandas as pd

from sentinelai.contracts.features import (
    ALL_COLUMNS,
    IP_MODEL_FEATURES,
    add_ip_model_features,
    model_input_columns,
    validate_feature_frame,
)


# Shared aliases used by other detection modules.
FEATURE_COLUMNS = model_input_columns()
FEATURE_COLUMNS_WITHOUT_IP = [
    column for column in FEATURE_COLUMNS if column not in IP_MODEL_FEATURES
]
REQUIRED_COLUMNS = ALL_COLUMNS
TARGET_COLUMN = "label"
FEATURE_FILE_PATTERN = "features_*.csv.gz"


def validate_feature_table(df: pd.DataFrame) -> list[str]:
    """Validate the original feature table against the shared contract."""
    if not isinstance(df, pd.DataFrame):
        return ["Input must be a pandas DataFrame."]

    return validate_feature_frame(df)


def feature_files(paths) -> list[Path]:
    """Expand feature files and folders into a list of files.

    A folder contributes every features_<network>.csv.gz file inside it,
    which is how Habiba's build script names its output.
    """
    if isinstance(paths, (str, Path)):
        paths = [paths]

    files = []

    for path in map(Path, paths):
        if path.is_dir():
            found = sorted(path.glob(FEATURE_FILE_PATTERN))

            if not found:
                raise FileNotFoundError(
                    f"No {FEATURE_FILE_PATTERN} files in {path}"
                )

            files.extend(found)
        elif path.exists():
            files.append(path)
        else:
            raise FileNotFoundError(f"Feature file not found: {path}")

    return files


def _read_table(path: Path) -> pd.DataFrame:
    name = path.name.lower()

    if name.endswith((".csv", ".csv.gz")):
        return pd.read_csv(path)

    if name.endswith((".parquet", ".pq")):
        return pd.read_parquet(path)

    raise ValueError(
        f"Unsupported file format: {path.name}. "
        "Use .csv, .csv.gz or .parquet."
    )


def load_feature_tables(paths) -> pd.DataFrame:
    """Load, combine, validate, and prepare one or more feature files."""

    frames = [_read_table(path) for path in feature_files(paths)]
    df = pd.concat(frames, ignore_index=True)

    # Step 1: Validate the original source data. This also catches a flow ID
    # that appears in more than one file.
    errors = validate_feature_table(df)

    if errors:
        raise ValueError(
            "Feature contract validation failed:\n- "
            + "\n- ".join(errors)
        )

    # Step 2: Generate IP model features.
    # These four columns are not expected in the original files.
    prepared = add_ip_model_features(df)

    # Step 3: Check model inputs are numeric and finite.
    for column in FEATURE_COLUMNS:
        prepared[column] = pd.to_numeric(prepared[column], errors="coerce")
        values = prepared[column].to_numpy(dtype=float)

        if not np.isfinite(values).all():
            raise ValueError(
                f"Model input '{column}' contains missing, "
                "non-numeric, or non-finite values."
            )

    return prepared


def load_feature_table(path) -> pd.DataFrame:
    """Load one feature file, or one folder of feature files."""
    return load_feature_tables([path])


def load_feature_csv(path) -> pd.DataFrame:
    """Backward-compatible CSV loader."""
    return load_feature_tables([path])


def get_model_features(df: pd.DataFrame, columns=None) -> pd.DataFrame:
    """Return the model input columns (the contract's list by default)."""

    columns = list(columns or FEATURE_COLUMNS)
    missing = [column for column in columns if column not in df.columns]

    if missing:
        raise ValueError(
            "Missing model input columns: " + ", ".join(missing)
        )

    return df.loc[:, columns].copy()


def get_labels(df: pd.DataFrame) -> pd.Series:
    """Return the agreed binary target column."""

    if TARGET_COLUMN not in df.columns:
        raise ValueError(f"Missing target column: {TARGET_COLUMN}")

    return df[TARGET_COLUMN].astype(int).copy()
