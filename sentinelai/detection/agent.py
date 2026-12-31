
"""M-5: Detection Agent using the shared SentinelAI feature and Alert contracts."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib

import joblib
import numpy as np
import pandas as pd

from sentinelai.detection.context import context_features, load_context_model
from sentinelai.detection.fusion import load_fusion_model
from sentinelai.detection.rules import RULE_COLUMNS, _rule_matrix, apply_rules, rule_thresholds
from sentinelai.contracts.messages import validate_message
from sentinelai.platform.shared_memory import SharedMemory


def _utc_timestamp(value):
    """Convert a contract timestamp into UTC ISO 8601 format."""
    timestamp = pd.to_datetime(value, utc=True)

    if pd.isna(timestamp):
        raise ValueError(f"Invalid flow timestamp: {value}")

    return timestamp.isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _utc_timestamps(values) -> list[str]:
    """Vectorised _utc_timestamp(): same format, one conversion for all rows."""
    timestamps = pd.to_datetime(pd.Series(list(values), dtype=object), utc=True, format="mixed")

    if timestamps.isna().any():
        bad = list(values)[int(np.flatnonzero(timestamps.isna().to_numpy())[0])]
        raise ValueError(f"Invalid flow timestamp: {bad}")

    return (
        timestamps.dt.strftime("%Y-%m-%dT%H:%M:%S.%f").str[:-3] + "Z"
    ).tolist()


def load_model_bundle(model_path) -> dict:
    """Load a model saved by save_model_bundle() and check what it holds.

    joblib files are pickles, and loading one can run code. Only load model
    files you trained yourself; outputs/ is never committed or shared.
    """
    bundle = joblib.load(model_path)

    required = ("model", "threshold", "feature_columns")

    if not isinstance(bundle, dict) or not set(required) <= set(bundle):
        raise ValueError(
            f"{model_path} is not a Detection Agent model bundle "
            f"(it needs {', '.join(required)})."
        )

    model = bundle["model"]

    if not hasattr(model, "predict_proba") or 1 not in list(
        getattr(model, "classes_", [])
    ):
        raise ValueError(
            "The bundled model must be a fitted classifier that "
            "has seen the attack label 1."
        )

    _check_threshold(bundle["threshold"])

    # Tuned rule thresholds are optional (older bundles have none); unknown
    # rule IDs are refused.
    rule_thresholds(bundle.get("rule_thresholds"))

    return bundle


def _check_threshold(value) -> float:
    threshold = float(value)

    if not 0.0 <= threshold <= 1.0:
        raise ValueError(
            f"The threshold must be between 0 and 1, not {threshold}."
        )

    return threshold


def alert_id_for_flow(flow_id) -> str:
    """Alert ID of a flow: 64 bits of the flow ID's hash (two flows sharing an ID would
    silently drop the second alert)."""
    return "alert-" + hashlib.sha256(str(flow_id).encode()).hexdigest()[:16]


def build_flow_alert(row, score: float, hits: list, rf_flag: bool, created_at: str, first_seen: str,
                     last_seen: str, context_block: dict | None = None, rules_block: dict | None = None) -> dict:
    """One contract-valid Alert for a flagged flow (batch and streaming Detection Agent).

    rules_block (optional, streaming agent): the rule-threshold version in force.
    """
    rule_flag = bool(hits)
    if rf_flag and rule_flag:
        detector = "hybrid"
    elif rf_flag:
        detector = "rf"
    elif rule_flag:
        detector = "rules"
    else:
        # Contextual policy only: neither stage-one detector fired; host and
        # DNS context raised the score (the reasons are in "context").
        detector = "context"

    raw_id = str(row["flow_id"])
    protocol = int(row["protocol"])

    if protocol not in {6, 17}:
        raise ValueError(
            f"Unsupported protocol for flow {raw_id}: {protocol}"
        )

    payload = {
        "message_id": alert_id_for_flow(raw_id),
        "message_type": "Alert",
        "schema_version": "1.0",
        "created_at": created_at,
        "producer": "detection_agent",
        "evidence_refs": (
            [f"flow:{raw_id}"]
            + [f"rule:{rule}" for rule in hits]
        ),
        "network": str(row["network"]),
        "detector": detector,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "src_ip": str(row["src_ip"]),
        "dst_ip": str(row["dst_ip"]),
        # Flow alerts name both endpoints. host_ip is for IDS alerts
        # that only know the reporting host (message contract).
        "host_ip": None,
        "src_port": int(row["src_port"]),
        "dst_port": int(row["dst_port"]),
        "protocol": protocol,
        # Every flow is scored, so every flow alert carries its score; a
        # rules-only alert simply has a score under the model's threshold.
        "rf_score": float(score),
        "rule_hits": list(hits),
        "ids_source": None,
        "signature": None,
        "user": None,
        "hostname": None,
        "summary": (
            f"{detector} detection for flow {raw_id}; "
            f"rules={list(hits)}; RF score={float(score):.4f}"
            + (
                f"; context score={context_block['score']:.4f}."
                if context_block is not None else "."
            )
        ),
    }
    if context_block is not None:
        payload["context"] = context_block
    if rules_block is not None:
        payload["rules"] = rules_block

    errors = validate_message(payload)

    if errors:
        raise ValueError(
            "Generated Alert violates shared message contract: "
            + "; ".join(errors)
        )
    return payload


class DetectionAgent:

    def __init__(
        self,
        model_path,
        memory,
        decision_policy="or",
        threshold_override=None,
        context_model_path=None,
        fusion_model_path=None,
    ):
        self.bundle = load_model_bundle(model_path)

        self.memory = (
            memory
            if hasattr(memory, "write") and hasattr(memory, "read")
            else SharedMemory(str(memory))
        )

        if decision_policy not in {"or", "and", "contextual", "fusion"}:
            raise ValueError("decision_policy must be 'or', 'and', 'contextual' or 'fusion'")

        # "fusion" (opt-in, docs/evaluation/fusion.md): a weighted vote or a stacked model
        # combines the RF score with the rule decisions. "or" stays the default: no fusion
        # method beat it on the held-out non-test networks.
        self.fusion = None
        if decision_policy == "fusion":
            if fusion_model_path is None:
                raise ValueError("decision_policy 'fusion' needs fusion_model_path")
            if threshold_override is not None:
                raise ValueError("threshold_override does not apply to the fusion policy")
            self.fusion = load_fusion_model(fusion_model_path)
            tuned_with = self.fusion.provenance.get("rule_thresholds")
            in_use = rule_thresholds(self.bundle.get("rule_thresholds"))
            if tuned_with is not None and rule_thresholds(tuned_with) != in_use:
                raise ValueError("The fusion model was tuned with other rule thresholds than the RF bundle uses.")
        elif fusion_model_path is not None:
            raise ValueError("fusion_model_path is only used with decision_policy='fusion'")

        # "contextual" (opt-in, research result in docs/research/agent_intelligence_upgrade.md):
        # alert when the calibrated second-stage score, which adds past-only host and
        # DNS context to the RF score and rule decisions, reaches its validation threshold.
        # "or" stays the default; published results were produced with it.
        self.context_model = None
        if decision_policy == "contextual":
            if context_model_path is None:
                raise ValueError("decision_policy 'contextual' needs context_model_path")
            self.context_model = load_context_model(context_model_path)
            if abs(self.context_model.rf_threshold - float(self.bundle["threshold"])) > 1e-9:
                raise ValueError(
                    "The context model was trained with RF threshold "
                    f"{self.context_model.rf_threshold}, the RF bundle uses {self.bundle['threshold']}."
                )
            if threshold_override is not None:
                raise ValueError("threshold_override does not apply to the contextual policy")
        elif context_model_path is not None:
            raise ValueError("context_model_path is only used with decision_policy='contextual'")

        self.decision_policy = decision_policy

        self.threshold = _check_threshold(
            threshold_override
            if threshold_override is not None
            else self.bundle["threshold"]
        )

    def run(self, frame, memory=None):
        """Score runtime flows without labels and publish valid Alerts."""

        mem = memory or self.memory

        required = {
            "flow_id",
            "network",
            "start_time",
            "end_time",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            *RULE_COLUMNS,
        }

        missing = sorted(required - set(frame.columns))

        if missing:
            raise ValueError(
                f"Detection Agent input missing fields: {missing}"
            )

        feature_columns = self.bundle["feature_columns"]

        missing_model_features = sorted(
            set(feature_columns) - set(frame.columns)
        )

        if missing_model_features:
            raise ValueError(
                "Model input columns missing: "
                f"{missing_model_features}"
            )

        X = frame[feature_columns].apply(pd.to_numeric, errors="coerce")

        if not np.isfinite(X.to_numpy(dtype=float)).all():
            raise ValueError(
                "Model inputs contain missing, non-numeric or non-finite values."
            )

        probabilities = self.bundle["model"].predict_proba(X)[
            :, list(self.bundle["model"].classes_).index(1)
        ]

        existing = {
            message["message_id"]
            for message in mem.read("Alert")
        }

        written = []

        # Rules use the thresholds stored with the model (tuned on validation
        # data) when the bundle has them, otherwise the defaults in rules.py.
        all_hits = apply_rules(frame, self.bundle.get("rule_thresholds"))
        rf_flags = probabilities >= self.threshold
        rule_flags = np.array([bool(h) for h in all_hits], dtype=bool)
        context_scores = None
        if self.decision_policy == "contextual":
            features = context_features(
                frame.drop(columns=[c for c in ("label", "label_raw") if c in frame.columns]),
                probabilities,
                rf_threshold=self.threshold,
                rule_thresholds=self.bundle.get("rule_thresholds"),
            )
            context_scores = self.context_model.probability(features)
            flagged_rows = context_scores >= self.context_model.threshold
        elif self.fusion is not None:
            flagged_rows = self.fusion.predict(
                probabilities, _rule_matrix(frame, self.bundle.get("rule_thresholds"))
            )
            # Flagged without a rule: the RF score is the evidence, even below the RF's own threshold.
            rf_flags = rf_flags | (flagged_rows & ~rule_flags)
        else:
            flagged_rows = (
                np.logical_or(rf_flags, rule_flags)
                if self.decision_policy == "or"
                else np.logical_and(rf_flags, rule_flags)
            )

        positions = np.flatnonzero(flagged_rows)
        context_blocks = {}
        if context_scores is not None and len(positions):
            reasons = self.context_model.explain_batch(features.iloc[positions])
            model_name = f"{self.context_model.version}:{self.context_model.fingerprint()}"
            for position, factors in zip(positions, reasons):
                context_blocks[int(position)] = {
                    "score": round(float(context_scores[position]), 6),
                    "threshold": float(self.context_model.threshold),
                    "model": model_name,
                    "factors": factors,
                }
        # Rows and timestamps of the flagged flows, converted once (not per row).
        rows = frame.iloc[positions].to_dict("records")
        first_seen_all = _utc_timestamps(frame["start_time"].iloc[positions])
        last_seen_all = _utc_timestamps(frame["end_time"].iloc[positions])
        created_at = (
            datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )

        for k, position in enumerate(positions):

            row = rows[k]
            score = probabilities[position]
            hits = all_hits[position]

            raw_id = str(row["flow_id"])
            message_id = alert_id_for_flow(raw_id)

            if message_id in existing:
                continue

            payload = build_flow_alert(
                row, float(score), hits, bool(rf_flags[position]), created_at,
                first_seen_all[k], last_seen_all[k], context_blocks.get(int(position)),
            )

            existing.add(message_id)
            written.append(payload)

        # One transaction for the whole batch when the store supports it
        # (SharedMemory.write_many); every alert was validated above.
        if hasattr(mem, "write_many"):
            mem.write_many(written)
        else:
            for payload in written:
                mem.write(payload)

        return written
