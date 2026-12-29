"""Train/evaluate/runtime scoring for the Investigation Agent's anomaly-only signal.

The model is unsupervised: fit() never accepts labels. At runtime it only emits
behavioral anomaly signals tied to existing NetFlow evidence references. It is
not ATT&CK evidence and never feeds severity or response policy.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from sentinelai.contracts.features import FLOW_FEATURES, WINDOW_FEATURES
from sentinelai.platform.sqlite_read import connect_readonly

ANOMALY_SCHEMA_VERSION = "1.0"
# Retain feature contract order for stable model files and explanations.
FEATURE_COLUMNS = tuple(FLOW_FEATURES + WINDOW_FEATURES)
MODEL_PARAMETERS = {
    "n_estimators": 100,
    "max_samples": 256,
    "contamination": "auto",
    "random_state": 42,
    "n_jobs": -1,
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _matrix(values) -> np.ndarray:
    matrix = np.asarray(values, dtype=np.float64)
    if matrix.ndim != 2 or matrix.shape[1] != len(FEATURE_COLUMNS):
        raise ValueError(f"Expected an n by {len(FEATURE_COLUMNS)} matrix in contract feature order")
    if not np.isfinite(matrix).all() or (matrix < 0).any():
        raise ValueError("Anomaly model features must be finite and nonnegative")
    return matrix


class FlowAnomalyModel:
    """Log-transform and robust-scale the contract features, then fit Isolation Forest."""

    def __init__(self, *, parameters=None):
        self.parameters = dict(MODEL_PARAMETERS if parameters is None else parameters)
        self.scaler = RobustScaler(quantile_range=(25.0, 75.0))
        self.model = IsolationForest(**self.parameters)
        self.threshold = None
        self.validation_scores = None
        self.training_networks = ()

    @staticmethod
    def _transform(values) -> np.ndarray:
        return np.log1p(_matrix(values))

    def fit(self, values, *, networks):
        """Fit without labels; callers must provide only the configured training networks."""
        matrix = self._transform(values)
        networks = tuple(sorted(set(map(str, networks))))
        if not networks:
            raise ValueError("Training network names are required")
        self.scaler.fit(matrix)
        self.model.fit(self.scaler.transform(matrix))
        self.training_networks = networks
        return self

    def anomaly_scores(self, values) -> np.ndarray:
        return -self.model.score_samples(self.scaler.transform(self._transform(values)))

    def fit_validation_threshold(self, values, labels, *, quantiles=None) -> dict:
        """Choose a single cutoff on the validation network; labels are offline-only."""
        from sklearn.metrics import f1_score, precision_score

        y = np.asarray(labels, dtype=np.int8)
        if len(y) != len(values) or not set(np.unique(y)).issubset({0, 1}):
            raise ValueError("Validation labels must align with the validation matrix and be binary")
        scores = self.anomaly_scores(values)
        quantiles = np.linspace(0.50, 0.9995, 500) if quantiles is None else np.asarray(quantiles)
        candidates = np.unique(np.quantile(scores, quantiles))
        choices = []
        for threshold in candidates:
            predicted = scores >= threshold
            choices.append((float(f1_score(y, predicted, zero_division=0)),
                            float(precision_score(y, predicted, zero_division=0)),
                            float(threshold)))
        best = max(choices)
        self.threshold = best[2]
        self.validation_scores = np.sort(scores)
        return {"threshold": self.threshold, "validation_f1": best[0],
                "validation_precision": best[1],
                "validation_score_percentile": float(np.searchsorted(
                    self.validation_scores, self.threshold, side="right") / len(self.validation_scores)),
                "candidates_evaluated": len(candidates)}

    def score_with_explanation(self, values) -> list[dict]:
        """Return score, validation percentile, and largest train-relative deviations.

        Deviations are transparent feature context, not causal feature attribution.
        """
        if self.threshold is None or self.validation_scores is None:
            raise ValueError("The model needs a validation-selected threshold before inference")
        raw = _matrix(values)
        transformed = self._transform(raw)
        scaled = self.scaler.transform(transformed)
        scores = -self.model.score_samples(scaled)
        percentiles = np.searchsorted(self.validation_scores, scores, side="right") / len(self.validation_scores)
        results = []
        for row, deviations, score, percentile in zip(raw, scaled, scores, percentiles):
            order = np.argsort(np.abs(deviations))[::-1][:3]
            top = [{"feature": FEATURE_COLUMNS[i], "value": float(row[i]),
                    "training_median": float(np.expm1(self.scaler.center_[i])),
                    "robust_deviation": float(deviations[i]),
                    "direction": "above" if deviations[i] >= 0 else "below"}
                   for i in order]
            results.append({"anomaly_score": float(score), "anomaly_percentile": float(percentile),
                            "threshold": float(self.threshold), "is_anomaly": bool(score >= self.threshold),
                            "feature_deviations": top})
        return results

    def bundle(self, *, experiment_config: dict) -> dict:
        if self.threshold is None or self.validation_scores is None:
            raise ValueError("A validation-calibrated threshold is required before saving")
        return {"schema_version": ANOMALY_SCHEMA_VERSION, "model_type": "flow_iforest_anomaly",
                "feature_columns": list(FEATURE_COLUMNS), "parameters": self.parameters,
                "training_networks": list(self.training_networks), "scaler": self.scaler,
                "model": self.model, "threshold": self.threshold,
                "validation_scores_sorted": self.validation_scores,
                "experiment_config": experiment_config}

    @classmethod
    def load(cls, path: str | Path) -> "FlowAnomalyModel":
        bundle = joblib.load(path)
        if (bundle.get("schema_version") != ANOMALY_SCHEMA_VERSION or
                bundle.get("model_type") != "flow_iforest_anomaly" or
                tuple(bundle.get("feature_columns", ())) != FEATURE_COLUMNS):
            raise ValueError("Unsupported anomaly model bundle or feature contract")
        instance = cls(parameters=bundle["parameters"])
        instance.scaler = bundle["scaler"]
        instance.model = bundle["model"]
        instance.training_networks = tuple(bundle["training_networks"])
        instance.threshold = float(bundle["threshold"])
        instance.validation_scores = np.asarray(bundle["validation_scores_sorted"], dtype=np.float64)
        if (not np.isfinite(instance.threshold) or instance.threshold < 0 or
                len(instance.validation_scores) == 0 or
                not np.isfinite(instance.validation_scores).all() or
                (np.diff(instance.validation_scores) < 0).any()):
            raise ValueError("Invalid anomaly model threshold/calibration scores")
        return instance


class AnomalySignalStore:
    """Append-only anomaly signals in the same shared SQLite file as evidence."""

    # Created on the first write only, so reading a run database never changes it.
    SCHEMA = """
                CREATE TABLE IF NOT EXISTS investigation_signals (
                    signal_id TEXT PRIMARY KEY,
                    model_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    incident_version INTEGER NOT NULL,
                    evidence_ref TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    signal_type TEXT NOT NULL,
                    signal_origin TEXT NOT NULL,
                    anomaly_score REAL NOT NULL,
                    anomaly_percentile REAL NOT NULL,
                    threshold REAL NOT NULL,
                    telemetry_origin TEXT NOT NULL,
                    telemetry_verification TEXT NOT NULL,
                    artifact_sha256 TEXT,
                    correlation_method TEXT NOT NULL,
                    correlation_status TEXT NOT NULL,
                    matched_alert_id TEXT,
                    feature_deviations TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(model_id, incident_id, incident_version, evidence_ref)
                );
                CREATE INDEX IF NOT EXISTS idx_investigation_signals_incident
                    ON investigation_signals(incident_id, incident_version, observed_at);
            """

    def __init__(self, db_path):
        self.db_path = str(db_path)

    @staticmethod
    def _ready(conn) -> bool:
        return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='investigation_signals'").fetchone() is not None


    def append(self, signals: list[dict]) -> dict:
        rows = []
        for signal in signals:
            signal_id = "sig-" + hashlib.sha256(
                f"{signal['model_id']}|{signal['incident_id']}|{signal['incident_version']}|{signal['evidence_ref']}".encode()
            ).hexdigest()[:24]
            rows.append((signal_id, signal["model_id"], signal["incident_id"], signal["incident_version"],
                         signal["evidence_ref"], signal["source_id"], signal["event_id"], signal["observed_at"],
                         "behavioral_anomaly", "model_inference", signal["anomaly_score"], signal["anomaly_percentile"],
                         signal["threshold"], signal["telemetry_origin"], signal["telemetry_verification"],
                         signal.get("artifact_sha256"), signal["correlation_method"],
                         signal["correlation_status"], signal.get("matched_alert_id"),
                         json.dumps(signal["feature_deviations"], sort_keys=True, allow_nan=False), _utc_now()))
        if not rows:
            return {"inserted": 0, "duplicates": 0}
        with closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.executescript(self.SCHEMA)
            before = conn.total_changes
            conn.executemany("""INSERT OR IGNORE INTO investigation_signals VALUES
                (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", rows)
            inserted = conn.total_changes - before
        return {"inserted": inserted, "duplicates": len(rows) - inserted}

    def for_incident(self, incident_id: str, version: int, *, limit=100, offset=0) -> dict:
        if limit < 1 or offset < 0:
            raise ValueError("limit must be positive and offset nonnegative")
        conn = connect_readonly(self.db_path)
        if conn is None:
            return {"items": [], "total": 0, "limit": limit, "offset": offset}
        with closing(conn):
            if not self._ready(conn):
                return {"items": [], "total": 0, "limit": limit, "offset": offset}
            total = conn.execute("SELECT COUNT(*) FROM investigation_signals WHERE incident_id=? AND incident_version=?",
                                 (incident_id, version)).fetchone()[0]
            rows = conn.execute("""SELECT * FROM investigation_signals
                WHERE incident_id=? AND incident_version=? ORDER BY observed_at,signal_id LIMIT ? OFFSET ?""",
                (incident_id, version, limit, offset)).fetchall()
        columns = ("signal_id", "model_id", "incident_id", "incident_version", "evidence_ref", "source_id",
                   "event_id", "observed_at", "signal_type", "signal_origin", "anomaly_score", "anomaly_percentile",
                   "threshold", "telemetry_origin", "telemetry_verification", "artifact_sha256",
                   "correlation_method", "correlation_status", "matched_alert_id", "feature_deviations", "created_at")
        items = [dict(zip(columns, row)) for row in rows]
        for item in items:
            item["feature_deviations"] = json.loads(item["feature_deviations"])
            item["support"] = "anomaly_only"
            item["inference_use"] = "no_attack_mapping"
        return {"items": items, "total": total, "limit": limit, "offset": offset}


    def summary(self) -> dict[tuple[str, int], dict]:
        """Per (incident, version): how many anomaly signals, their score range and threshold, the
        model, and how many match an alert directly. Aggregates only (read-only, one query)."""
        conn = connect_readonly(self.db_path)
        if conn is None:
            return {}
        with closing(conn):
            if not self._ready(conn):
                return {}
            rows = conn.execute("""SELECT incident_id, incident_version, COUNT(*), MIN(anomaly_score),
                    MAX(anomaly_score), MIN(threshold), MAX(threshold), MIN(model_id),
                    SUM(CASE WHEN matched_alert_id IS NOT NULL AND matched_alert_id != '' THEN 1 ELSE 0 END),
                    MIN(observed_at), MAX(observed_at)
                FROM investigation_signals GROUP BY incident_id, incident_version""").fetchall()
        return {(r[0], r[1]): {"signals": r[2], "min_score": r[3], "max_score": r[4], "threshold": r[5],
                               "max_threshold": r[6], "model_id": r[7], "matched_alerts": r[8] or 0,
                               "first": r[9], "last": r[10]} for r in rows}

    def findings_for_incident(self, incident_id: str, version: int, *, window_minutes: int = 15,
                              sustained_min: int = 5) -> dict:
        """All signals of one incident version grouped into behavioural findings (group_signals).

        Endpoints come from the linked NetFlow evidence record of each signal; every signal's
        evidence reference stays in its finding. Model output only: no technique, stage or severity.
        """
        from sentinelai.investigation.behaviour import group_signals
        conn = connect_readonly(self.db_path)
        if conn is None:
            return {"findings": [], "signals": 0}
        with closing(conn):
            if not self._ready(conn):
                return {"findings": [], "signals": 0}
            has_events = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                      "AND name='evidence_events'").fetchone() is not None
            query = ("SELECT s.model_id, s.incident_id, s.incident_version, s.evidence_ref, s.source_id, s.event_id, "
                     "s.observed_at, s.anomaly_score, s.feature_deviations, s.telemetry_origin, "
                     "s.telemetry_verification, s.correlation_status, s.matched_alert_id"
                     + (", e.body FROM investigation_signals s LEFT JOIN evidence_events e "
                        "ON e.source_id=s.source_id AND e.event_id=s.event_id" if has_events
                        else ", NULL FROM investigation_signals s")
                     + " WHERE s.incident_id=? AND s.incident_version=? ORDER BY s.observed_at, s.signal_id")
            rows = conn.execute(query, (incident_id, version)).fetchall()
        signals = []
        for (model_id, inc, incident_version, ref, source_id, event_id, observed, score, deviations,
             telemetry_origin, verification, correlation_status, matched_alert_id, body) in rows:
            event = json.loads(body) if body else {}
            attributes = event.get("attributes") or {}
            signals.append({"incident_id": inc, "evidence_ref": ref, "observed_at": observed, "anomaly_score": score,
                            "incident_version": incident_version, "model_id": model_id, "source_id": source_id,
                            "event_id": event_id, "telemetry_origin": telemetry_origin,
                            "telemetry_verification": verification, "correlation_status": correlation_status,
                            "matched_alert_id": matched_alert_id,
                            "feature_deviations": json.loads(deviations), "src_ip": event.get("src_ip"),
                            "dst_ip": event.get("dst_ip"), "dst_port": event.get("dst_port"),
                            "protocol": attributes.get("protocol")})
        findings = group_signals(signals, window_minutes=window_minutes, sustained_min=sustained_min)
        return {"findings": findings, "signals": len(signals),
                "sustained": sum(f["pattern"] == "sustained" for f in findings),
                "isolated": sum(f["pattern"] == "isolated" for f in findings)}


class AnomalyInvestigationAgent:
    """Score linked NetFlow records and append anomaly-only incident signals."""

    def __init__(self, model_path: str | Path, db_path):
        self.model_path = Path(model_path)
        self.model = FlowAnomalyModel.load(self.model_path)
        self.model_id = hashlib.sha256(self.model_path.read_bytes()).hexdigest()
        self.signals = AnomalySignalStore(db_path)

    @staticmethod
    def _event_features(event: dict) -> list[float]:
        attrs = event["attributes"]
        row = [float(event["dst_port"] if name == "dst_port" else attrs[name]) for name in FEATURE_COLUMNS]
        if not np.isfinite(row).all() or any(value < 0 for value in row):
            raise ValueError("invalid NetFlow model features")
        return row

    def _eligible_records(self, db_path: str, network: str, latest_versions: dict):
        conn = connect_readonly(db_path)
        if conn is None:
            return
        with closing(conn):
            if conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
                            "AND name IN ('evidence_events','evidence_links')").fetchone()[0] < 2:
                return                                    # nothing ingested yet
            cursor = conn.execute("""SELECT e.body,l.incident_id,l.incident_version,l.match_method,l.match_status,
                    l.matched_alert_id
                FROM evidence_events e JOIN evidence_links l
                ON l.source_id=e.source_id AND l.event_id=e.event_id
                WHERE e.network=? AND e.source_type='netflow' AND e.origin!='synthetic_demo'
                  AND l.match_status IN ('matched','delayed_match')
                ORDER BY e.observed_at,e.event_id""", (network,))
            while True:
                batch = cursor.fetchmany(1000)
                if not batch:
                    break
                for body, incident_id, version, method, status, alert_id in batch:
                    if latest_versions.get(incident_id) != version:
                        continue
                    yield (json.loads(body), incident_id, version, method, status, alert_id)

    def run(self, network: str, memory) -> dict:
        latest = {}
        for update in memory.read("IncidentUpdate"):
            if update["network"] != network:
                continue
            previous = latest.get(update["incident_id"])
            if previous is None or update["version"] > previous:
                latest[update["incident_id"]] = update["version"]
        latest_versions = latest
        db_path = str(memory.db_path)
        pending, batch, scored_count = [], [], 0
        inserted_total = duplicate_total = skipped_invalid = 0

        def score_batch(records):
            if not records:
                return []
            valid = []
            matrix = []
            for record in records:
                try:
                    matrix.append(self._event_features(record[0]))
                    valid.append(record)
                except (KeyError, TypeError, ValueError, OverflowError):
                    continue
            outputs = self.model.score_with_explanation(matrix) if matrix else []
            result = []
            for record, output in zip(valid, outputs):
                event, incident_id, version, _, _, _ = record
                if not output["is_anomaly"]:
                    continue
                _, _, _, method, status, matched_alert_id = record
                provenance = event["provenance"]
                result.append({"model_id": self.model_id, "incident_id": incident_id,
                               "incident_version": version, "evidence_ref": _event_ref(event),
                               "source_id": provenance["source_id"], "event_id": event["event_id"],
                               "observed_at": event["observed_at"], "anomaly_score": output["anomaly_score"],
                               "anomaly_percentile": output["anomaly_percentile"],
                               "threshold": output["threshold"],
                               "telemetry_origin": provenance["origin"],
                               "telemetry_verification": provenance["verification_status"],
                               "artifact_sha256": provenance.get("artifact_sha256"),
                               "correlation_method": method, "correlation_status": status,
                               "matched_alert_id": matched_alert_id,
                               "feature_deviations": output["feature_deviations"]})
            return result, len(valid), len(records) - len(valid)

        for record in self._eligible_records(db_path, network, latest_versions):
            batch.append(record)
            if len(batch) == 1000:
                signals, valid_count, invalid_count = score_batch(batch)
                pending.extend(signals)
                scored_count += valid_count
                skipped_invalid += invalid_count
                batch.clear()
        if batch:
            signals, valid_count, invalid_count = score_batch(batch)
            pending.extend(signals)
            scored_count += valid_count
            skipped_invalid += invalid_count
        # The generator's read transaction is closed before any write transaction starts.
        persisted = self.signals.append(pending)
        inserted_total += persisted["inserted"]
        duplicate_total += persisted["duplicates"]
        return {"network": network, "events_scored": scored_count,
                "signals_inserted": inserted_total, "duplicate_signals": duplicate_total,
                "records_skipped_invalid": skipped_invalid,
                "incidents_considered": len(latest_versions), "model_id": self.model_id,
                "threshold": self.model.threshold,
                "note": "Behavioral anomaly signals are not attack evidence and do not map ATT&CK, stages, severity, or response."}


def _event_ref(event: dict) -> str:
    flow_id = event.get("identifiers", {}).get("flow_id")
    return f"flow:{flow_id}" if flow_id else f"raw_log:{event['provenance']['source_id']}/{event['event_id']}"
