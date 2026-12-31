"""Streaming Detection Agent: one flow at a time, as it arrives (14 Dec 2026).

For every flow record the replay hands over:

1. window features, incrementally, with Habiba's past-only FlowFeatureExtractor (the same
   code the batch build runs, so the rows are identical: tests/test_streaming.py);
2. the Random Forest score (the bundle's model, never retrained while running);
3. the three rules with the thresholds in force (adaptive or fixed), and the decision
   policy ("or" as in the published runs, or "and");
4. an Alert written to shared memory immediately when the flow is flagged. The alert is
   built by the same function as the batch agent's and records the rule version.

When the pipeline falls behind, the flows that are already due are scored with one
predict_proba call; features, rules and thresholds are still applied flow by flow, in
order. Labels are never read.
"""
from __future__ import annotations

import sqlite3
import time
import warnings
from collections import OrderedDict
from datetime import datetime, timezone

import numpy as np

from sentinelai.data.features import FlowFeatureExtractor, iso_utc
from sentinelai.detection.adaptive import AdaptivePolicy, AdaptiveRuleThresholds, ThresholdStore
from sentinelai.detection.agent import _check_threshold, alert_id_for_flow, build_flow_alert, load_model_bundle
from sentinelai.detection.rules import RULE_DEFINITIONS, detect_rule_hits, rule_thresholds

RULE_FEATURES = [d["feature"] for d in RULE_DEFINITIONS.values()]
ID_FIELDS = ("flow_id", "network", "src_ip", "dst_ip", "src_port")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class StreamResult:
    __slots__ = ("rows", "scores", "alerts", "flagged", "hits", "scored_wall")

    def __init__(self, rows, scores, alerts, flagged, hits=(), scored_wall=None):
        self.rows, self.scores, self.alerts, self.flagged = rows, scores, alerts, flagged
        self.hits, self.scored_wall = hits, scored_wall      # the rules each flow met, and when scoring was done


class StreamingDetectionAgent:
    """Per-flow Detection Agent for the live replay.

    adaptive: True = adaptive rule thresholds (sentinelai/detection/adaptive.py), False =
        the bundle's fixed thresholds (still logged as version 1 so alerts cite a version).
    timing: an optional sentinelai.platform.timing.TimingStore for stage timestamps.
    """

    def __init__(self, model_path, memory, *, adaptive: bool = True, policy: AdaptivePolicy | None = None,
                 decision_policy: str = "or", threshold_override=None, timing=None, store=None,
                 refresh_every_s: float = 1.0):
        if decision_policy not in ("or", "and"):
            raise ValueError("the streaming agent supports decision_policy 'or' or 'and'")
        self.bundle = load_model_bundle(model_path)
        self.model = self.bundle["model"]
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1          # one flow at a time: thread start-up would dominate
        self.positive = list(self.model.classes_).index(1)
        self.feature_columns = list(self.bundle["feature_columns"])
        self.threshold = _check_threshold(threshold_override if threshold_override is not None
                                          else self.bundle["threshold"])
        self.memory = memory
        self.decision_policy = decision_policy
        self.adaptive = adaptive
        self.policy = policy or AdaptivePolicy()
        self.defaults = rule_thresholds(self.bundle.get("rule_thresholds"))
        self.store = store or ThresholdStore(memory.db_path)
        self.timing = timing
        self.extractor = FlowFeatureExtractor()
        self.learners: dict[str, AdaptiveRuleThresholds] = {}
        self._static: dict[str, int] = {}
        self._recent = OrderedDict()           # alert_id -> alert, for analyst feedback lookups
        self._refresh_every = refresh_every_s
        self._last_refresh = 0.0
        self.flows_seen = 0
        self.alerts_written = 0
        self.threshold_changes = 0

    # ------------------------------------------------------------------ thresholds
    def _lookup_alert(self, alert_id):
        return self._recent.get(alert_id) or self.memory.get(alert_id)

    def learner(self, network: str) -> AdaptiveRuleThresholds:
        learner = self.learners.get(network)
        if learner is None:
            source = ("Thresholds tuned on the non-test networks (model bundle)."
                      if self.bundle.get("rule_thresholds") else "Default thresholds of rules.py.")
            learner = self.learners[network] = AdaptiveRuleThresholds(
                network, self.defaults, self.store, self.policy, alert_lookup=self._lookup_alert,
                initial_reason=source)
        return learner

    def _rules_for(self, network: str, t: float, values: dict) -> tuple[dict, dict]:
        """(thresholds in force, rules block for the alert)."""
        if self.adaptive:
            learner = self.learner(network)
            changes = learner.maybe_update(t)
            self.threshold_changes += len(changes)
            return learner.thresholds, learner.rules_block(values)
        if network not in self._static:
            version = self.store.initialize(network, self.defaults, "Fixed thresholds (adaptive rules off).")
            self._static[network] = (version, self.store.thresholds_at(network, version) or self.defaults)
        version, thresholds = self._static[network]
        return thresholds, {"version": version, "set_id": f"{network}/v{version}", "adaptive": False,
                            "thresholds": {r: float(v) for r, v in thresholds.items()},
                            "values": {k: float(v) for k, v in values.items()}}

    def _maybe_refresh(self) -> None:
        now = time.monotonic()
        if now - self._last_refresh >= self._refresh_every:
            self._last_refresh = now
            for learner in self.learners.values():
                learner.refresh()          # an analyst reset takes effect within a second

    # ------------------------------------------------------------------ processing
    def process(self, flows: list[dict], ingest_walls: list[float] | None = None,
                scheduled_walls: list[float] | None = None) -> StreamResult:
        """Features, score, rules and alerts for flows in start-time order (usually one)."""
        if not flows:
            return StreamResult([], np.array([]), [], [])
        self._maybe_refresh()
        rows = []
        for flow in flows:
            features = self.extractor.process(flow)
            row = {k: flow[k] for k in ID_FIELDS}
            row.update(features)
            rows.append(row)
        X = np.array([[row[c] for c in self.feature_columns] for row in rows], dtype=float)
        if not np.isfinite(X).all():
            raise ValueError("Model inputs contain missing, non-numeric or non-finite values.")
        with warnings.catch_warnings():     # bundles fitted on DataFrames warn about plain arrays
            warnings.filterwarnings("ignore", message="X does not have valid feature names")
            scores = self.model.predict_proba(X)[:, self.positive]
        scored_wall = time.time()
        starts = iso_utc([f["start_ms"] for f in flows])
        ends = iso_utc([f["end_ms"] for f in flows])
        alerts, flagged_all, hits_all, timing_rows = [], [], [], []
        created = _now_iso()
        for k, (flow, row) in enumerate(zip(flows, rows)):
            t = float(flow["start_ms"]) / 1000.0
            values = {f: row[f] for f in RULE_FEATURES}
            thresholds, rules_block = self._rules_for(flow["network"], t, values)
            hits = detect_rule_hits(row, thresholds)
            rf_flag = bool(scores[k] >= self.threshold)
            flagged = (rf_flag or bool(hits)) if self.decision_policy == "or" else (rf_flag and bool(hits))
            flagged_all.append(flagged)
            hits_all.append(hits)
            if self.adaptive:
                self.learner(flow["network"]).observe(t, flow["src_ip"], values, flagged)
            if not flagged:
                continue
            alert_row = dict(row, start_time=starts[k], end_time=ends[k])
            alert = build_flow_alert(alert_row, float(scores[k]), hits, rf_flag, created, starts[k], ends[k],
                                     rules_block=rules_block)
            alerts.append(alert)
            timing_rows.append((flow["flow_id"], alert["message_id"], t,
                                ingest_walls[k] if ingest_walls else scored_wall, scored_wall,
                                scheduled_walls[k] if scheduled_walls else None))
        if alerts:
            if self.timing is not None:
                self.timing.record_flows(timing_rows)
            try:
                self.memory.write_many(alerts)
            except sqlite3.IntegrityError:     # a restarted replay: keep the alerts already stored
                stored = self.memory.message_ids("Alert")
                alerts = [a for a in alerts if a["message_id"] not in stored]
                if alerts:
                    self.memory.write_many(alerts)
            for alert in alerts:
                self._recent[alert["message_id"]] = alert
            while len(self._recent) > 50_000:
                self._recent.popitem(last=False)
        self.flows_seen += len(flows)
        self.alerts_written += len(alerts)
        return StreamResult(rows, scores, alerts, flagged_all, hits_all, scored_wall)


__all__ = ["StreamingDetectionAgent", "StreamResult", "alert_id_for_flow"]
