"""Combining the Random Forest with the rules: weighted voting and stacking.

The deployed policy is "RF OR rules": either detector alone can raise an alert. This module
holds the alternatives compared in scripts/evaluate_fusion.py:

* ``majority``  weighted majority vote. Voters: the RF decision and each rule. Every voter has a
                weight; a flow is flagged when the voters that say "attack" hold more than half
                of the total weight.
* ``vote``      weighted soft vote: w * RF score + (1 - w) * (any rule fired) >= threshold.
* ``stacking``  a logistic regression (the second model) over the RF score and the three rule
                decisions; its probability is compared with a threshold.

A FusionModel is a few numbers stored as JSON (no pickle), so it can be read and committed.
Rule hits stay on every alert as the explanation; only the alert decision changes.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

import numpy as np

from sentinelai.detection.rules import RULE_DEFINITIONS

RULE_IDS = tuple(RULE_DEFINITIONS)
METHODS = ("majority", "vote", "stacking")
VERSION = "sentinelai-fusion-1.0"


@dataclass(frozen=True)
class FusionModel:
    method: str
    rf_weight: float                                  # stacking: coefficient of the RF score
    rule_weights: dict[str, float]                    # vote: only "any" is used
    threshold: float
    intercept: float = 0.0
    rf_threshold: float | None = None                 # majority: when the RF votes "attack"
    version: str = VERSION
    provenance: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.method not in METHODS:
            raise ValueError(f"fusion method must be one of {METHODS}, not {self.method!r}")
        expected = {"any"} if self.method == "vote" else set(RULE_IDS)
        if set(self.rule_weights) != expected:
            raise ValueError(f"{self.method} needs rule weights for {sorted(expected)}")
        numbers = [self.rf_weight, self.threshold, self.intercept, *self.rule_weights.values()]
        if not np.isfinite(numbers).all():
            raise ValueError("fusion weights and threshold must be finite")
        if not 0.0 <= self.threshold <= 1.0:
            raise ValueError("the fusion threshold must be between 0 and 1")
        if self.method != "stacking" and min(self.rf_weight, *self.rule_weights.values()) < 0:
            raise ValueError("voting weights cannot be negative")
        if self.method == "majority":
            if self.rf_threshold is None:
                raise ValueError("majority voting needs rf_threshold")
            if self.rf_weight + sum(self.rule_weights.values()) <= 0:
                raise ValueError("majority voting needs a positive total weight")

    def score(self, rf_scores, rule_matrix) -> np.ndarray:
        """Fused score in [0, 1] per flow. rule_matrix: flows x rules, in RULE_IDS order."""
        p = np.asarray(rf_scores, dtype=float)
        rules = np.asarray(rule_matrix, dtype=float).reshape(len(p), len(RULE_IDS))
        if self.method == "vote":
            total = self.rf_weight + self.rule_weights["any"]
            return (self.rf_weight * p + self.rule_weights["any"] * rules.max(axis=1, initial=0.0)) / total
        weights = np.array([self.rule_weights[r] for r in RULE_IDS])
        if self.method == "majority":
            votes = self.rf_weight * (p >= self.rf_threshold) + rules @ weights
            return votes / (self.rf_weight + weights.sum())
        return 1.0 / (1.0 + np.exp(-(self.intercept + self.rf_weight * p + rules @ weights)))

    def predict(self, rf_scores, rule_matrix) -> np.ndarray:
        s = self.score(rf_scores, rule_matrix)
        # "more than half" for a majority vote; "at least the threshold" for the other two
        return s > self.threshold if self.method == "majority" else s >= self.threshold

    def save(self, path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(asdict(self), indent=2) + "\n", encoding="utf-8")


def load_fusion_model(path) -> FusionModel:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != VERSION:
        raise ValueError(f"{path} is not a {VERSION} file")
    return FusionModel(**data)
