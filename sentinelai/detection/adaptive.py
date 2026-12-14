"""Adaptive rule thresholds for the streaming Detection Agent (opt-in, 14 Dec 2026).

The three rules (R-MANY-PORTS-5MIN, R-DNS-VOLUME-HIGH, R-DNS-LARGE-QUERY) start from the
thresholds tuned on the non-test networks (the model bundle's values, else rules.py). While
flows stream in, the Detection Agent moves each threshold toward what this network's
normal traffic needs, and toward what the analyst said about its alerts:

* Baseline. Per source host, the 95th percentile of the rule's feature over the last
  ``baseline_window_s`` seconds of event time, from flows that raised no alert. Candidate =
  ``margin`` x the largest host value after the top ``trim_fraction`` of hosts (at least one)
  are dropped, so no single host sets the threshold. DNS rules only use flows of hosts that
  sent DNS in their window.
* Analyst feedback (dashboard). A rejected alert counts as a false positive, a confirmed one
  as a true positive. When at least ``min_false_positives`` rejected alerts fired a rule, the
  threshold may rise to just above the largest of their values. A confirmed alert pins the
  threshold at or below the value that caught it (detection wins over noise).

Safety (each one has a test, tests/test_adaptive_rules.py):
* hard bounds per rule (``bounds``), applied last;
* a limit per update window: at most ``max_step_up`` up and ``max_step_down`` down;
* never learn from flagged flows: a flow that raised any alert is not learned, and its source
  host is left out of learning for one baseline window; hosts of confirmed alerts for good;
* after ``max_consecutive_up`` rises in a row the rule stops rising until the analyst resets
  it or confirms an alert (slow-drift guard, logged as a safety event);
* every change is a new version in ``rule_threshold_log`` (old value, new value, source,
  reason, event time, wall time); each alert records the version that was in force.

The Random Forest is never retrained. docs/specs/2_detection_agent.md explains how this
resists baseline poisoning.
"""
from __future__ import annotations

import math
import sqlite3
from collections import defaultdict, deque
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone

import numpy as np

from sentinelai.detection.rules import RULE_DEFINITIONS, rule_thresholds
from sentinelai.platform.sqlite_access import connect_readonly, table_exists

FEEDBACK_VERDICTS = ("confirmed", "rejected")
INTEGER_RULES = {"R-MANY-PORTS-5MIN", "R-DNS-VOLUME-HIGH"}
DNS_RULES = {"R-DNS-VOLUME-HIGH", "R-DNS-LARGE-QUERY"}

# Hard bounds. Floor = the value tuned on the non-test networks (10 / 1000 / 450): a rule can
# only become LESS sensitive than validated, never more (decision of 14 Dec 2026, measured in
# docs/evaluation/live_latency.md: lowering from the baseline only added false alerts on santos,
# russellmitchell, shaw and fox, and found no extra attack flow on santos). The ceiling is the
# most an attacker or a run of false-positive feedback can ever push a rule.
DEFAULT_BOUNDS = {
    "R-MANY-PORTS-5MIN": (10.0, 25.0),       # AIT service scans touch hundreds of ports
    "R-DNS-VOLUME-HIGH": (1000.0, 1500.0),   # the tuned 1000 keeps this rule quiet on purpose
    "R-DNS-LARGE-QUERY": (450.0, 540.0),     # +20%; above some exfiltration averages (459, 495)
}
# The first bounds (lower floors), kept for comparison runs (scripts/evaluate_adaptive_rules.py).
WIDE_BOUNDS = {
    "R-MANY-PORTS-5MIN": (5.0, 25.0),
    "R-DNS-VOLUME-HIGH": (300.0, 1500.0),
    "R-DNS-LARGE-QUERY": (350.0, 540.0),
}

SCHEMA = """
    CREATE TABLE IF NOT EXISTS rule_threshold_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        network TEXT NOT NULL,
        version INTEGER NOT NULL,
        rule_id TEXT NOT NULL,
        old_value REAL,
        new_value REAL NOT NULL,
        source TEXT NOT NULL,
        reason TEXT NOT NULL,
        event_time TEXT,
        changed_at TEXT NOT NULL,
        UNIQUE (network, version, rule_id)
    );
    CREATE TABLE IF NOT EXISTS rule_threshold_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        network TEXT NOT NULL,
        rule_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        detail TEXT NOT NULL,
        event_time TEXT,
        at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS alert_feedback (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id TEXT NOT NULL,
        network TEXT NOT NULL,
        verdict TEXT NOT NULL,
        analyst TEXT NOT NULL,
        comment TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def iso_event(t_seconds: float | None) -> str | None:
    if t_seconds is None:
        return None
    return datetime.fromtimestamp(t_seconds, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _fmt(rule_id: str, value: float) -> str:
    return f"{value:.0f}" if rule_id in INTEGER_RULES else f"{value:.1f}"


# --------------------------------------------------------------------------- storage
class ThresholdStore:
    """Versioned threshold log, safety events and analyst alert feedback (shared-memory file)."""

    def __init__(self, db_path):
        self.db_path = str(db_path)

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.executescript(SCHEMA)
        return conn

    def _rows(self, query, params=()):
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            if not table_exists(conn, "rule_threshold_log"):
                return []
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(query, params)]

    # versions --------------------------------------------------------------
    def networks(self) -> list[str]:
        return [r["network"] for r in self._rows("SELECT DISTINCT network FROM rule_threshold_log ORDER BY network")]

    def latest_version(self, network: str) -> int:
        rows = self._rows("SELECT MAX(version) AS v FROM rule_threshold_log WHERE network = ?", (network,))
        return int(rows[0]["v"]) if rows and rows[0]["v"] is not None else 0

    def thresholds_at(self, network: str, version: int | None = None) -> dict[str, float]:
        """Threshold of every rule as of a version (the latest when None)."""
        if version is None:
            version = self.latest_version(network)
        out = {}
        for r in self._rows("SELECT rule_id, new_value FROM rule_threshold_log WHERE network = ? AND version <= ? "
                            "ORDER BY version", (network, version)):
            out[r["rule_id"]] = float(r["new_value"])
        return out

    def initial(self, network: str) -> dict[str, float]:
        return {r["rule_id"]: float(r["new_value"]) for r in self._rows(
            "SELECT rule_id, new_value FROM rule_threshold_log WHERE network = ? AND source = 'initial'", (network,))}

    def history(self, network: str | None = None, limit: int = 1000) -> list[dict]:
        if network is None:
            return self._rows("SELECT * FROM rule_threshold_log ORDER BY seq DESC LIMIT ?", (limit,))
        return self._rows("SELECT * FROM rule_threshold_log WHERE network = ? ORDER BY seq DESC LIMIT ?",
                          (network, limit))

    def latest_source(self, network: str) -> str | None:
        rows = self._rows("SELECT source FROM rule_threshold_log WHERE network = ? ORDER BY seq DESC LIMIT 1",
                          (network,))
        return rows[0]["source"] if rows else None

    def write_version(self, network: str, changes: list[dict], event_time: str | None = None) -> int:
        """One new version holding every change (rule_id, old, new, source, reason). Atomic."""
        if not changes:
            raise ValueError("a version needs at least one change")
        at = _now()
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT MAX(version) FROM rule_threshold_log WHERE network = ?", (network,)).fetchone()
            version = (row[0] or 0) + 1
            conn.executemany(
                "INSERT INTO rule_threshold_log (network, version, rule_id, old_value, new_value, source, reason, "
                "event_time, changed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(network, version, c["rule_id"], c.get("old"), float(c["new"]), c["source"], c["reason"],
                  event_time, at) for c in changes])
        return version

    def initialize(self, network: str, defaults: dict[str, float], reason: str) -> int:
        """Version 1 with the starting thresholds, unless the network already has versions."""
        current = self.latest_version(network)
        if current:
            return current
        return self.write_version(network, [
            {"rule_id": r, "old": None, "new": v, "source": "initial", "reason": reason}
            for r, v in defaults.items()])

    def reset(self, network: str, analyst: str = "") -> int:
        """Analyst reset: a new version with the network's initial thresholds."""
        initial = self.initial(network)
        if not initial:
            raise LookupError(f"no thresholds recorded for network {network!r}")
        current = self.thresholds_at(network)
        who = analyst.strip() or "analyst"
        return self.write_version(network, [
            {"rule_id": r, "old": current.get(r), "new": v, "source": "analyst_reset",
             "reason": f"{who} reset the rule to its starting (tuned) threshold."}
            for r, v in initial.items()])

    # safety events -------------------------------------------------------------
    def add_event(self, network, rule_id, kind, detail, event_time=None):
        with closing(self._connect()) as conn, conn:
            conn.execute("INSERT INTO rule_threshold_events (network, rule_id, kind, detail, event_time, at) "
                         "VALUES (?, ?, ?, ?, ?, ?)", (network, rule_id, kind, detail, event_time, _now()))

    def events(self, network: str | None = None, limit: int = 200) -> list[dict]:
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            if not table_exists(conn, "rule_threshold_events"):
                return []
            conn.row_factory = sqlite3.Row
            if network is None:
                return [dict(r) for r in conn.execute(
                    "SELECT * FROM rule_threshold_events ORDER BY seq DESC LIMIT ?", (limit,))]
            return [dict(r) for r in conn.execute(
                "SELECT * FROM rule_threshold_events WHERE network = ? ORDER BY seq DESC LIMIT ?", (network, limit))]

    # feedback -------------------------------------------------------------------
    def add_feedback(self, alert_id: str, network: str, verdict: str, analyst: str = "", comment: str = "") -> dict:
        if verdict not in FEEDBACK_VERDICTS:
            raise ValueError(f"verdict must be one of {FEEDBACK_VERDICTS}")
        row = {"alert_id": alert_id, "network": network, "verdict": verdict, "analyst": analyst.strip(),
               "comment": comment.strip(), "created_at": _now()}
        with closing(self._connect()) as conn, conn:
            cur = conn.execute("INSERT INTO alert_feedback (alert_id, network, verdict, analyst, comment, created_at) "
                               "VALUES (:alert_id, :network, :verdict, :analyst, :comment, :created_at)", row)
            row["seq"] = cur.lastrowid
        return row

    def feedback(self, network: str | None = None, after_seq: int = 0) -> list[dict]:
        conn = connect_readonly(self.db_path)
        if conn is None:
            return []
        with closing(conn):
            if not table_exists(conn, "alert_feedback"):
                return []
            conn.row_factory = sqlite3.Row
            if network is None:
                rows = conn.execute("SELECT * FROM alert_feedback WHERE seq > ? ORDER BY seq", (after_seq,))
            else:
                rows = conn.execute("SELECT * FROM alert_feedback WHERE network = ? AND seq > ? ORDER BY seq",
                                    (network, after_seq))
            return [dict(r) for r in rows]


# --------------------------------------------------------------------------- policy
@dataclass(frozen=True)
class AdaptivePolicy:
    bounds: dict = field(default_factory=lambda: dict(DEFAULT_BOUNDS))
    update_every_s: float = 3600.0          # event time between updates
    baseline_window_s: float = 6 * 3600.0   # event time a sample is learned from
    host_quantile: float = 0.95             # per host: its own p95
    trim_fraction: float = 0.10             # drop the top 10% of hosts (at least one)
    margin: float = 1.25
    min_hosts: int = 5
    min_samples_per_host: int = 20
    max_step_up: float = 0.10
    max_step_down: float = 0.20
    min_relative_change: float = 0.02
    max_consecutive_up: int = 6
    min_false_positives: int = 2
    fp_headroom: float = 1.05
    max_samples_per_host: int = 5000
    warmup_s: float = 0.0                   # event time to observe before the first change
    feedback_only: bool = False             # True: only analyst feedback moves a threshold

    def __post_init__(self):
        for rule_id, (low, high) in self.bounds.items():
            if rule_id not in RULE_DEFINITIONS or not 0 < low <= high:
                raise ValueError(f"bad bounds for {rule_id}: {(low, high)}")
        if not (0 <= self.max_step_up < 1 and 0 <= self.max_step_down < 1):
            raise ValueError("step limits must be fractions in [0, 1)")


# --------------------------------------------------------------------------- learner
class AdaptiveRuleThresholds:
    """Per-network adaptive thresholds. Feed every flow with observe(); call maybe_update()."""

    def __init__(self, network: str, defaults: dict[str, float], store: ThresholdStore,
                 policy: AdaptivePolicy = AdaptivePolicy(), alert_lookup=None,
                 initial_reason: str = "Thresholds tuned on the non-test networks (model bundle)."):
        self.network = network
        self.policy = policy
        self.store = store
        self.alert_lookup = alert_lookup or (lambda alert_id: None)
        defaults = rule_thresholds(defaults)
        for rule_id, value in defaults.items():
            low, high = policy.bounds.get(rule_id, (value, value))
            if not low <= value <= high:
                raise ValueError(f"starting threshold {value} of {rule_id} is outside its bounds {(low, high)}")
        store.initialize(network, defaults, initial_reason)
        self.version = store.latest_version(network)
        self.thresholds = store.thresholds_at(network, self.version)
        self._samples = defaultdict(deque)          # host -> deque[(t, ports, dns_count, dns_avg)]
        self._quarantine: dict[str, float] = {}      # host -> event time until which it is not learned
        self._confirmed_hosts: set[str] = set()
        self._fp_values = defaultdict(list)          # rule -> values of rejected alerts that fired it
        self._tp_cap: dict[str, float] = {}          # rule -> smallest value of a confirmed alert
        self._consecutive_up = defaultdict(int)
        self._blocked_up: set[str] = set()
        self._feedback_seq = 0
        self._next_update = None
        self._first_t = None
        self.updates = 0

    # ---------------------------------------------------------------- state
    @property
    def set_id(self) -> str:
        return f"{self.network}/v{self.version}"

    def refresh(self) -> bool:
        """Pick up a version written by someone else (analyst reset). True when it changed."""
        latest = self.store.latest_version(self.network)
        if latest == self.version:
            return False
        self.version = latest
        self.thresholds = self.store.thresholds_at(self.network, latest)
        if self.store.latest_source(self.network) == "analyst_reset":
            self._consecutive_up.clear()
            self._blocked_up.clear()
            self._fp_values.clear()
        return True

    def rules_block(self, values: dict) -> dict:
        return {"version": self.version, "set_id": self.set_id, "adaptive": True,
                "thresholds": {r: float(v) for r, v in self.thresholds.items()},
                "values": {k: float(v) for k, v in values.items()}}

    # ---------------------------------------------------------------- observe
    def observe(self, t: float, host: str, values: dict, flagged: bool) -> None:
        """One flow: its event time (s), source host, rule feature values, and whether it raised an alert."""
        if self._next_update is None:
            self._next_update = t + self.policy.update_every_s
            self._first_t = t
        if flagged:
            # never learn from flagged flows; keep the whole host out for one baseline window
            self._quarantine[host] = t + self.policy.baseline_window_s
            self._samples.pop(host, None)
            return
        if host in self._confirmed_hosts or self._quarantine.get(host, -math.inf) > t:
            return
        q = self._samples[host]
        q.append((t, float(values["win5_distinct_dst_ports"]), float(values["win5_dns_count"]),
                  float(values["win5_dns_avg_bytes"])))
        if len(q) > self.policy.max_samples_per_host:
            q.popleft()

    # ---------------------------------------------------------------- feedback
    def _read_feedback(self) -> None:
        for row in self.store.feedback(self.network, self._feedback_seq):
            self._feedback_seq = row["seq"]
            alert = self.alert_lookup(row["alert_id"])
            if not alert or not alert.get("rules"):
                continue
            values = alert["rules"].get("values", {})
            hits = set(alert.get("rule_hits", []))
            if row["verdict"] == "confirmed" and alert.get("src_ip"):
                self._confirmed_hosts.add(alert["src_ip"])
                self._samples.pop(alert["src_ip"], None)
            for rule_id, definition in RULE_DEFINITIONS.items():
                value = values.get(definition["feature"])
                if value is None or rule_id not in hits:
                    continue
                if row["verdict"] == "rejected":
                    self._fp_values[rule_id].append(float(value))
                else:
                    self._tp_cap[rule_id] = min(self._tp_cap.get(rule_id, math.inf), float(value))
                    self._blocked_up.discard(rule_id)          # analyst engagement lifts the drift guard
                    self._consecutive_up[rule_id] = 0

    # ---------------------------------------------------------------- update
    def _baseline(self, rule_id: str, t: float) -> tuple[float | None, str]:
        p = self.policy
        index = {"R-MANY-PORTS-5MIN": 1, "R-DNS-VOLUME-HIGH": 2, "R-DNS-LARGE-QUERY": 3}[rule_id]
        host_values = {}
        for host, q in self._samples.items():
            while q and q[0][0] < t - p.baseline_window_s:
                q.popleft()
            vals = [s[index] for s in q if rule_id not in DNS_RULES or s[2] > 0]
            if len(vals) >= p.min_samples_per_host:
                host_values[host] = float(np.quantile(vals, p.host_quantile))
        if len(host_values) < p.min_hosts:
            return None, f"{len(host_values)} hosts with enough clean samples (need {p.min_hosts})"
        ordered = sorted(host_values.values())
        trimmed = max(1, int(round(len(ordered) * p.trim_fraction)))
        kept = ordered[: len(ordered) - trimmed]
        top = kept[-1]
        feature = RULE_DEFINITIONS[rule_id]["feature"]
        return top * p.margin, (f"baseline: {len(ordered)} hosts, p{int(p.host_quantile * 100)} of {feature} per "
                                f"host, top {trimmed} host(s) dropped, largest kept {top:.1f} x margin {p.margin}")

    def maybe_update(self, t: float) -> list[dict]:
        """Run an update when event time t has passed the next update time. Returns the changes."""
        if self._next_update is None or t < self._next_update:
            return []
        self._next_update = t + self.policy.update_every_s
        self.refresh()
        self._read_feedback()
        self.updates += 1
        p = self.policy
        event_time = iso_event(t)
        changes = []
        for rule_id in RULE_DEFINITIONS:
            current = self.thresholds[rule_id]
            low, high = p.bounds.get(rule_id, (current, current))
            if p.feedback_only:
                candidate, why = None, "baseline learning off (feedback only)"
            elif self._first_t is not None and t - self._first_t < p.warmup_s:
                candidate, why = None, f"warm-up: {(t - self._first_t) / 3600:.1f} h of {p.warmup_s / 3600:.0f} h observed"
            else:
                candidate, why = self._baseline(rule_id, t)
            parts, sources = [], []
            if candidate is None:
                candidate = current
                parts.append(f"no baseline change ({why})")
            else:
                parts.append(f"{why} = {_fmt(rule_id, candidate)}")
                sources.append("baseline")
            fps = self._fp_values.get(rule_id, [])
            if len(fps) >= p.min_false_positives:
                floor = max(fps) * p.fp_headroom
                if floor > candidate:
                    candidate = floor
                    parts.append(f"{len(fps)} rejected alerts (largest value {max(fps):.1f}) ask for at least "
                                 f"{_fmt(rule_id, floor)}")
                    sources.append("feedback")
            cap = self._tp_cap.get(rule_id)
            if cap is not None and candidate > cap:
                candidate = cap
                parts.append(f"a confirmed alert at {cap:.1f} caps it there")
                sources.append("feedback")
            # step limit per update window, then the hard bounds (always last)
            up_limit, down_limit = current * (1 + p.max_step_up), current * (1 - p.max_step_down)
            if rule_id in self._blocked_up:
                up_limit = current
            new = min(max(candidate, down_limit), up_limit)
            if new != candidate:
                parts.append(f"step limit ({'+' if candidate > current else '-'}"
                             f"{(p.max_step_up if candidate > current else p.max_step_down):.0%} per window"
                             + (", rises paused by the drift guard" if rule_id in self._blocked_up else "") + ")")
            bounded = min(max(new, low), high)
            if bounded != new:
                parts.append(f"hard bound [{_fmt(rule_id, low)}, {_fmt(rule_id, high)}]")
            new = bounded
            if rule_id in INTEGER_RULES:
                # counts: "value >= T" with T the next whole number above the candidate (always
                # up, so a candidate of 6.25 gives 7 every time instead of flipping 6 <-> 7)
                new = min(max(float(math.ceil(new - 1e-9)), low), high)
            else:
                new = round(new, 1)
            if abs(new - current) < p.min_relative_change * current:
                continue
            if new > current:
                self._consecutive_up[rule_id] += 1
                if self._consecutive_up[rule_id] >= p.max_consecutive_up and rule_id not in self._blocked_up:
                    self._blocked_up.add(rule_id)
                    self.store.add_event(self.network, rule_id, "drift_guard",
                                         f"{p.max_consecutive_up} rises in a row: further rises paused until the "
                                         "analyst resets the rule or confirms an alert.", event_time)
            else:
                self._consecutive_up[rule_id] = 0
            changes.append({"rule_id": rule_id, "old": current, "new": new,
                            "source": "+".join(dict.fromkeys(sources)) or "baseline",
                            "reason": "; ".join(parts) + f". {_fmt(rule_id, current)} -> {_fmt(rule_id, new)}."})
        if changes:
            self.version = self.store.write_version(self.network, changes, event_time)
            for change in changes:
                self.thresholds[change["rule_id"]] = change["new"]
        return changes
