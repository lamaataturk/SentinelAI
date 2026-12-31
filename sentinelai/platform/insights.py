"""Read-only views for the investigation dashboard (3 Dec 2026).

Everything here is computed from the stored agent messages, the run's own summary file,
the configured feature file and the saved evaluation outputs. Nothing is inferred beyond
what those contain, and missing inputs are reported as not available rather than filled in.

* run_info          which run is shown: database, network(s), run summary, freshness
* flow              one original flow by flow_id (feature columns only: labels are dropped)
* incident_graph    hosts and the alert traffic between them, plus the agents' link reasons
* detection_stats   RF score distribution, detection method, busiest hosts, activity by method
* evaluation        saved model-evaluation results (these use ground truth; agents never do)
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import os
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import pandas as pd

from sentinelai.contracts.features import LABEL_COLUMNS
from sentinelai.platform.config import ROOT
from sentinelai.platform.sqlite_access import connect_readonly, table_exists

EVALUATION_DIR = Path(os.environ.get("SENTINELAI_EVALUATION_DIR", ROOT / "outputs"))
GRAPH_EDGES = 25          # host pairs drawn per incident (the busiest)
SCORE_BINS = 20


def _read_csv(path: Path):
    return pd.read_csv(path).to_dict("records") if path.is_file() else None


def _clean(value):
    """JSON-safe value (NaN -> None)."""
    if isinstance(value, float) and value != value:
        return None
    return value


def _records(rows):
    return None if rows is None else [{k: _clean(v) for k, v in r.items()} for r in rows]


class Insights:
    """Attached to PlatformService as `service.insights`."""

    def __init__(self, service):
        self.service = service
        self._flows: dict[str, pd.DataFrame] = {}

    # ------------------------------------------------------------------ run
    def run_info(self) -> dict:
        settings = self.service.settings
        db = Path(settings.db_path)
        summary_path = db.parent / "all3_live_summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else None
        derived = db.parent / "escalation_summary.json"       # a reviewed copy of another run
        source = None
        if summary is None and derived.is_file():
            source_dir = json.loads(derived.read_text(encoding="utf-8")).get("source_run")
            source_summary = Path(source_dir) / "all3_live_summary.json" if source_dir else None
            if source_summary and source_summary.is_file():
                source = json.loads(source_summary.read_text(encoding="utf-8"))
        stream = None
        stream_path = db.parent / "live_summary.json"       # written by scripts/run_live.py (streaming replay)
        if summary is None and source is None and stream_path.is_file():
            data = json.loads(stream_path.read_text(encoding="utf-8"))
            status = data.get("status") if isinstance(data.get("status"), dict) else {}
            stream = {"flows": status.get("flows_processed") or (data.get("streaming_window_check") or {}).get("flows_compared"),
                      "features": data.get("source"), "model": data.get("model"),
                      # the streaming run's dispatcher plays the orchestrator's role
                      "dispatcher": status.get("dispatcher") if isinstance(status.get("dispatcher"), dict) else None,
                      "dispatcher_errors": len(data["dispatcher_errors"]) if isinstance(data.get("dispatcher_errors"), list)
                      else status.get("dispatcher_errors"),
                      "timing": {k: data[k] for k in ("wall_s", "detection_busy_s", "dispatcher_busy_s")
                                 if isinstance(data.get(k), (int, float))} or None}
        if summary is None and source is None and stream is None:      # scripts/run_capture.py
            status = json.loads(self.service.meta("live_status") or "null") or {}
            if status.get("source_kind") == "capture":
                stream = {"flows": max(status.get("flows_processed") or 0, len(self.service.captured_flows())), "features": None,
                          "model": (status.get("context") or {}).get("detection"),
                          "dispatcher": status.get("dispatcher"), "dispatcher_errors": status.get("dispatcher_errors"),
                          "timing": None}
        newest = oldest = None
        conn = connect_readonly(db)
        if conn is not None:
            with closing(conn):
                if table_exists(conn, "messages"):
                    newest, oldest = conn.execute("SELECT MAX(created_at), MIN(created_at) FROM messages").fetchone()
        networks = sorted({a["network"] for a in self.service.alerts()}) if db.exists() else []
        modified = datetime.fromtimestamp(db.stat().st_mtime, timezone.utc).isoformat().replace("+00:00", "Z") \
            if db.exists() else None
        return {
            "mode": settings.mode,
            "data_source": self.service.data_source,
            "is_demo_data": self.service.data_source == "fixtures",
            "run_id": f"{db.parent.name}/{db.stem}" if db.exists() else None,
            "database": str(db),
            "database_modified": modified,
            "networks": networks,
            "first_message_at": oldest,
            "last_message_at": newest,
            "summary_available": summary is not None,
            "source": self.service.run_state()["source"],
            "flows_processed": (summary or source or stream or {}).get("flows"),
            "features_file": (summary or source or stream or {}).get("features"),
            "model_file": (summary or source or stream or {}).get("model"),
            "derived_from_run": str(Path((summary or source or {}).get("database", "")).parent) if source else None,
            "dns_rule_match": summary.get("dns_rule_match") if summary else None,
            "pipeline_timing_seconds": summary.get("timing") if summary else (stream or {}).get("timing"),
            "orchestrator": summary.get("orchestrator") if summary else (stream or {}).get("dispatcher"),
            "orchestrator_errors": len(summary.get("orchestrator_errors", [])) if summary
            else (stream or {}).get("dispatcher_errors"),
        }

    # ------------------------------------------------------------------ flows
    def _flow_table(self, network: str) -> pd.DataFrame | None:
        if network in self._flows:
            return self._flows[network]
        source = self.service.settings.flows_csv
        table = None
        if source is not None:
            source = Path(source)
            path = source if source.is_file() else next(
                (p for p in (source / f"features_{network}.csv.gz", source / f"features_{network}.csv") if p.is_file()),
                None)
            if path is not None:
                with (gzip.open if path.name.endswith(".gz") else open)(path, "rt", encoding="utf-8") as f:
                    header = next(csv.reader(f))
                keep = [c for c in header if c not in LABEL_COLUMNS and c != "split"]
                table = pd.read_csv(path, usecols=keep).set_index("flow_id")
        self._flows[network] = table
        return table

    def flow(self, flow_id: str) -> dict | None:
        """The original flow's feature row, or None when no feature file holds it."""
        if self.service.settings.mode == "lab":
            from sentinelai.lab.runner import lab_flow
            return lab_flow(self.service.settings.db_path, flow_id)
        if self.service.settings.mode == "live":      # a real capture keeps its own flows
            found = next((f for f in self.service.captured_flows() if f["flow_id"] == flow_id), None)
            if found is not None:
                return {k: v for k, v in found.items() if k != "seq"}
        source = self.service.settings.flows_csv
        if source is not None and Path(source).is_file():
            network = "__file__"                      # one configured file holds every flow
        else:
            parts = flow_id.split("-")
            network = parts[1] if len(parts) > 2 and parts[0] == "f" else None
        table = self._flow_table(network) if network else None
        if table is None or flow_id not in table.index:
            return None
        row = table.loc[flow_id]
        return {"flow_id": flow_id, **{k: _clean(v.item() if hasattr(v, "item") else v) for k, v in row.items()}}

    # ------------------------------------------------------------------ graph
    def incident_graph(self, incident_id: str, version: int | None = None) -> dict:
        from sentinelai.platform.service import alert_kind
        incident, _ = self.service._incident(incident_id, version)
        alerts = self.service._stored_alerts(incident)
        edges: dict[tuple, dict] = {}
        host_alerts = Counter()
        for a in alerts:
            src = a.get("src_ip") or a.get("host_ip") or "unknown"
            dst = a.get("dst_ip") or a.get("host_ip") or "unknown"
            host_alerts[src] += 1
            host_alerts[dst] += 1
            e = edges.setdefault((src, dst), {"source": src, "target": dst, "alerts": 0, "kinds": Counter(),
                                              "max_rf_score": None, "first_seen": a["first_seen"],
                                              "last_seen": a["last_seen"], "example_alert": a["message_id"]})
            e["alerts"] += 1
            e["kinds"][alert_kind(a)] += 1
            e["last_seen"] = max(e["last_seen"], a["last_seen"])
            if a["rf_score"] is not None:
                e["max_rf_score"] = max(e["max_rf_score"] or 0.0, a["rf_score"])
        top = sorted(edges.values(), key=lambda e: -e["alerts"])[:GRAPH_EDGES]
        for e in top:
            e["kinds"] = dict(e["kinds"].most_common())
        shown = {h for e in top for h in (e["source"], e["target"])}
        named = set(incident["entities"].get("ips", [])) | set(incident["entities"].get("hosts", []))
        links = defaultdict(lambda: {"strong": 0, "weak": 0, "max_gap_seconds": 0})
        for link in incident["link_reasons"]:
            entry = links[link["shared_entity"]]
            entry[link["strength"]] += 1
            entry["max_gap_seconds"] = max(entry["max_gap_seconds"], int(link["gap_seconds"]))
        return {
            "incident_id": incident_id, "version": incident["version"],
            "nodes": [{"id": h, "alerts": host_alerts[h], "named_in_incident": h in named} for h in sorted(shown)],
            "edges": top, "edges_total": len(edges), "hosts_total": len(host_alerts),
            "link_reasons": [{"shared_entity": k, **v} for k, v in sorted(links.items())],
        }

    # ------------------------------------------------------------------ detection
    def detection_stats(self) -> dict:
        alerts = self.service.alerts()
        bins = [0] * SCORE_BINS
        by_method_bins = defaultdict(lambda: [0] * SCORE_BINS)
        unscored = Counter()
        sources, targets = Counter(), Counter()
        for a in alerts:
            s = a["rf_score"]
            if s is None:
                unscored[a["detector"]] += 1
            else:
                i = min(int(s * SCORE_BINS), SCORE_BINS - 1)
                bins[i] += 1
                by_method_bins[a["detector"]][i] += 1
            sources[a.get("src_ip") or a.get("host_ip") or "unknown"] += 1
            targets[a.get("dst_ip") or a.get("host_ip") or "unknown"] += 1
        width = 1 / SCORE_BINS
        return {
            "total_alerts": len(alerts),
            "score_histogram": [{"low": round(i * width, 2), "high": round((i + 1) * width, 2), "detector": d,
                                 "alerts": n} for d, counts in sorted(by_method_bins.items())
                                for i, n in enumerate(counts) if n],
            "unscored_alerts": dict(unscored),
            "top_sources": [{"ip": ip, "alerts": n} for ip, n in sources.most_common(10)],
            "top_targets": [{"ip": ip, "alerts": n} for ip, n in targets.most_common(10)],
            "detector_distribution": dict(Counter(a["detector"] for a in alerts)),
        }

    # ------------------------------------------------------------------ evaluation
    def evaluation(self) -> dict:
        """held_out: the trained model on the five unseen recorded networks, the same in every mode.
        The other keys are this mode's own: the fixture arithmetic in Demo Mode, else the same held-out files."""
        demo = self.service.settings.mode == "demo"
        held_out = _evaluation_files(held_out_dir())
        manifest = held_out["manifest"]
        if manifest:
            manifest["model_is_deployed"] = manifest.get("model_sha256") == _sha256(ROOT / "outputs" / "malak_random_forest.joblib")
        note = ("Model evaluation results from the offline evaluation scripts. They use AIT's labels; "
                "the agents never read labels.")
        # Demo Mode: the fixture alerts scored against the fixture labels (init_demo.py)
        out = _evaluation_files(Path(self.service.settings.db_path).parent) if demo else held_out
        out = {"uses_ground_truth": True, "note": note, **out}
        out["available"] = any(v for k, v in out.items() if k not in ("uses_ground_truth", "note", "manifest"))
        out["demonstration"] = demo
        out["held_out"] = held_out
        if demo:
            out["note"] = ("DEMONSTRATION: the hand-written fixture alerts scored against the labels of the 32 "
                           "invented fixture flows. It shows how the evaluation is computed; it is NOT the trained "
                           "Random Forest's performance (held_out has that). The agents never read labels.")
        return out


def held_out_dir() -> Path:
    """outputs/ (never committed) when it holds an evaluation, else the one kept with the project documentation."""
    if (EVALUATION_DIR / "evaluation" / "confusion_per_network.csv").is_file() or "SENTINELAI_EVALUATION_DIR" in os.environ:
        return EVALUATION_DIR
    return ROOT / "docs" / "evaluation" / "held_out"


@lru_cache(maxsize=4)
def _digest(path: str, _changed: int) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _sha256(path: Path) -> str | None:
    return _digest(str(path), path.stat().st_mtime_ns) if path.is_file() else None


def _evaluation_files(d: Path) -> dict:
    def load(path: Path):
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    return {
        "comparison": _records(_read_csv(d / "m6_three_way_comparison.csv")),
        "per_network": _records(_read_csv(d / "evaluation" / "confusion_per_network.csv")),
        "recall_per_attack": _records(_read_csv(d / "evaluation" / "recall_per_attack_type.csv")),
        "false_positives_by_type": _records(_read_csv(d / "evaluation" / "false_positives_by_type.csv")),
        "model_families_lono": _records(_read_csv(d / "model_families" / "lono_results.csv")),
        "model_families_test": _records(_read_csv(d / "model_families" / "test_results.csv")),
        "model_family_decision": load(d / "model_families" / "decision.json"),
        "fusion_selection": _records(_read_csv(d / "fusion" / "selection.csv")),
        "fusion_test": _records(_read_csv(d / "fusion" / "test_results.csv")),
        "train_validation_test": _records(_read_csv(d / "fusion" / "train_validation_test.csv")),
        "roc_points": _records(_read_csv(d / "fusion" / "roc_points.csv")),
        "auc": _records(_read_csv(d / "fusion" / "auc.csv")),
        "severity_audit": load(d / "evaluation" / "incident_severity_audit.json"),
        "fox_replay": load(d / "evaluation" / "fox_replay.json"),
        "manifest": load(d / "evaluation" / "manifest.json"),
    }
