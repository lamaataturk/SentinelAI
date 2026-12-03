"""Research Phase 3, part C: behavioural findings linked to a REAL four-agent run.

    python scripts/build_live_findings.py --db outputs/phase3/live_fox/sentinelai_live.db \
        --features data/processed/features_fox.csv.gz

The database is opened read-only (it is never modified). The findings use the Alert
messages the Detection Agent actually stored (not a recomputation) and the incidents
the Investigation Agent actually wrote, so every alert_ref / incident_ref is an ID that
exists in that database. Labels are dropped before anything is built.

The window scorer is the one chosen on santos in Phase 2 (decision.json), refitted on the
training networks without labels, exactly as scripts/evaluate_investigation_findings.py.

Writes <db dir>/behavioral_findings.json (the file the API serves next to the database)
and <db dir>/behavioral_findings_build.json (counts, timings, config fingerprints).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import tracemalloc
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import research_robust_baselines as R  # noqa: E402
from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation import behavior as B  # noqa: E402
from sentinelai.investigation.findings import FindingsConfig, build_findings, detection_context, summarize  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402


def fit_window_scorer(data: Path, baselines: Path):
    decision = json.loads((baselines / "decision.json").read_text())
    wval = pd.read_csv(baselines / "window_validation.csv").set_index("candidate")
    wname = decision["window_choice"]
    make_w, wcols = R.window_candidates()[wname]
    train = R.load(data, NETWORK_SPLIT["train"]).drop(columns=["label", "label_raw"])
    wtr, _ = B.host_windows(train)
    Xw = B.window_matrix(wtr, wcols)
    info = {"window_scorer": wname, "window_threshold_source": "santos F1",
            "window_features": list(wcols), "trained_on": list(NETWORK_SPLIT["train"])}
    return make_w(min_rows=50).fit(Xw), B.RobustZ(min_rows=50).fit(Xw), float(wval.loc[wname, "threshold_f1_santos"]), wcols, info


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--db", required=True, type=Path)
    ap.add_argument("--features", required=True, type=Path)
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--baselines", type=Path, default=ROOT / "outputs" / "research" / "baselines")
    ap.add_argument("--out", type=Path, default=None, help="default: <db dir>/behavioral_findings.json")
    a = ap.parse_args(argv)
    out = a.out or a.db.parent / "behavioral_findings.json"
    if not a.db.exists():
        raise SystemExit(f"{a.db} does not exist")
    timing = {}

    t = time.perf_counter()
    wmodel, explainer, t_win, wcols, info = fit_window_scorer(a.data, a.baselines)
    timing["fit_window_scorer_s"] = round(time.perf_counter() - t, 1)

    tracemalloc.start()
    t = time.perf_counter()
    memory = SharedMemory(str(a.db))                     # reads use mode=ro connections
    alerts, updates = memory.read("Alert"), memory.read("IncidentUpdate")
    timing["read_store_s"] = round(time.perf_counter() - t, 1)

    flows = pd.read_csv(a.features, low_memory=False).drop(columns=["label", "label_raw"], errors="ignore")
    networks = sorted(flows["network"].astype(str).unique())
    if len(networks) != 1:
        raise SystemExit(f"one network per features file, got {networks}")
    net = networks[0]
    alerts = [x for x in alerts if x["network"] == net]
    updates = [u for u in updates if u["network"] == net]

    t = time.perf_counter()
    ctx = detection_context(flows, alerts, updates)
    w, idx = B.host_windows(flows)
    Xte = B.window_matrix(w, wcols)
    s, z = wmodel.score(Xte), explainer.zscores(Xte)
    findings = build_findings(flows, w, idx, s, z, t_win, alerted=ctx["alerted"], detectors=ctx["detectors"],
                              rule_hits=ctx["rule_hits"], incidents_by_alert=ctx["incidents_by_alert"],
                              model_info={**info, "detection_source": f"stored alerts in {a.db.name}"},
                              cfg=FindingsConfig(), feature_columns=list(wcols))
    timing["build_findings_s"] = round(time.perf_counter() - t, 1)
    timing["build_peak_python_memory_mb"] = round(tracemalloc.get_traced_memory()[1] / 1e6, 1)
    tracemalloc.stop()

    out.write_text(json.dumps(findings, indent=1) + "\n")
    build = {"database": str(a.db), "features": str(a.features), "network": net, "flows": len(flows),
             "alerts": len(alerts), "incident_updates": len(updates),
             "alerts_without_flow_in_features": len(ctx["alerts_without_flow"]),
             "windows": len(w), "anomalous_windows": int((s >= t_win).sum()), "threshold": t_win,
             **summarize(findings), "findings_with_incident_refs": sum(bool(f["incident_refs"]) for f in findings),
             "timing": timing, "model": info}
    (out.parent / "behavioral_findings_build.json").write_text(json.dumps(build, indent=2) + "\n")
    print(json.dumps(build, indent=2))


if __name__ == "__main__":
    main()
