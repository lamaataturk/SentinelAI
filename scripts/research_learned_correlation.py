"""Experiment: learned alert-group linking vs correlation Rules 3-5 (brief A).

    python scripts/research_learned_correlation.py --test-runs outputs/research_context_e2e \
        --rf-bundle <deployed-recipe RF bundle> --out outputs/research_linking

Protocol
* Alerts (OR policy, the deployed default) with out-of-sample RF scores:
  russellmitchell <- RF(shaw), shaw <- RF(russellmitchell), santos <- RF(train); test networks are
  read from the stored agent databases of compare_alert_policies_end_to_end.py (read-only).
* Rules 1-2 (bursts, routine) are applied identically for both methods.
* The pair model is trained on the training networks only; the link threshold is chosen on
  santos by the harmonic mean of alert-weighted purity and attack concentration (the share of
  attack alerts in the largest attack incident), both metrics of the published evaluation.
* Test networks are scored once with that threshold. Labels are joined only for training and
  scoring.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402

from sentinelai.detection.agent import DetectionAgent  # noqa: E402
from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP, load_feature_tables  # noqa: E402
from sentinelai.detection.rules import rule_thresholds  # noqa: E402
from sentinelai.detection.training import save_model_bundle  # noqa: E402
from sentinelai.investigation.correlation import CorrelationConfig, investigate, mark_routine, merge_bursts, \
    routine_baseline  # noqa: E402
from sentinelai.investigation.learned_linking import LINK_FEATURES, LearnedLinker, candidate_pairs, \
    group_profiles, pair_features  # noqa: E402
from sentinelai.investigation.live import alerts_frame  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402

TRAIN, VAL, TEST = ["russellmitchell", "shaw"], "santos", ["fox", "harrison", "wardbeck", "wheeler", "wilson"]
RF_PARAMS = dict(n_estimators=50, class_weight="balanced", max_depth=None, min_samples_leaf=3, random_state=42, n_jobs=-1)
GRID = np.round(np.arange(0.30, 0.96, 0.05), 2)


class ListMemory:
    def __init__(self):
        self.items = []

    def read(self, message_type=None):
        return [m for m in self.items if message_type is None or m["message_type"] == message_type]

    def write_many(self, msgs):
        self.items.extend(msgs)

    def write(self, msg):
        self.items.append(msg)


def out_of_sample_alerts(tables, train_nets, target, tmp: Path) -> list[dict]:
    train = pd.concat([tables[n] for n in train_nets], ignore_index=True)
    rf = RandomForestClassifier(**RF_PARAMS).fit(train[FEATURE_COLUMNS_WITHOUT_IP].to_numpy(float),
                                                 train["label"].astype(int).to_numpy())
    rf.feature_names_in_ = np.array(FEATURE_COLUMNS_WITHOUT_IP, dtype=object)
    bundle = tmp / f"rf_{target}.joblib"
    save_model_bundle(rf, {"threshold": 0.4}, bundle, columns=FEATURE_COLUMNS_WITHOUT_IP, rule_thresholds=rule_thresholds())
    mem = ListMemory()
    DetectionAgent(bundle, mem).run(tables[target].drop(columns=["label", "label_raw"]))
    return mem.items


def network_groups(alerts: list[dict], labels: dict, cfg=CorrelationConfig()):
    """(profiles with attack counts, alerts frame, group_of_alert, alert messages by id)."""
    frame = alerts_frame(alerts)
    by_id = {a["message_id"]: a for a in alerts}
    g, g_of_a = merge_bursts(frame, cfg.burst_gap_s, cfg.max_group_span_s)
    g = mark_routine(g, routine_baseline(frame, cfg.baseline_hours), cfg.routine_min_bins, cfg.spike_factor,
                     cfg.keep_detector_technique_evidence)
    prof = group_profiles(g, frame, g_of_a, by_id)
    flow = {aid: next(r[5:] for r in m["evidence_refs"] if r.startswith("flow:")) for aid, m in by_id.items()}
    atk = pd.Series([labels[flow[a]] for a in frame["alert_id"]], index=frame.index)
    per_group = atk.groupby(g_of_a.values).sum()
    prof["attack_alerts"] = prof["group_id"].map(per_group).fillna(0).astype(int)
    prof["is_attack"] = prof["attack_alerts"] >= 0.5 * prof["count"]
    return prof, frame, g_of_a, by_id


def incident_metrics(groups: pd.DataFrame) -> dict:
    real = groups[~groups["routine"]]
    inc = real.groupby("incident_id").agg(alerts=("count", "sum"), attack=("attack_alerts", "sum"))
    share = inc["attack"] / inc["alerts"]
    total_attack = inc["attack"].sum()
    purity = float((np.maximum(inc["attack"], inc["alerts"] - inc["attack"]).sum()) / max(inc["alerts"].sum(), 1))
    concentration = float(inc["attack"].max() / total_attack) if total_attack else 0.0
    return {"incidents": int(len(inc)), "attack_majority": int((share >= 0.9).sum()), "mixed": int(((share > 0.1) & (share < 0.9)).sum()),
            "benign_only": int((inc["attack"] == 0).sum()), "benign": int((share <= 0.1).sum()),
            "incidents_with_attack": int((inc["attack"] > 0).sum()),
            "alert_weighted_purity": round(purity, 4), "attack_concentration": round(concentration, 4),
            "objective": round(2 * purity * concentration / (purity + concentration), 4) if purity + concentration else 0.0,
            "attack_alerts_in_incidents": int(total_attack),
            "attack_alerts_routine": int(groups.loc[groups["routine"], "attack_alerts"].sum())}


def rules_groups(prof, frame, cfg=CorrelationConfig()):
    _, g, _, _ = investigate(frame, cfg)
    return g.merge(prof[["group_id", "attack_alerts"]], on="group_id", how="left").fillna({"attack_alerts": 0})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--cache", type=Path, default=None)
    ap.add_argument("--test-runs", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "research_linking")
    args = ap.parse_args(argv)
    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"{args.out} is not empty")
    args.out.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    if args.cache and args.cache.exists():
        df = pd.read_pickle(args.cache)
        tables = {n: df[df["network"].astype(str) == n].reset_index(drop=True) for n in TRAIN + [VAL] + TEST}
        del df
    else:
        tables = {n: load_feature_tables([args.data / f"features_{n}.csv.gz"]) for n in TRAIN + [VAL] + TEST}
    labels = {n: dict(zip(t["flow_id"].astype(str), t["label"].astype(int))) for n, t in tables.items()}
    nets = {}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for target, train in (("russellmitchell", ["shaw"]), ("shaw", ["russellmitchell"]), (VAL, TRAIN)):
            nets[target] = network_groups(out_of_sample_alerts(tables, train, target, tmp), labels[target])
    for n in TEST:
        alerts = SharedMemory(str(args.test_runs / f"{n}_or.db")).read("Alert")
        nets[n] = network_groups(alerts, labels[n])

    # ---- training pairs (training networks only)
    X, y = [], []
    for n in TRAIN:
        prof = nets[n][0]
        pairs = candidate_pairs(prof)
        X.append(pair_features(prof, pairs))
        y.append((prof.loc[pairs["a"], "is_attack"].to_numpy() == prof.loc[pairs["b"], "is_attack"].to_numpy()).astype(int))
    X, y = pd.concat(X, ignore_index=True), np.concatenate(y)
    w = np.where(y == 1, 0.5 / max(y.mean(), 1e-9), 0.5 / max(1 - y.mean(), 1e-9))
    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=50,
                                           l2_regularization=1.0, random_state=42).fit(X.to_numpy(float), y, sample_weight=w)
    linker = LearnedLinker(model=model, threshold=0.5, provenance={"trained_on": TRAIN, "pairs": int(len(y)),
                                                                   "positive_share": round(float(y.mean()), 4)})

    # ---- threshold on santos
    prof_v = nets[VAL][0]
    val_rows = [{"method": "rules", **incident_metrics(rules_groups(prof_v, nets[VAL][1]))}]
    pairs_v, p_v = linker.score(prof_v)
    yv = (prof_v.loc[pairs_v["a"], "is_attack"].to_numpy() == prof_v.loc[pairs_v["b"], "is_attack"].to_numpy()).astype(int)
    for tau in GRID:
        g, _ = linker.link(prof_v, tau)
        val_rows.append({"method": f"learned@{tau}", "threshold": float(tau), **incident_metrics(g)})
    val = pd.DataFrame(val_rows)
    best = val[val["method"] != "rules"].sort_values(["objective", "threshold"], ascending=[False, False]).iloc[0]
    linker.threshold = float(best["threshold"])
    linker.provenance.update({"threshold_chosen_on": VAL, "selection": "max harmonic mean(purity, attack concentration)",
                              "validation_pair_auc": round(float(roc_auc_score(yv, p_v)), 4) if len(set(yv)) > 1 else None})
    val.to_csv(args.out / "validation_santos.csv", index=False)
    linker.save(args.out / "linker.joblib")
    (args.out / "decision.json").write_text(json.dumps({"written_before_test": True, **linker.provenance,
                                                        "threshold": linker.threshold}, indent=2) + "\n")
    print("santos:", val.sort_values("objective", ascending=False).head(4)[["method", "incidents", "benign_only",
          "alert_weighted_purity", "attack_concentration", "objective"]].to_string(index=False))

    # ---- test, once
    rows, aucs = [], {}
    for n in TEST:
        prof, frame = nets[n][0], nets[n][1]
        rows.append({"network": n, "method": "rules (published Rules 3-5)", **incident_metrics(rules_groups(prof, frame))})
        g, links = linker.link(prof)
        rows.append({"network": n, "method": "learned linker", **incident_metrics(g),
                     "long_gap_links": int(links["long_gap"].sum()) if len(links) else 0})
        pairs, p = linker.score(prof)
        yt = (prof.loc[pairs["a"], "is_attack"].to_numpy() == prof.loc[pairs["b"], "is_attack"].to_numpy()).astype(int)
        aucs[n] = round(float(roc_auc_score(yt, p)), 4) if len(set(yt)) > 1 else None
    res = pd.DataFrame(rows)
    res.to_csv(args.out / "test_per_network.csv", index=False)
    tot = res.groupby("method")[["incidents", "attack_majority", "mixed", "benign_only", "incidents_with_attack",
                                  "attack_alerts_routine"]].sum()
    tot["mean_purity"] = res.groupby("method")["alert_weighted_purity"].mean().round(4)
    tot["mean_concentration"] = res.groupby("method")["attack_concentration"].mean().round(4)
    tot.to_csv(args.out / "test_totals.csv")
    imp = pd.Series(dict(zip(LINK_FEATURES, model.predict_proba(X.iloc[:1].to_numpy(float))[0][:0].tolist() or [0] * len(LINK_FEATURES))))
    summary = {"seconds": round(time.perf_counter() - t0, 1), "threshold": linker.threshold, "test_pair_auc": aucs,
               "totals": tot.reset_index().to_dict("records")}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2, default=float) + "\n")
    print(res[["network", "method", "incidents", "benign_only", "incidents_with_attack", "alert_weighted_purity",
               "attack_concentration"]].to_string(index=False))
    print(tot.to_string())
    print("test pair AUC:", aucs)
    del imp
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
