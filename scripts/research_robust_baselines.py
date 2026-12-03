"""Research Phase 2, Phase 1: can a label-free behavioural baseline be learned from
contaminated AIT NetFlow training networks?

    python scripts/research_robust_baselines.py --data data/processed

Protocol (fixed before the test networks are read):
* Fit on the H-6 training networks (russellmitchell, shaw) WITHOUT labels, except the
  rows marked "reference", which use training labels to build a benign-only baseline
  and only serve to measure what contamination costs.
* Select on santos (validation) by PR-AUC; choose an F1 threshold on santos, and also
  report a label-free threshold (99th percentile of the training scores).
* decision.json is written before any test network is loaded; test numbers are
  reported once and do not change the decision.

Writes outputs/research/baselines/*.csv|json (git-ignored).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.detection.data import FEATURE_COLUMNS_WITHOUT_IP  # noqa: E402
from sentinelai.investigation import behavior as B  # noqa: E402

LABEL_FREE_QUANTILE = 0.99


def load(data: Path, nets) -> pd.DataFrame:
    return pd.concat([pd.read_csv(data / f"features_{n}.csv.gz") for n in nets], ignore_index=True)


def prf(y, pred) -> dict:
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    return {"precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "flagged": tp + fp}


def ranked(y, s) -> dict:
    both = len(np.unique(y)) == 2
    return {"pr_auc": float(average_precision_score(y, s)) if both else float("nan"),
            "roc_auc": float(roc_auc_score(y, s)) if both else float("nan")}


def best_threshold(y, s, n=200):
    qs = np.unique(np.quantile(s, np.linspace(0.5, 0.9995, n)))
    f1 = [prf(y, (s >= t).astype(int))["f1"] for t in qs]
    return float(qs[int(np.argmax(f1))])


class BenignIF:
    """The repository's existing anomaly candidate (compare_model_families.py): Isolation
    Forest on the 11 raw features, fitted on BENIGN training flows (uses train labels)."""

    def fit(self, X, groups=None):
        self.m = IsolationForest(n_estimators=100, random_state=42, n_jobs=-1).fit(X)
        return self

    def score(self, X, groups=None):
        return -self.m.score_samples(X)


# --------------------------------------------------------------------------- flow level
def flow_candidates():
    """name -> (factory, feature view, stratification, uses_train_labels, trimmed)."""
    return {
        "IF 11 raw, benign-only (existing; reference)": (BenignIF, "raw11", None, True, False),
        "IF 11 raw, contaminated": (BenignIF, "raw11", None, False, False),
        "IF log9, contaminated": (B.IForest, "log9", None, False, False),
        "IF log9 by service": (B.IForest, "log9", "service", False, False),
        "MAD log9 global": (B.RobustZ, "log9", None, False, False),
        "MAD log9 by protocol": (B.RobustZ, "log9", "protocol", False, False),
        "MAD log9 by service": (B.RobustZ, "log9", "service", False, False),
        "MAD log9 by service, trimmed": (B.RobustZ, "log9", "service", False, True),
        "MAD log9 by service, benign-only (reference)": (B.RobustZ, "log9", "service", True, False),
        "Quantile log9 global": (B.QuantileTail, "log9", None, False, False),
        "Quantile log9 by service": (B.QuantileTail, "log9", "service", False, False),
        "MCD log9 global": (B.RobustCovariance, "log9", None, False, False),
        "MCD log9 by service": (B.RobustCovariance, "log9", "service", False, False),
        "MCD log9 by service, trimmed": (B.RobustCovariance, "log9", "service", False, True),
        "LOF log9 by service": (B.LocalDensity, "log9", "service", False, False),
    }


def views(frame):
    return {"raw11": frame[list(FEATURE_COLUMNS_WITHOUT_IP)].to_numpy(dtype=float),
            "log9": B.flow_matrix(frame)}


def strata(frame, kind):
    if kind is None:
        return None
    if kind == "protocol":
        return B.protocol_group(frame["protocol"])
    return B.service_group(frame["dst_port"], frame["protocol"])


def fit_flow(name, spec, train, Vtr):
    make, view, strat, uses_labels, trimmed = spec
    X, g = Vtr[view], strata(train, strat)
    if uses_labels:
        k = train["label"].to_numpy() == 0
        X, g = X[k], (None if g is None else g[k])
    if trimmed:
        model, hist = B.iterative_trim(make, X, g)
        return model, X, g, hist
    return make().fit(X, g), X, g, None


# --------------------------------------------------------------------------- windows
def window_candidates():
    full, nograph = B.WINDOW_FEATURES, [c for c in B.WINDOW_FEATURES if c not in B.GRAPH_FEATURES]
    return {
        "Window MAD (12 feat.)": (B.RobustZ, full),
        "Window MAD without graph features": (B.RobustZ, nograph),
        "Window Quantile (12 feat.)": (B.QuantileTail, full),
        "Window MCD (12 feat.)": (B.RobustCovariance, full),
        "Window MCD without graph features": (B.RobustCovariance, nograph),
        "Window IF (12 feat.)": (B.IForest, full),
        "Window LOF (12 feat.)": (B.LocalDensity, full),
    }


def window_labels(frame, idx, n):
    att = np.bincount(idx, weights=frame["label"].to_numpy(), minlength=n)
    return (att > 0).astype(int), att


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "research" / "baselines")
    a = ap.parse_args(argv)
    a.out.mkdir(parents=True, exist_ok=True)
    t_start = time.time()

    train, valid = load(a.data, NETWORK_SPLIT["train"]), load(a.data, NETWORK_SPLIT["validation"])
    ytr, yva = train["label"].to_numpy(), valid["label"].to_numpy()
    Vtr, Vva = views(train), views(valid)
    gtr_svc = strata(train, "service")
    profile = {
        "train_networks": list(NETWORK_SPLIT["train"]), "train_flows": len(train),
        "train_attack_share": float(ytr.mean()),
        "train_src_hosts": int(train.groupby("network")["src_ip"].nunique().sum()),
        "train_service_groups": pd.Series(gtr_svc).value_counts().to_dict(),
        "train_attack_share_by_service": {s: float(ytr[gtr_svc == s].mean()) for s in np.unique(gtr_svc)},
    }
    print(json.dumps(profile, indent=1), flush=True)

    # ---- 1. do service groups differ? (label-free: KS distance between groups' feature distributions)
    ks_rows = []
    X9 = Vtr["log9"]
    groups = np.unique(gtr_svc)
    for j, col in enumerate(B.FLOW_FEATURES):
        for i, g1 in enumerate(groups):
            for g2 in groups[i + 1:]:
                a1, a2 = X9[gtr_svc == g1, j], X9[gtr_svc == g2, j]
                rng = np.random.default_rng(0)
                a1 = a1[rng.choice(len(a1), min(len(a1), 20000), replace=False)]
                a2 = a2[rng.choice(len(a2), min(len(a2), 20000), replace=False)]
                ks_rows.append({"feature": col, "group_a": g1, "group_b": g2,
                                "ks_statistic": float(ks_2samp(a1, a2).statistic)})
    pd.DataFrame(ks_rows).to_csv(a.out / "service_group_ks.csv", index=False)

    # ---- 2. how contamination moves the learned profile (median vs mean), train labels for analysis only
    shift_rows = []
    ben = X9[ytr == 0]
    for j, col in enumerate(B.FLOW_FEATURES):
        shift_rows.append({"feature": col,
                           "mean_all": float(X9[:, j].mean()), "mean_benign": float(ben[:, j].mean()),
                           "median_all": float(np.median(X9[:, j])), "median_benign": float(np.median(ben[:, j])),
                           "mad_all": float(1.4826 * np.median(np.abs(X9[:, j] - np.median(X9[:, j])))),
                           "mad_benign": float(1.4826 * np.median(np.abs(ben[:, j] - np.median(ben[:, j]))))})
    pd.DataFrame(shift_rows).to_csv(a.out / "contamination_profile_shift.csv", index=False)

    # ---- 3. flow-level candidates on validation
    fitted, rows, trim_rows = {}, [], []
    for name, spec in flow_candidates().items():
        t0 = time.time()
        model, Xfit, gfit, hist = fit_flow(name, spec, train, Vtr)
        view, strat = spec[1], spec[2]
        s_tr = model.score(Vtr[view], strata(train, strat))
        s_va = model.score(Vva[view], strata(valid, strat))
        t_lf = float(np.quantile(s_tr, LABEL_FREE_QUANTILE))
        t_f1 = best_threshold(yva, s_va)
        fitted[name] = (model, spec, t_f1, t_lf)
        m_f1, m_lf = prf(yva, (s_va >= t_f1).astype(int)), prf(yva, (s_va >= t_lf).astype(int))
        rows.append({"candidate": name, "uses_train_labels": spec[3], **ranked(yva, s_va),
                     "threshold_f1_santos": t_f1, **{f"santos_{k}": v for k, v in m_f1.items()},
                     "threshold_label_free": t_lf, **{f"santos_lf_{k}": v for k, v in m_lf.items()},
                     "seconds": round(time.time() - t0, 1)})
        if hist is not None:
            y_fit = ytr if not spec[3] else np.zeros(len(Xfit), int)
            for r, keep in enumerate(hist):
                trim_rows.append({"candidate": name, "round": r, "kept_rows": int(keep.sum()),
                                  "attack_share_kept": float(y_fit[keep].mean()),
                                  "attack_share_dropped": float(y_fit[~keep].mean()) if (~keep).any() else float("nan")})
        print(f"VAL {name:48s} PR-AUC={rows[-1]['pr_auc']:.3f} F1={m_f1['f1']:.3f} "
              f"F1(label-free t)={m_lf['f1']:.3f} {rows[-1]['seconds']}s", flush=True)
    val = pd.DataFrame(rows)
    val.to_csv(a.out / "flow_validation.csv", index=False)
    pd.DataFrame(trim_rows).to_csv(a.out / "iterative_trimming.csv", index=False)

    # ---- 4. contamination dose-response (train labels used to BUILD conditions, never at runtime)
    dose_rows = []
    rng = np.random.default_rng(7)
    ben_idx, att_idx = np.flatnonzero(ytr == 0), np.flatnonzero(ytr == 1)
    base = rng.choice(ben_idx, 150000, replace=False)
    for rate in (0.0, 0.05, 0.10, 0.20, 0.28, 0.40):
        n_att = int(round(rate / (1 - rate) * len(base)))
        sel = np.concatenate([base, rng.choice(att_idx, n_att, replace=False)])
        for name, make in (("MAD by service", B.RobustZ), ("Quantile by service", B.QuantileTail),
                           ("MCD by service", B.RobustCovariance), ("IF log9 by service", B.IForest)):
            m = make().fit(X9[sel], gtr_svc[sel])
            s = m.score(Vva["log9"], strata(valid, "service"))
            dose_rows.append({"scorer": name, "train_attack_share": rate, **ranked(yva, s)})
        print(f"DOSE {rate:.2f} done", flush=True)
    pd.DataFrame(dose_rows).to_csv(a.out / "contamination_dose_response.csv", index=False)

    # ---- 5. host windows on validation
    wtr, _ = B.host_windows(train)
    wva, idx_va = B.host_windows(valid)
    ywva, _ = window_labels(valid, idx_va, len(wva))
    wrows, wfitted = [], {}
    for name, (make, cols) in window_candidates().items():
        m = make(min_rows=50).fit(B.window_matrix(wtr, cols))
        s_tr, s_va = m.score(B.window_matrix(wtr, cols)), m.score(B.window_matrix(wva, cols))
        t_f1, t_lf = best_threshold(ywva, s_va), float(np.quantile(s_tr, LABEL_FREE_QUANTILE))
        flow_pred = (s_va >= t_f1).astype(int)[idx_va]
        wfitted[name] = (m, cols, t_f1, t_lf)
        wrows.append({"candidate": name, **ranked(ywva, s_va), "threshold_f1_santos": t_f1,
                      **{f"santos_window_{k}": v for k, v in prf(ywva, (s_va >= t_f1).astype(int)).items()},
                      **{f"santos_flow_{k}": v for k, v in prf(yva, flow_pred).items()},
                      "threshold_label_free": t_lf,
                      **{f"santos_lf_window_{k}": v for k, v in prf(ywva, (s_va >= t_lf).astype(int)).items()}})
        print(f"VAL {name:40s} PR-AUC={wrows[-1]['pr_auc']:.3f} winF1={wrows[-1]['santos_window_f1']:.3f} "
              f"flowF1={wrows[-1]['santos_flow_f1']:.3f}", flush=True)
    wval = pd.DataFrame(wrows)
    wval.to_csv(a.out / "window_validation.csv", index=False)
    window_profile = {"train_windows": len(wtr), "santos_windows": len(wva),
                      "santos_attack_window_share": float(ywva.mean())}

    # ---- decision BEFORE test
    label_free = val[~val["uses_train_labels"]]
    flow_choice = label_free.sort_values("pr_auc", ascending=False).iloc[0]["candidate"]
    window_choice = wval.sort_values("pr_auc", ascending=False).iloc[0]["candidate"]
    decision = {"rule": "highest santos PR-AUC among label-free candidates; F1 threshold from santos",
                "flow_choice": flow_choice, "window_choice": window_choice,
                "test_networks_read_before_decision": False, "profile": profile, "windows": window_profile,
                "decided_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    (a.out / "decision.json").write_text(json.dumps(decision, indent=2, default=str) + "\n")
    print(json.dumps({k: decision[k] for k in ("flow_choice", "window_choice")}), flush=True)

    # ---- 6. test networks, once
    test_rows, attack_rows, fp_rows = [], [], []
    for net in NETWORK_SPLIT["test"]:
        te = load(a.data, [net])
        yte, Vte, raw = te["label"].to_numpy(), views(te), te["label_raw"].astype(str).to_numpy()
        svc = B.service_group(te["dst_port"], te["protocol"])
        for name, (model, spec, t_f1, t_lf) in fitted.items():
            s = model.score(Vte[spec[1]], strata(te, spec[2]))
            for tname, t in (("santos_f1", t_f1), ("label_free", t_lf)):
                pred = (s >= t).astype(int)
                test_rows.append({"unit": "flow", "candidate": name, "network": net, "threshold": tname,
                                  **prf(yte, pred), **ranked(yte, s)})
                fp = (pred == 1) & (yte == 0)
                fp_rows.append({"candidate": name, "network": net, "threshold": tname, "fp": int(fp.sum()),
                                **{f"fp_share_{g}": float((svc[fp] == g).mean()) if fp.any() else 0.0
                                   for g in ("dns", "local_discovery", "other_udp", "tcp")},
                                "fp_share_mdns_5353": float((te["dst_port"].to_numpy()[fp] == 5353).mean()) if fp.any() else 0.0})
                if tname == "santos_f1":
                    for lab in np.unique(raw[yte == 1]):
                        k = (raw == lab) & (yte == 1)
                        attack_rows.append({"candidate": name, "network": net, "attack_label": lab,
                                            "flows": int(k.sum()), "detected": int(pred[k].sum())})
        wte, idx = B.host_windows(te)
        ywte, _ = window_labels(te, idx, len(wte))
        for name, (m, cols, t_f1, t_lf) in wfitted.items():
            s = m.score(B.window_matrix(wte, cols))
            for tname, t in (("santos_f1", t_f1), ("label_free", t_lf)):
                pw = (s >= t).astype(int)
                test_rows.append({"unit": "window", "candidate": name, "network": net, "threshold": tname,
                                  **prf(ywte, pw), **ranked(ywte, s)})
                test_rows.append({"unit": "flow_via_window", "candidate": name, "network": net, "threshold": tname,
                                  **prf(yte, pw[idx]), **ranked(yte, s[idx])})
        print(f"TEST {net} done", flush=True)
    test = pd.DataFrame(test_rows)
    test.to_csv(a.out / "test_per_network.csv", index=False)
    pd.DataFrame(fp_rows).to_csv(a.out / "test_false_positive_services.csv", index=False)
    pd.DataFrame(attack_rows).to_csv(a.out / "test_per_attack.csv", index=False)

    pooled = (test.groupby(["unit", "candidate", "threshold"])[["tp", "fp", "fn", "tn"]].sum().reset_index())
    pooled["precision"] = pooled.tp / (pooled.tp + pooled.fp).replace(0, np.nan)
    pooled["recall"] = pooled.tp / (pooled.tp + pooled.fn)
    pooled["f1"] = 2 * pooled.precision * pooled.recall / (pooled.precision + pooled.recall)
    pooled["fpr"] = pooled.fp / (pooled.fp + pooled.tn)
    pooled = pooled.merge(test.groupby(["unit", "candidate", "threshold"])["pr_auc"].mean()
                          .rename("mean_pr_auc_per_network").reset_index())
    pooled.to_csv(a.out / "test_pooled.csv", index=False)
    print(pooled[pooled.threshold == "santos_f1"].round(3).to_string(index=False))
    print(f"total {time.time() - t_start:.0f}s")


if __name__ == "__main__":
    main()
