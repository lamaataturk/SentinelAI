"""Why does a benign-only LOF reference rank attacks worse than the contaminated fit? (Phase 4, decision 4)

    python scripts/research_lof_benign_only.py

Controlled experiments on the VALIDATION network (santos) only; the test networks are not read.
The flow LOF of Phase 2 (sentinelai/investigation/behavior.py: log1p of 9 features, one
novelty LOF per service group, 20,000-row sample per group, k = 35, jitter 0.01) is refitted
here with one factor changed at a time:

  population   contaminated (all training flows, no labels)  vs  benign-only (training labels)
  sample size  20,000 vs 50,000 rows per service group
  k            10 / 35 / 60
  duplicates   contaminated sample with exact duplicate rows removed

Diagnostic: for each santos attack flow, the share of its k nearest training neighbours that are
attack flows (contaminated fit), and its LOF compared with benign flows of the same group.
Training labels are used only to build the benign-only reference and to describe neighbours.

Writes outputs/phase4/lof_benign_only.json.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score
from sklearn.neighbors import LocalOutlierFactor

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation.behavior import FLOW_FEATURES, SEED, service_group  # noqa: E402

OUT = ROOT / "outputs" / "phase4"


def load(nets):
    cols = FLOW_FEATURES + ["dst_port", "protocol", "label", "label_raw"]
    df = pd.concat([pd.read_csv(ROOT / "data" / "processed" / f"features_{n}.csv.gz", usecols=cols) for n in nets],
                   ignore_index=True)
    return np.log1p(df[FLOW_FEATURES].to_numpy(float)), service_group(df["dst_port"], df["protocol"]), \
        df["label"].to_numpy(), df["label_raw"].to_numpy()


def fit(X, y, groups, *, benign_only, rows, k, dedupe=False):
    """One LOF per service group, sampled exactly like LocalDensity; returns models and sample labels."""
    models = {}
    for g in np.unique(groups):
        keep = groups == g
        if benign_only:
            keep &= y == 0
        Xg, yg = X[keep], y[keep]
        if dedupe:
            _, first = np.unique(np.round(Xg, 6), axis=0, return_index=True)
            Xg, yg = Xg[np.sort(first)], yg[np.sort(first)]
        if len(Xg) < 200:
            continue
        rng = np.random.default_rng(SEED)
        pick = rng.choice(len(Xg), min(len(Xg), rows), replace=False)
        S = Xg[pick] + rng.normal(0, 0.01, (len(pick), Xg.shape[1]))
        models[g] = (LocalOutlierFactor(n_neighbors=k, novelty=True, n_jobs=-1).fit(S), yg[pick], len(Xg))
    return models


def score(models, X, groups):
    s = np.zeros(len(X))
    for g, (m, _, _) in models.items():
        k = groups == g
        if k.any():
            s[k] = -m.score_samples(X[k])
    return s


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    Xtr, gtr, ytr, _ = load(NETWORK_SPLIT["train"])
    Xva, gva, yva, rva = load(NETWORK_SPLIT["validation"])
    result = {"training_attack_share_per_group": {g: float(ytr[gtr == g].mean()) for g in np.unique(gtr)},
              "validation_base_rate": float(yva.mean()), "conditions": []}
    conditions = [("contaminated (Phase 2 choice)", False, 20000, 35, False),
                  ("benign-only reference", True, 20000, 35, False),
                  ("benign-only, 50k rows", True, 50000, 35, False),
                  ("contaminated, 50k rows", False, 50000, 35, False),
                  ("contaminated, k=10", False, 20000, 10, False), ("benign-only, k=10", True, 20000, 10, False),
                  ("contaminated, k=60", False, 20000, 60, False), ("benign-only, k=60", True, 20000, 60, False),
                  ("contaminated, duplicates removed", False, 20000, 35, True)]
    kept = {}
    for name, benign, rows, k, dedupe in conditions:
        t0 = time.perf_counter()
        models = fit(Xtr, ytr, gtr, benign_only=benign, rows=rows, k=k, dedupe=dedupe)
        s = score(models, Xva, gva)
        per_group = {g: float(average_precision_score(yva[gva == g], s[gva == g]))
                     for g in np.unique(gva) if 0 < yva[gva == g].sum() < (gva == g).sum()}
        steps = {lab: float(np.median(s[(rva == lab) & (yva == 1)]))
                 for lab in pd.Series(rva[yva == 1]).value_counts().head(5).index}
        row = {"condition": name, "pr_auc": float(average_precision_score(yva, s)), "pr_auc_per_group": per_group,
               "attack_score_median_per_step": steps, "benign_score_median": float(np.median(s[yva == 0])),
               "group_rows_available": {g: m[2] for g, m in models.items()}, "seconds": round(time.perf_counter() - t0, 1)}
        result["conditions"].append(row)
        kept[name] = models
        print(f"{name:36s} PR-AUC {row['pr_auc']:.3f}  " + " ".join(f"{g}={v:.3f}" for g, v in per_group.items()),
              flush=True)

    # Diagnostic: who are the training neighbours of santos attack flows in the contaminated fit?
    diag = {}
    for g, (m, ysample, _) in kept["contaminated (Phase 2 choice)"].items():
        att = (gva == g) & (yva == 1)
        ben = (gva == g) & (yva == 0)
        if att.sum() < 20:
            continue
        rng = np.random.default_rng(SEED)
        a_idx = rng.choice(np.flatnonzero(att), min(2000, att.sum()), replace=False)
        b_idx = rng.choice(np.flatnonzero(ben), min(2000, ben.sum()), replace=False)
        _, nb_a = m.kneighbors(Xva[a_idx])
        _, nb_b = m.kneighbors(Xva[b_idx])
        lrd = m._lrd                               # local reachability density of the training sample
        diag[g] = {"attack_neighbours_share_for_attacks": float(ysample[nb_a].mean()),
                   "attack_neighbours_share_for_benign": float(ysample[nb_b].mean()),
                   "neighbour_density_median_attacks": float(np.median(lrd[nb_a])),
                   "neighbour_density_median_benign": float(np.median(lrd[nb_b])),
                   "training_sample_attack_share": float(ysample.mean())}
    result["neighbour_diagnostic_contaminated"] = diag
    (OUT / "lof_benign_only.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(diag, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
