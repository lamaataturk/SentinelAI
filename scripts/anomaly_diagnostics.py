"""Why does unsupervised flow anomaly detection miss AIT attacks? (offline diagnostics)

    python scripts/anomaly_diagnostics.py

Labels are used here ONLY to test hypotheses about the existing label-free model; nothing
written here is used at runtime and no deployed model is changed.

H1 contamination: the label-free fit sees the training networks' attacks (28% of flows) as
   normal. Test: how much of each training network is attack traffic, per attack step, and
   refit the SAME pipeline on the training networks' benign flows only (diagnostic oracle,
   needs labels, not deployable) to see how much recall contamination costs.
H2 representation: some attack steps look like normal traffic in these 11 features, so no
   per-flow model can separate them without labels. Test: compare the per-flow feature
   medians of DNS exfiltration with benign DNS on the test networks.

Writes outputs/research/anomaly_diagnostics.json.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT  # noqa: E402
from sentinelai.investigation.anomaly import FEATURE_COLUMNS, FlowAnomalyModel  # noqa: E402

DATA = ROOT / "data" / "processed"
COLS = list(FEATURE_COLUMNS)


def load(nets):
    frames = [pd.read_csv(DATA / f"features_{n}.csv.gz", usecols=COLS + ["label", "label_raw"]).assign(network=n)
              for n in nets]
    return pd.concat(frames, ignore_index=True)


def evaluate(model, valid, test):
    model.fit_validation_threshold(valid[COLS].to_numpy(float), valid["label"].to_numpy())
    s = model.anomaly_scores(test[COLS].to_numpy(float))
    f, y = s >= model.threshold, test["label"].to_numpy()
    steps = {lab: float(f[(test["label_raw"] == lab).to_numpy() & (y == 1)].mean())
             for lab in ["host_discover_local", "data exfiltration", "dirb_scan", "service_scan"]}
    return {"precision": float(y[f].mean()), "recall": float(f[y == 1].mean()),
            "fpr": float(f[y == 0].mean()), "pr_auc": float(average_precision_score(y, s)),
            "recall_per_step": steps}


def main() -> int:
    train, valid, test = load(NETWORK_SPLIT["train"]), load(NETWORK_SPLIT["validation"]), load(NETWORK_SPLIT["test"])
    out = {"training_attack_share": float(train["label"].mean()),
           "training_attack_share_per_network": train.groupby("network")["label"].mean().round(3).to_dict(),
           "training_attack_steps": train.loc[train["label"] == 1, "label_raw"].value_counts().head(6).to_dict()}

    config = json.loads((ROOT / "configs" / "investigation_iforest.json").read_text())
    params = {k: v for k, v in config["model"].items() if k != "class"}
    label_free = FlowAnomalyModel(parameters=params).fit(train[COLS].to_numpy(float), networks=NETWORK_SPLIT["train"])
    out["label_free_fit"] = evaluate(label_free, valid, test)
    benign = train[train["label"] == 0]
    oracle = FlowAnomalyModel(parameters=params).fit(benign[COLS].to_numpy(float), networks=NETWORK_SPLIT["train"])
    out["benign_only_fit_ORACLE_not_deployable"] = evaluate(oracle, valid, test)

    exfil = test[test["label_raw"] == "data exfiltration"]
    dns = test[(test["label_raw"] == "benign DNS")]
    out["exfiltration_vs_benign_dns_medians"] = {c: {"exfiltration": float(exfil[c].median()),
                                                     "benign_dns": float(dns[c].median())} for c in COLS}
    (ROOT / "outputs" / "research").mkdir(parents=True, exist_ok=True)
    (ROOT / "outputs" / "research" / "anomaly_diagnostics.json").write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
