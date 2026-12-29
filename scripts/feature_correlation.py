"""Correlation matrix of the 11 model features (Pearson and Spearman) and each feature's
correlation with the label, on Habiba's feature files (14 Dec 2026).

    python scripts/feature_correlation.py                          # data/processed, all networks
    python scripts/feature_correlation.py --features data/processed --sample 200000 \
        --model outputs/malak_random_forest.joblib                  # + RF feature importance
    python scripts/feature_correlation.py --synthetic --out /tmp/corr   # code check without data

The 11 features are FLOW_FEATURES + WINDOW_FEATURES of sentinelai/contracts/features.py.
Large tables are sampled (uniform random rows, fixed seed); the sample size and the
rows per network are written next to the results. Labels are read for this offline
analysis only, never by an agent.

Writes into --out (default docs/evaluation/feature_correlation/):
    pearson.csv, spearman.csv            11 x 11 (+ label) matrices
    label_correlation.csv                each feature vs label: Pearson (point-biserial) and Spearman
    strong_pairs.csv                     pairs with |Pearson| or |Spearman| >= --strong
    rf_importance.csv                    when --model is given (impurity importance of the bundle's RF)
    pearson.png, spearman.png            heatmaps
    sample_info.json                     files, rows read, sample size per network, seed
    results.md                           the numbers above as Markdown tables (generated)
The written explanation is docs/evaluation/feature_correlation.md.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.contracts.features import FLOW_FEATURES, WINDOW_FEATURES  # noqa: E402

FEATURES = FLOW_FEATURES + WINDOW_FEATURES
SEED = 42
# Diverging blue <-> red with a neutral gray midpoint (no hue at zero).
DIVERGING = ["#174a8b", "#257de0", "#efefef", "#ec4647", "#9e2a2b"]


def load_tables(path: Path, networks: list[str] | None) -> tuple[list[pd.DataFrame], list[str]]:
    files = sorted(path.glob("features_*.csv.gz")) if path.is_dir() else [path]
    if networks:
        files = [f for f in files if f.name[len("features_"):-len(".csv.gz")] in networks]
    if not files:
        raise SystemExit(f"no features_<network>.csv.gz files in {path}")
    cols = ["network", *FEATURES, "label"]
    return [pd.read_csv(f, usecols=cols) for f in files], [str(f) for f in files]


def sample(tables: list[pd.DataFrame], n: int | None) -> tuple[pd.DataFrame, dict]:
    full = pd.concat(tables, ignore_index=True)
    rows_read = len(full)
    if n is not None and rows_read > n:
        full = full.sample(n=n, random_state=SEED)
    info = {"rows_read": rows_read, "sample_size": len(full), "sampled": len(full) < rows_read, "seed": SEED,
            "method": "uniform random rows over all networks (pandas.DataFrame.sample)" if len(full) < rows_read
            else "all rows", "rows_per_network": full["network"].value_counts().sort_index().to_dict(),
            "attack_share": round(float(full["label"].mean()), 4)}
    return full, info


def heatmap(matrix: pd.DataFrame, title: str, path: Path, note: str) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap

    cmap = LinearSegmentedColormap.from_list("sx_diverging", DIVERGING)
    labels = list(matrix.columns)
    fig, ax = plt.subplots(figsize=(10.5, 9), dpi=150)
    values = matrix.to_numpy(dtype=float)
    image = ax.imshow(np.ma.masked_invalid(values), cmap=cmap, vmin=-1, vmax=1)
    ax.set_xticks(range(len(labels)), labels, rotation=45, ha="right", fontsize=9, color="#333333")
    ax.set_yticks(range(len(labels)), labels, fontsize=9, color="#333333")
    for i in range(len(labels)):          # value in every cell: identity never by colour alone
        for j in range(len(labels)):
            v = values[i, j]
            text = "n/a" if np.isnan(v) else f"{v:.2f}"
            ax.text(j, i, text, ha="center", va="center", fontsize=7.5,
                    color="#ffffff" if not np.isnan(v) and abs(v) >= 0.6 else "#222222")
    ax.set_xticks(np.arange(-0.5, len(labels)), minor=True)
    ax.set_yticks(np.arange(-0.5, len(labels)), minor=True)
    ax.grid(which="minor", color="#ffffff", linewidth=2)          # 2px surface gap between cells
    ax.tick_params(which="both", length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    bar = fig.colorbar(image, ax=ax, fraction=0.04, pad=0.02)
    bar.set_label("correlation (-1 to 1)", color="#333333")
    bar.outline.set_visible(False)
    ax.set_title(title, fontsize=12, color="#111111", loc="left", pad=12)
    fig.text(0.01, 0.01, note, fontsize=8, color="#555555")
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    fig.savefig(path)
    plt.close(fig)


def strong_pairs(pearson: pd.DataFrame, spearman: pd.DataFrame, threshold: float) -> pd.DataFrame:
    rows = []
    for i, a in enumerate(FEATURES):
        for b in FEATURES[i + 1:]:
            p, s = pearson.loc[a, b], spearman.loc[a, b]
            if (abs(p) >= threshold) or (abs(s) >= threshold):
                rows.append({"feature_a": a, "feature_b": b, "pearson": round(p, 4), "spearman": round(s, 4)})
    return pd.DataFrame(rows, columns=["feature_a", "feature_b", "pearson", "spearman"]).sort_values(
        "spearman", key=lambda s: -s.abs()) if rows else pd.DataFrame(columns=["feature_a", "feature_b", "pearson",
                                                                               "spearman"])


def rf_importance(model_path: Path) -> pd.DataFrame:
    from sentinelai.detection.agent import load_model_bundle
    bundle = load_model_bundle(model_path)
    model = bundle["model"]
    imp = getattr(model, "feature_importances_", None)
    if imp is None:
        raise SystemExit("the bundled model has no feature_importances_")
    return (pd.DataFrame({"feature": bundle["feature_columns"], "importance": imp})
            .sort_values("importance", ascending=False).reset_index(drop=True))


def to_markdown(df: pd.DataFrame, floatfmt: str = "{:.3f}") -> str:
    cols = list(df.columns)
    lines = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, row in df.iterrows():
        lines.append("| " + " | ".join(floatfmt.format(v) if isinstance(v, float) else str(v) for v in row) + " |")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--features", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--networks", nargs="*", default=None, help="default: every feature file found")
    ap.add_argument("--sample", type=int, default=200_000, help="rows to sample (0 = use every row)")
    ap.add_argument("--model", type=Path, default=None, help="a model bundle you trained yourself (RF importance)")
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "evaluation" / "feature_correlation")
    ap.add_argument("--strong", type=float, default=0.7, help="|r| at or above this counts as strong")
    ap.add_argument("--synthetic", action="store_true", help="SYNTHETIC flows instead of the feature files")
    args = ap.parse_args(argv)

    if args.synthetic:
        from sentinelai.data.features import compute_features
        from sentinelai.streaming.synthetic import synthetic_flows, synthetic_labels
        flows = synthetic_flows()
        table = compute_features(flows)
        table["label"] = synthetic_labels(flows).to_numpy()
        tables, files = [table[["network", *FEATURES, "label"]]], ["SYNTHETIC (sentinelai/streaming/synthetic.py)"]
    else:
        tables, files = load_tables(args.features, args.networks)
    data, info = sample(tables, args.sample or None)
    info["files"] = files
    args.out.mkdir(parents=True, exist_ok=True)

    numeric = data[FEATURES + ["label"]].astype(float)
    constant = [c for c in numeric.columns if numeric[c].nunique() <= 1]
    info["constant_in_sample"] = constant
    pearson = numeric.corr(method="pearson")
    spearman = numeric.corr(method="spearman")
    pearson.round(6).to_csv(args.out / "pearson.csv")
    spearman.round(6).to_csv(args.out / "spearman.csv")
    label = pd.DataFrame({"feature": FEATURES, "pearson_r": pearson.loc[FEATURES, "label"].to_numpy(),
                          "spearman_rho": spearman.loc[FEATURES, "label"].to_numpy()})
    label["abs_spearman_rank"] = label["spearman_rho"].abs().rank(ascending=False, method="min").astype(int)
    label = label.sort_values("abs_spearman_rank")
    label.round(6).to_csv(args.out / "label_correlation.csv", index=False)
    pairs = strong_pairs(pearson, spearman, args.strong)
    pairs.to_csv(args.out / "strong_pairs.csv", index=False)

    source = "SYNTHETIC data" if args.synthetic else f"{len(files)} feature file(s)"
    note = (f"{source}; {info['sample_size']:,} rows"
            + (f" sampled from {info['rows_read']:,} (seed {SEED})" if info["sampled"] else "")
            + f"; attack share {info['attack_share']:.1%}. Label = 1 for attack flows (offline analysis only).")
    heatmap(pearson, "Pearson correlation: 11 model features and the label", args.out / "pearson.png", note)
    heatmap(spearman, "Spearman rank correlation: 11 model features and the label", args.out / "spearman.png", note)

    importance = None
    if args.model:
        importance = rf_importance(args.model)
        importance.round(6).to_csv(args.out / "rf_importance.csv", index=False)
    (args.out / "sample_info.json").write_text(json.dumps(info, indent=2) + "\n")

    md = [f"# Feature correlation results ({'SYNTHETIC - not AIT' if args.synthetic else 'AIT feature files'})", "",
          "Generated by `scripts/feature_correlation.py`; do not edit by hand. Interpretation: "
          "`docs/evaluation/feature_correlation.md`.", "",
          f"- Source: {', '.join(Path(f).name if f.endswith('.csv.gz') else f for f in files)}",
          f"- Rows: {info['sample_size']:,}" + (f" sampled uniformly from {info['rows_read']:,} (seed {SEED})"
                                                 if info["sampled"] else " (all rows)"),
          f"- Rows per network in the sample: " + ", ".join(f"{k} {v:,}" for k, v in info["rows_per_network"].items()),
          f"- Attack share in the sample: {info['attack_share']:.1%}",
          f"- Constant in the sample (correlation undefined): {', '.join(constant) or 'none'}", "",
          f"## Strongly correlated feature pairs (|r| >= {args.strong})", "",
          to_markdown(pairs) if len(pairs) else "None.", "",
          "## Correlation with the label (point-biserial Pearson and Spearman)", "",
          to_markdown(label), ""]
    if importance is not None:
        md += ["## Random Forest impurity importance (model bundle)", "", to_markdown(importance), ""]
    md += ["## Pearson matrix", "", to_markdown(pearson.round(3).reset_index().rename(columns={"index": ""})), "",
           "## Spearman matrix", "", to_markdown(spearman.round(3).reset_index().rename(columns={"index": ""})), ""]
    (args.out / "results.md").write_text("\n".join(md))
    print(f"{info['sample_size']:,} rows ({'sampled' if info['sampled'] else 'all'}); "
          f"{len(pairs)} strong pair(s); results in {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
