"""Figures for the presentation, drawn from measured results only.

    python scripts/evaluate_fusion.py --save-bundle outputs/malak_random_forest.joblib
    python scripts/evaluate_anomaly_curves.py
    python scripts/plot_evaluation_figures.py --out docs/figures/evaluation

    class_distribution.png     normal / attack share of every network, and the rows left out
    train_vs_test.png          Random Forest confusion matrices: training, validation, test
    roc_detection.png          ROC and precision-recall of the Random Forest, with the alert policies
    roc_anomaly.png            the same for the investigation's label-free window model
    fusion_comparison.png      F1 of every way to combine RF and rules, per held-out network
    timeline_<network>.png     flows, alerts and labelled attacks per hour

Needs matplotlib (python -m pip install matplotlib). Reads data/processed, outputs/fusion and the RF bundle.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.data.split import NETWORK_SPLIT, split_of  # noqa: E402

BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, INK_2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
plt.rcParams.update({
    "figure.facecolor": "white", "axes.facecolor": "white", "font.size": 11, "text.color": INK,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK_2, "xtick.color": INK_2, "ytick.color": INK_2,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
    "axes.titlesize": 12, "axes.titlelocation": "left", "lines.linewidth": 2})


def finish(fig, path: Path, title: str, note: str) -> None:
    """Title on top, source note below, one consistent margin."""
    fig.suptitle(title, x=0.01, ha="left", fontsize=14, fontweight="bold", color=INK)
    fig.text(0.01, 0.012, note, fontsize=9, color=INK_2, ha="left", va="bottom")
    lines = note.count("\n") + 1
    fig.tight_layout(rect=(0, 0.03 + 0.035 * lines, 1, 0.97))
    fig.savefig(path, dpi=200)
    plt.close(fig)
    print(f"written: {path}")


def class_distribution(data: Path, out: Path) -> None:
    rows = [json.loads((data / f"features_{n}.summary.json").read_text(encoding="utf-8"))
            for part in NETWORK_SPLIT.values() for n in part]
    fig, ax = plt.subplots(figsize=(11, 5.6))
    names, y = [], np.arange(len(rows))[::-1]
    for r, pos in zip(rows, y):
        total = r["normal"] + r["suspicious"]
        normal = 100 * r["normal"] / total
        ax.barh(pos, normal, color=BLUE, height=0.62, edgecolor="white", linewidth=2)
        ax.barh(pos, 100 - normal, left=normal, color=ORANGE, height=0.62, edgecolor="white", linewidth=2)
        ax.text(1.5, pos, f"{normal:.1f}%  ({r['normal']:,})", va="center", color="white", fontsize=10)
        ax.text(101, pos, f"{100 - normal:.1f}%  ({r['suspicious']:,})", va="center", color=INK, fontsize=10)
        names.append(f"{r['network']}  ·  {split_of(r['network'])}")
    ax.set_yticks(y, names)
    ax.set_xlim(0, 120)
    ax.set_xticks(range(0, 101, 20), [f"{v}%" for v in range(0, 101, 20)])
    ax.grid(axis="y", visible=False)
    ax.spines["left"].set_visible(False)
    ax.tick_params(axis="y", length=0, labelcolor=INK)
    ax.set_xlabel("share of the network's labelled flows")
    ax.legend([plt.Rectangle((0, 0), 1, 1, color=c) for c in (BLUE, ORANGE)], ["Normal (0)", "Attack (1)"],
              loc="lower left", bbox_to_anchor=(0, 1.0), ncols=2)
    normal, attack = sum(r["normal"] for r in rows), sum(r["suspicious"] for r in rows)
    unmapped, bad = sum(r["unmapped_left_out"] for r in rows), sum(r["invalid_time_left_out"] for r in rows)
    everything = normal + attack + unmapped + bad
    finish(fig, out / "class_distribution.png", "Normal and attack flows in each AIT network",
           f"All networks: {normal:,} normal ({100 * normal / (normal + attack):.1f}%) and {attack:,} attack flows. "
           f"Left out: {unmapped:,} flows without a label and {bad} with invalid times "
           f"({100 * (unmapped + bad) / everything:.3f}% of {everything:,}).")


def train_vs_test(results: Path, out: Path) -> None:
    df = pd.read_csv(results / "train_validation_test.csv")
    counts = ["tn", "fp", "fn", "tp"]
    deployed = df[df["model"] == "deployed"]
    parts = [("Training: 3 networks, seen", deployed[deployed["split"] == "training (seen)"][counts].sum()),
             ("Validation: santos, unseen*", df[df["split"] == "validation (unseen)"][counts].sum()),
             ("Test: 5 networks, unseen", deployed[deployed["network"] == "ALL TEST"][counts].sum())]
    cmap = LinearSegmentedColormap.from_list("blue", ["#ffffff", "#84b9f3", "#0e3d7e"])
    fig, axes = plt.subplots(1, 3, figsize=(13, 5))
    for ax, (title, c) in zip(axes, parts):
        m = np.array([[c.tn, c.fp], [c.fn, c.tp]], dtype=float)
        share = m / m.sum(axis=1, keepdims=True)
        ax.imshow(share, cmap=cmap, vmin=0, vmax=1)
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{int(m[i, j]):,}\n{share[i, j]:.2%}", ha="center", va="center", fontsize=12,
                        color="white" if share[i, j] > 0.55 else INK)
        p, r = c.tp / (c.tp + c.fp), c.tp / (c.tp + c.fn)
        ax.set_title(f"{title}\nprecision {p:.4f}   recall {r:.4f}   F1 {2 * p * r / (p + r):.4f}", fontsize=11)
        ax.set_xticks([0, 1], ["Normal", "Attack"])
        ax.set_yticks([0, 1], ["Normal", "Attack"])
        ax.set_xlabel("model says")
        ax.set_ylabel("label")
        ax.grid(visible=False)
        ax.spines[:].set_visible(False)
        ax.tick_params(length=0)
    finish(fig, out / "train_vs_test.png", "Random Forest: training results against unseen networks",
           "Threshold 0.40. Percentages are per row (share of the flows with that label).\n"
           "* Validation uses the forest fitted without santos; training and test use the deployed forest, fitted on "
           "russellmitchell, shaw and santos.")


def _pair(axes, roc, pr, auc, scope, series) -> None:
    for name, color in series:
        r, p = (t[(t["model"] == name) & (t["scope"] == scope)] for t in (roc, pr))
        a = auc[(auc["model"] == name) & (auc["scope"] == scope)].iloc[0]
        axes[0].plot(r["fpr"], r["tpr"], color=color, label=f"{name}, area {a['roc_auc']:.3f}")
        axes[1].plot(p["recall"], p["precision"], color=color, label=f"{name}, average precision {a['pr_auc']:.3f}")
    axes[0].plot([0, 1], [0, 1], color=AXIS, linewidth=1, linestyle="--")
    axes[0].text(0.62, 0.55, "random guessing", color=INK_2, fontsize=9, rotation=38, ha="center", va="center")
    for ax, title, x, y in ((axes[0], "ROC curve", "false-positive rate", "recall (true-positive rate)"),
                            (axes[1], "Precision-recall curve", "recall", "precision")):
        ax.set(title=title, xlabel=x, ylabel=y, xlim=(-0.01, 1.01), ylim=(-0.01, 1.03))


def roc_detection(results: Path, out: Path) -> None:
    roc, pr, auc = (pd.read_csv(results / f) for f in ("roc_points.csv", "pr_points.csv", "auc.csv"))
    fig, axes = plt.subplots(1, 2, figsize=(13, 6))
    _pair(axes, roc, pr, auc, "ALL TEST", [("Random Forest", BLUE)])
    test = pd.read_csv(results / "test_results.csv")
    test = test[test["network"] == "ALL TEST"].set_index("method")
    marks = (("RF only (deployed, 0.40)", "RF at 0.40", "o", (8, -16), (-10, 12)),
             ("Rules only", "Rules only", "s", (10, -1), (-30, -20)),
             ("OR (deployed, 0.40)", "RF OR rules", "D", (10, 6), (-42, 11)),
             ("AND (0.40)", "RF AND rules", "^", (9, -13), (-40, 12)))
    for method, label, marker, roc_at, pr_at in marks:
        m = test.loc[method]
        for ax, point, offset in ((axes[0], (m["false_positive_rate"], m["recall"]), roc_at),
                                  (axes[1], (m["recall"], m["precision"]), pr_at)):
            ax.plot(*point, marker=marker, color=INK, markersize=9, markeredgecolor="white", markeredgewidth=1.5)
            ax.annotate(label, point, xytext=offset, textcoords="offset points", fontsize=10, color=INK)
    axes[0].legend(loc="lower right")
    axes[1].legend(loc="lower left")
    flows = int(auc[(auc["scope"] == "ALL TEST")].iloc[0]["flows"])
    finish(fig, out / "roc_detection.png", "Detection on the five test networks",
           f"{flows:,} flows from networks the forest was not trained on. Black marks are fixed alert policies.")


def roc_anomaly(results: Path, out: Path) -> None:
    roc, pr, auc = (pd.read_csv(results / f"anomaly_{f}.csv") for f in ("roc_points", "pr_points", "auc"))
    fig, axes = plt.subplots(1, 2, figsize=(13, 6))
    _pair(axes, roc, pr, auc, "ALL TEST", [("Local Outlier Factor", BLUE), ("Isolation Forest", ORANGE)])
    a = auc[(auc["model"] == "Local Outlier Factor") & (auc["scope"] == "ALL TEST")].iloc[0]
    for ax, point in ((axes[0], (a["fpr"], a["recall"])), (axes[1], (a["recall"], a["precision"]))):
        ax.plot(*point, marker="o", color=INK, markersize=9, markeredgecolor="white", markeredgewidth=1.5)
        ax.annotate("threshold in use", point, xytext=(10, 2), textcoords="offset points", fontsize=10)
    axes[0].legend(loc="lower right")
    axes[1].legend(loc="upper right")
    finish(fig, out / "roc_anomaly.png", "Investigation: label-free anomaly model on the test networks",
           f"{int(a['windows']):,} host windows of 15 minutes (no overlap), {int(a['attack_windows']):,} of them with at "
           "least one attack flow. Fitted without labels; labels only evaluate it.")


def fusion_comparison(results: Path, out: Path) -> None:
    df = pd.read_csv(results / "selection.csv").set_index("method")
    order = ["OR (deployed, 0.40)", "RF only (deployed, 0.40)", "RF only", "OR", "Rules only", "AND", "Weighted soft vote", "Weighted majority vote", "Stacking"]
    names = ["RF OR rules, RF at 0.40 (in use)", "RF only at 0.40", "RF only, tuned", "RF OR rules, tuned", "Rules only", "RF AND rules", "Weighted soft vote",
             "Weighted majority vote", "Stacking (logistic regression)"]
    df = df.loc[order]
    y = np.arange(len(df))[::-1]
    fig, ax = plt.subplots(figsize=(12, 6.6))
    nets = (("russellmitchell", BLUE, "o"), ("shaw", ORANGE, "s"), ("santos", AQUA, "D"))
    for pos, (_, r) in zip(y, df.iterrows()):
        values = [r[n] for n, _, _ in nets]
        ax.plot([min(values), max(values)], [pos, pos], color=AXIS, linewidth=2, zorder=1)
        ax.plot([r["mean_f1"]] * 2, [pos - 0.24, pos + 0.24], color=INK, linewidth=3, zorder=2)
        ax.text(1.02, pos, f"{r['mean_f1']:.3f}", va="center", fontsize=11, fontweight="bold")
    for n, color, marker in nets:
        ax.scatter(df[n], y, color=color, marker=marker, s=75, edgecolor="white", linewidth=1.5, zorder=3, label=f"{n} held out")
    ax.plot([], [], color=INK, linewidth=3, label="mean")
    ax.text(1.02, len(df) - 0.45, "mean F1", fontsize=10, color=INK_2)
    ax.set_yticks(y, names)
    ax.tick_params(axis="y", length=0, labelcolor=INK)
    ax.grid(axis="y", visible=False)
    ax.set(xlim=(0, 1), xlabel="F1 on the network that was held out")
    ax.legend(loc="lower left", bbox_to_anchor=(0, 1.0), ncols=4, handletextpad=0.4)
    finish(fig, out / "fusion_comparison.png", "Ways to combine the Random Forest and the rules",
           "Everything is tuned on two networks and scored on the third, except the fixed RF threshold of 0.40 (originally chosen on santos).\n"
           "The test networks play no part in this comparison.")


def timeline(data: Path, model_path: Path, network: str, out: Path) -> None:
    from sentinelai.detection.agent import load_model_bundle
    from sentinelai.detection.rules import rules_predict

    df = pd.read_csv(data / f"features_{network}.csv.gz")
    bundle = load_model_bundle(model_path)
    model = bundle["model"]
    p = model.predict_proba(df[bundle["feature_columns"]].astype(float))[:, list(model.classes_).index(1)]
    hour = pd.to_datetime(df["start_time"], utc=True, format="ISO8601").dt.floor("h")
    t = pd.DataFrame({"flows": 1, "rf": p >= bundle["threshold"], "rules": rules_predict(df, bundle.get("rule_thresholds")),
                      "attack": df["label"]}).astype(int).groupby(hour).sum()
    t = t.reindex(pd.date_range(t.index.min(), t.index.max(), freq="h"), fill_value=0)
    fig, axes = plt.subplots(3, 1, figsize=(13, 8.5), sharex=True)
    axes[0].plot(t.index, t["flows"], color=BLUE)
    axes[0].set_title("All flows per hour")
    axes[1].plot(t.index, t["rf"], color=BLUE, label="Random Forest")
    axes[1].plot(t.index, t["rules"], color=ORANGE, label="Rules")
    axes[1].set_title("Flagged flows per hour")
    axes[1].legend(loc="upper left", ncols=2)
    axes[2].plot(t.index, t["attack"], color=AQUA)
    axes[2].set_title("Flows labelled as attack per hour (evaluation only, the agents never see this)")
    for ax in axes:
        ax.set_yscale("symlog", linthresh=10)
        ax.set_ylim(0, 200_000)
        ax.set_yticks([0, 10, 100, 1000, 10_000, 100_000], ["0", "10", "100", "1,000", "10,000", "100,000"])
        ax.set_ylabel("flows")
    axes[2].xaxis.set_major_locator(mdates.DayLocator())
    axes[2].xaxis.set_major_formatter(mdates.DateFormatter("%d %b"))
    axes[2].set_xlabel("time (UTC)")
    finish(fig, out / f"timeline_{network}.png", f"Traffic, alerts and attacks over time: {network}",
           "Logarithmic scale above 10, because a scan sends thousands of flows in one hour.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed")
    ap.add_argument("--results", type=Path, default=ROOT / "outputs" / "fusion")
    ap.add_argument("--model", type=Path, default=ROOT / "outputs" / "malak_random_forest.joblib",
                    help="a bundle you trained yourself (joblib files can run code when loaded)")
    ap.add_argument("--network", default="fox", help="network shown in the timeline")
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "figures" / "evaluation")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    class_distribution(args.data, args.out)
    train_vs_test(args.results, args.out)
    roc_detection(args.results, args.out)
    roc_anomaly(args.results, args.out)
    fusion_comparison(args.results, args.out)
    timeline(args.data, args.model, args.network, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
