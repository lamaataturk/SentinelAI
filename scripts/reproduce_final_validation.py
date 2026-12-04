"""Reproduce the final six-network validation in one command, into an isolated folder.

    python scripts/reproduce_final_validation.py                       # everything, into outputs/repro
    python scripts/reproduce_final_validation.py --out outputs/repro2 --networks fox
    python scripts/reproduce_final_validation.py --skip-training      # reuse outputs/detection_run and
                                                                       # outputs/research/baselines

Order (each step reads only the outputs of the steps before it):
  1. Detection pipeline: train on russellmitchell + shaw, tune on santos, test once
     (scripts/run_malak_pipeline.py -> outputs/detection_run)
  2. Behaviour baselines, fitted without labels (scripts/research_robust_baselines.py ->
     outputs/research/baselines; build_live_findings.py reads them from there)
  3. Per network: the four agents (run_live_pipeline.py), behavioural findings from the stored
     alerts (build_live_findings.py), the 20 integrity checks (verify_four_agent_integration.py)
  4. Investigation Agent evaluation and alert-finding link accuracy on the new runs

Prerequisite: data/processed/features_<network>.csv.gz for all eight networks
(scripts/build_features.py). Uses the interpreter that runs this script, and paths relative to the
repository, so it works the same on Windows and Linux. Never writes into an existing run folder:
choose a new --out. Published runs (outputs/final_live, outputs/phase3) are never touched.

Determinism: alert IDs are hashes of flow IDs and incident IDs hashes of their first alert, so
those are identical between runs. Message timestamps and report-request IDs are new each run, so
database files are not byte-identical between runs (each run's own checksum is verified unchanged
by step 3). Random Forest training on another platform or library version may differ slightly
(Phase 3's runs: 612,164 test alerts; this machine: 612,459, equal to the published M-6 table).
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALL = ["fox", "harrison", "wardbeck", "wheeler", "wilson", "santos"]
PROTECTED = [ROOT / "outputs" / "final_live", ROOT / "outputs" / "phase3"]


def run(step: str, args: list[str], log: Path) -> None:
    t = time.perf_counter()
    with open(log, "w", encoding="utf-8") as fh:
        code = subprocess.call([sys.executable, "-u", *args], cwd=ROOT, stdout=fh, stderr=subprocess.STDOUT)
    print(f"{'OK  ' if code == 0 else 'FAIL'} {step} ({time.perf_counter() - t:.0f} s, log {log.relative_to(ROOT)})",
          flush=True)
    if code != 0:
        raise SystemExit(f"{step} failed with exit code {code}; see {log}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=ROOT / "outputs" / "repro")
    ap.add_argument("--networks", nargs="+", default=ALL, choices=ALL)
    ap.add_argument("--skip-training", action="store_true",
                    help="reuse outputs/detection_run and outputs/research/baselines")
    a = ap.parse_args(argv)
    out = a.out.resolve()
    if any(out == p or p in out.parents for p in PROTECTED):
        raise SystemExit(f"refusing to write into a published run folder: {out}")
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"{out} is not empty; choose a new --out")
    missing = [n for n in ALL + ["russellmitchell", "shaw"]
               if not (ROOT / "data" / "processed" / f"features_{n}.csv.gz").exists()]
    if missing:
        raise SystemExit(f"feature files missing for {missing}: run scripts/build_features.py first")
    logs = out / "logs"
    logs.mkdir(parents=True)
    model = ROOT / "outputs" / "detection_run" / "malak_random_forest.joblib"
    if not a.skip_training:
        run("detection pipeline", ["scripts/run_malak_pipeline.py", "--data", "data/processed",
                                   "--train-networks", "russellmitchell,shaw", "--validation-networks", "santos",
                                   "--test-networks", "fox,harrison,wardbeck,wheeler,wilson",
                                   "--output", "outputs/detection_run"], logs / "detection.log")
        run("behaviour baselines", ["scripts/research_robust_baselines.py"], logs / "baselines.log")
    elif not model.exists():
        raise SystemExit(f"--skip-training needs {model}")
    for net in a.networks:
        run_dir = out / f"live_{net}"
        feats = f"data/processed/features_{net}.csv.gz"
        run(f"{net}: four agents", ["scripts/run_live_pipeline.py", "--features", feats, "--model", str(model),
                                    "--out", str(run_dir)], logs / f"live_{net}.log")
        run(f"{net}: findings", ["scripts/build_live_findings.py", "--db", str(run_dir / "sentinelai_live.db"),
                                 "--features", feats], logs / f"findings_{net}.log")
        run(f"{net}: integrity checks", ["scripts/verify_four_agent_integration.py", "--run", str(run_dir),
                                         "--features", feats], logs / f"verify_{net}.log")
    run("investigation agent evaluation", ["scripts/evaluate_investigation_agent.py", "--runs", str(out),
                                           "--networks", *a.networks, "--out", str(out / "investigation_agent")],
        logs / "investigation_agent.log")
    run("alert-finding link accuracy", ["scripts/evaluate_evidence_links.py", "--runs", str(out),
                                        "--networks", *a.networks, "--out", str(out / "links")], logs / "links.log")
    print(f"done: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
