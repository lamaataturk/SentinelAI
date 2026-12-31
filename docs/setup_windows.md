# SentinelAI on Windows: setup and run (PowerShell)

**Owner:** Lama (platform) · **Written:** 17 Dec 2026, for branch `habiba/realtime-containment`

Step by step from an empty folder to the dashboard, in **PowerShell**. How to use the pages: [`user_guide.md`](user_guide.md). How it is built: [`architecture.md`](architecture.md).

Everything runs on your own computer. The API and the dashboard listen on `127.0.0.1` only, an administrator login protects them (`python scripts/create_admin.py` creates it), and nothing is sent to a real network: containment acts on simulated tables in a local SQLite file.

## 1. What you need

| Need | Check in PowerShell | Notes |
|---|---|---|
| Python 3.10 or newer | `py --version` | `scripts/check_platform_env.py` refuses older versions. Our check ran on 3.13. During the Python install, tick "Add python.exe to PATH" |
| Git | `git --version` | |
| A browser | | for http://127.0.0.1:8501 |
| AIT data and the trained model | only for real networks (fox, …) | **not** needed for the synthetic run (section 4). `data/` and `outputs/` are git-ignored, so they are never in the repository; ask Habiba (data) and Malak (model) for them |

## 2. Get the code and install

```powershell
git clone https://github.com/lamaataturk/SentinelAI.git
cd SentinelAI
git checkout habiba/realtime-containment

py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

After activation the prompt starts with `(.venv)`. Activate again in **every new PowerShell window** (`.\.venv\Scripts\Activate.ps1`) before running any command below. `.venv/` is git-ignored.

If `Activate.ps1` is blocked ("running scripts is disabled on this system"), allow scripts for this window only and activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

`requirements-rag.txt` is optional (the "Ask SentinelAI" assistant); the dashboard works without it.

## 3. Check the environment

```powershell
python scripts/check_platform_env.py
```

It prints the Python version, every required package with its version, whether the SentinelAI modules import, and whether `.streamlit/config.toml` exists. The last line must be **`READY`** (exit code 0). `NOT READY: n problem(s)` names what is missing; usually `pip install -r requirements.txt` was run outside the virtual environment. The full output of our run is in [`platform_evidence/synthetic_run_2026-12-17.md`](platform_evidence/synthetic_run_2026-12-17.md).

## 4. Run the live mode on synthetic data (no data or model needed)

Two PowerShell windows, both in the `SentinelAI` folder with `.venv` active.

**Window 1:** replay 6 hours of **synthetic** flows at 600× speed. The script trains a small model on the synthetic flows itself.

```powershell
python scripts/run_live.py --synthetic --speed 600
```

On our 2-core test machine this took 36 s of wall time and ended with "contract/reference errors: 0; dispatcher errors: 0". Output goes to `outputs\live_stream\synth\`: `sentinelai_live.db` (shared memory), `reports\`, `live_summary.json`, `latency_results.md`, `synthetic_model.joblib`.

**Window 2:** start the API and the dashboard on that run.

```powershell
python scripts/run_platform.py --network synth --runs outputs/live_stream
```

Wait for:

```
SentinelAI (live mode, network synth)
  API:       http://127.0.0.1:8000  (docs: /docs)
  Dashboard: http://127.0.0.1:8501
Press Ctrl+C to stop both.
```

Open http://127.0.0.1:8501 in your browser. API documentation is at http://127.0.0.1:8000/docs. **Stop both** with `Ctrl+C` in window 2.

To watch a replay **while it runs**, use a slower speed and a new folder (see "run_live refuses an existing output folder" below), then start window 2 a few seconds later:

```powershell
python scripts/run_live.py --synthetic --speed 60 --out outputs/live_stream/synth-watch     # window 1, about 6 minutes
python scripts/run_platform.py --network synth-watch --runs outputs/live_stream           # window 2
```

## 5. Run on a real AIT network (needs data and model)

The files must be in these places (relative to the `SentinelAI` folder):

| File | Used by | Made by |
|---|---|---|
| `data\raw\ait\downloads\fox_netflows.zip` (preferred: exact start times) **or** `data\processed\features_fox.csv.gz` | `run_live.py` | AIT download / `scripts/build_features.py` (Habiba) |
| `outputs\malak_random_forest.joblib` | `run_live.py --model` (default path) | `scripts/run_malak_pipeline.py` (Malak) |

Only load a model file you or your team trained: a `.joblib` file can run code when it is loaded.

```powershell
python scripts/run_live.py --network fox --speed 60 --start 2022-01-17T23:55:00Z --end 2022-01-19T00:00:00Z
python scripts/run_platform.py --network fox --runs outputs/live_stream
```

The first command is the fox attack-day run of `docs/evaluation/live_latency.md` (about 24 hours of capture; that run took 1,444 s of wall time at x60 on a 2-core VM, per `live_latency.md`). Options: `--no-adaptive` (fixed thresholds), `--no-containment` (advice only), `--asset-inventory inventory.json` (critical assets).

The fixture demo (no live pages data) still works as before:

```powershell
python scripts/init_demo.py
python scripts/run_platform.py
```

## 6. Run the tests (optional)

```powershell
python -m pytest
```

Only the platform and live-mode test files:

```powershell
python -m pytest -q tests/test_shared_memory.py tests/test_audit_chain.py tests/test_live_api.py tests/test_live_dashboard.py tests/test_containment.py tests/test_timing.py tests/test_streaming.py tests/test_adaptive_rules.py tests/test_review_escalation.py
```

On 17 Dec 2026 (Linux, Python 3.13) this second command gave `86 passed, 1 warning in 56.74s`; the warning is a deprecation notice from Starlette's test client about `httpx`, not a SentinelAI problem. The full suite was not run for this guide.

## 7. Troubleshooting

### Port 8000 or 8501 is already in use

`run_platform.py` checks both ports before it starts and stops with:

```
Port 8000 is already in use (is SentinelAI already running?). Stop it first, or pick other ports with --api-port / --dashboard-port.
```

Usually an earlier copy is still running (another PowerShell window, or a window closed without `Ctrl+C`). Find out what holds the port and stop it, if it is yours:

```powershell
Get-NetTCPConnection -LocalPort 8000, 8501 -State Listen | Select-Object LocalPort, OwningProcess
Get-Process -Id <OwningProcess>          # check it is python / streamlit before stopping it
Stop-Process -Id <OwningProcess>
```

Or keep the old copy and use other ports:

```powershell
python scripts/run_platform.py --network synth --runs outputs/live_stream --api-port 8001 --dashboard-port 8502
```

Then open http://127.0.0.1:8502.

### Missing data or model

The messages below were reproduced on 17 Dec 2026; paths in them are shortened (on your computer they are full Windows paths).

* **No flow data** (`run_live.py --network fox` without the files of section 5):

  ```
  FileNotFoundError: no flow records for fox: looked for ...\data\raw\ait\downloads\fox_netflows.zip and ...\data\processed\features_fox.csv.gz
  ```

  Put one of the two files there, or use `--synthetic`. `data\` is git-ignored, so a fresh clone never has it.
* **No model** (data present, model missing). `run_live.py` stops with `no model bundle at ...\outputs\malak_random_forest.joblib (train one with scripts/run_malak_pipeline.py)` (message text from the script). Copy the trained bundle to that path, or pass `--model <path>`. `--synthetic` does not need it.
* **No run to show** (`run_platform.py --network fox --runs outputs/live_stream` before a replay of fox):

  ```
  No agent output for 'fox' at outputs\live_stream\fox\sentinelai_live.db. Create it with:
    python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model outputs/malak_random_forest.joblib --out outputs\live_stream\fox
  ```

  For the `outputs/live_stream` folder the run comes from `scripts/run_live.py --network fox` (section 5); the suggested `run_live_pipeline.py` is the batch pipeline, whose runs live in `outputs/final_live` (the default `--runs`). The name after `--network` must match the folder name under `--runs` (for example `synth`, `synth-watch`).
* **Dashboard pages say "No flow file configured: flow: references are not checked."** Normal for the synthetic run (there is no feature file for it). For a real network `run_platform.py` uses `data\processed\features_<network>.csv.gz` when it exists.

### run_live refuses an existing output folder

```
...\outputs\live_stream\synth\sentinelai_live.db already exists; choose a new --out or --db so runs do not mix
```

This is on purpose: two runs in one database would mix their messages, timings and thresholds. Either write the new run to a new folder:

```powershell
python scripts/run_live.py --synthetic --speed 600 --out outputs/live_stream/synth-2
python scripts/run_platform.py --network synth-2 --runs outputs/live_stream
```

or keep the old run under another name (stop `run_platform.py` first, Windows does not rename a folder that is in use):

```powershell
Rename-Item outputs\live_stream\synth synth-old
python scripts/run_live.py --synthetic --speed 600
```

Deleting the old folder (`Remove-Item -Recurse outputs\live_stream\synth`) also works but loses that run, including any undo, reset or feedback you recorded on the dashboard.

### check_platform_env.py does not print READY

| What it prints | Fix |
|---|---|
| `!! Python 3.10 or newer is needed` | install a newer Python, recreate `.venv` with it (`py -3.12 -m venv .venv`) |
| `MISSING  <package>` | `.venv` not active, or requirements not installed in it: activate, then `pip install -r requirements.txt` |
| `ERROR    sentinelai.<module>: ...` | run the command from the `SentinelAI` folder (the one with `scripts\` and `sentinelai\`); check `git status` for local changes to `.py` files |
| `Dashboard config: MISSING` | `.streamlit\config.toml` is missing: `git checkout -- .streamlit/config.toml` |

### Other problems

* **Dashboard says "API offline" / "Backend not reachable".** The sidebar badge comes from `GET /api/health`. The API is not running or stopped: look at window 2. If you start the two servers separately (`python -m sentinelai.platform.api` and `python -m streamlit run sentinelai/dashboard/app.py`), start the API first.
* **Pressing Enter in the analyst box of the Adaptive Rules reset form submits the form** (it happened while taking the screenshots: two resets instead of one). Type the name, then click the button once.
* **A proxy or VPN blocks `pip install`.** Ask for the proxy address and use `pip install --proxy http://<proxy>:<port> -r requirements.txt`.
