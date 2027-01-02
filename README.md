# SentinelAI

**Multi-Agent Network Security Monitoring and Incident Response**

SentinelAI is an intelligent cybersecurity platform that combines machine learning, rule-based detection and autonomous agent workflows to monitor network traffic, investigate threats, automatically contain eligible threats and generate evidence-based incident reports, while keeping human operators in control.

Developed for **Designing Intelligent Agents (SWE412)**.

[Quick Start](#quick-start) · [Download Models](https://github.com/lamaataturk/SentinelAI/releases/latest) · [Architecture](#architecture) · [Evaluation](#evaluation)

## Features

- Hybrid OR intrusion detection combining Random Forest predictions and security rules.
- Multi-agent incident investigation, correlation and risk assessment.
- Isolation Forest-based anomaly analysis for investigation.
- Real-time packet capture and monitoring.
- MITRE ATT&CK and Cyber Kill Chain mappings.
- Autonomous, evidence-driven containment with real Windows firewall blocking in authorized live sessions and human override.
- Interactive dashboard, account authentication and evidence-based PDF reports.
- AI-assisted incident evidence retrieval.

## Architecture

```mermaid
flowchart LR
    A[Network Flows] --> B[Detection]
    B --> C[Investigation]
    C --> D[Response]
    D --> E[Reporting]
    B <--> M[(Shared Memory)]
    C <--> M
    D <--> M
    E <--> M
    M --> F[API & Dashboard]
```

The diagram shows the logical workflow. The four agents coordinate through shared memory, structured messages and an orchestrator or event dispatcher. The data pipeline extracts network-flow features, while the platform manages persistence, authentication and visualization.

| Agent | Responsibility |
| --- | --- |
| Detection | Classifies network flows and generates alerts |
| Investigation | Correlates alerts and builds incident evidence |
| Response | Assesses severity and automatically applies eligible containment actions, with human oversight |
| Reporting | Produces traceable incident reports |

## Autonomous Response and Human Oversight

SentinelAI automatically applies policy-based containment when the evidence and configured response level permit it. In live firewall mode, eligible corroborated threats can be blocked on the capture laptop without requiring prior analyst approval. Operators define the authorized scope and response level, review the evidence, and can undo containment actions from the Response Center. Selected sensitive actions, such as weaker-evidence block proposals and critical-asset isolation, are held for confirmation.

## Operating Modes

| Mode | Description |
| --- | --- |
| Demo | Interactive demonstration using synthetic scenarios |
| FOX Replay | Agent analysis of recorded AIT network traffic |
| Live Monitor | Real-time capture, detection and automatic containment within an authorized scope |

## Quick Start

### Prerequisites

- [Python 3.13](https://www.python.org/downloads/)
- [Git](https://git-scm.com/download/win)
- [Npcap](https://npcap.com/#download) (Windows live capture only)

### 1. Install

Open PowerShell and run:

```powershell
git clone https://github.com/lamaataturk/SentinelAI.git
cd SentinelAI
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt -r requirements-capture.txt "scikit-learn==1.9.1"
```

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` and retry.

### 2. Download the pretrained models

Download the two model files from the [latest GitHub Release](https://github.com/lamaataturk/SentinelAI/releases/latest) and place them in the following directories:

```text
outputs/
├── malak_random_forest.joblib
└── investigation_iforest/
    └── investigation_iforest.joblib
```

Create the directories if necessary:

```powershell
New-Item -ItemType Directory -Force outputs, outputs\investigation_iforest
```

The Random Forest is used for trained-model detection; the Isolation Forest provides supplementary investigation anomaly evidence. The pretrained models allow live monitoring without downloading the training dataset or retraining.

### 3. Run SentinelAI

```powershell
.\Start-SentinelAI.bat
```

Follow the sign-in link displayed in the terminal to create your first account and access the dashboard at **http://127.0.0.1:8501**. For live monitoring, follow the capture helper's prompts, select the authorized device and choose the permitted response level in Live Monitor.

To explore Demo mode without capture or model downloads:

```powershell
python scripts/run_platform.py --init-demo --mode demo --open
```

Keep the terminal open while using the application. Stop monitoring before closing the launcher with `Ctrl+C`.

## FOX Replay

Download `fox_netflows.zip` and `label_info.txt` from the [AIT Netflow Data Set](https://doi.org/10.5281/zenodo.13168643) into `data/raw/ait/downloads/`. With the Random Forest model installed, prepare the replay once:

```powershell
python scripts/build_features.py --data-dir data/raw/ait/downloads --networks fox
python scripts/run_live_pipeline.py --features data/processed/features_fox.csv.gz --model outputs/malak_random_forest.joblib --out outputs/final_live/fox
```

Close the main launcher if it is running, then open the recorded analysis:

```powershell
python scripts/init_demo.py
.\Open-FOX-Replay.bat
```

The generated database can be reused on subsequent launches.

## Evaluation

Detection performance was evaluated on **2,345,550 held-out flows** from five AIT network environments, using separate training and validation networks.

| Deployed Detection Policy | Precision | Recall | F1 Score | Accuracy |
| --- | ---: | ---: | ---: | ---: |
| Hybrid OR | 69.82% | 92.27% | 79.49% | 92.57% |

The default Hybrid OR policy combines model predictions and applicable rules, prioritizing detection coverage. These results refer to the offline held-out dataset evaluation.

See the [evaluation results](docs/evaluation/held_out/evaluation/confusion_per_network.csv) and [experiment manifest](docs/evaluation/held_out/evaluation/manifest.json) for the supporting metrics and dataset split.

## Technology Stack

| Layer | Technologies |
| --- | --- |
| Machine Learning & Data | scikit-learn, pandas, NumPy, joblib |
| Network Monitoring | Scapy, Npcap |
| API & Dashboard | FastAPI, Uvicorn, Streamlit |
| Storage & Security | SQLite, Argon2 |
| Reporting & Testing | ReportLab, pytest |

## Repository Structure

```text
SentinelAI/
├── configs/       Model and agent configuration
├── docs/          Architecture, contracts and evaluation
├── fixtures/      Demonstration data
├── scripts/      Training, evaluation and launch scripts
├── sentinelai/   Agents, data pipeline, platform and dashboard
└── tests/         Automated tests
```

## Testing

Run the automated tests:

```powershell
python -m pytest -q
```

## Team

| Team Member | Responsibility |
| --- | --- |
| Lama Hassan | Detection |
| Malak Elaidi | Reporting |
| Reem Abubakr | Investigation |
| Omar Akram | Response and security frameworks |
| Habiba Hashem | Data pipeline |

## Documentation

- [System architecture](docs/architecture.md)
- [Agent and evidence contracts](docs/contracts/)
- [Evaluation artifacts](docs/evaluation/held_out/evaluation/)
- [AIT Netflow Data Set](https://doi.org/10.5281/zenodo.13168643)

SentinelAI is intended for academic research and authorized defensive cybersecurity use. Live capture and containment must only be performed within an authorized network environment.
