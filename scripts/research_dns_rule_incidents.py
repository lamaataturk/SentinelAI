"""What would the DNS-only size rule (decision 3, V1) change downstream? In-memory what-if.

    python scripts/research_dns_rule_incidents.py

For each run in outputs/phase3/live_<network>/ it reads the stored Alert messages READ-ONLY, then
runs the Investigation Agent's unchanged correlation rules (investigate) twice, in memory:

  current  every stored alert
  V1       without the alerts whose ONLY reason is R-DNS-LARGE-QUERY on a flow that is not port 53
           (detector "rules", rule hits == [R-DNS-LARGE-QUERY], dst_port != 53). RF and hybrid
           alerts are kept as they are (their RF score is unchanged by the rule scope).

No database, message or published output is written. Labels are joined only to describe the
incidents afterwards (attack share per incident). The V1 decision itself was taken on the
non-test networks (phase4_decisions.md section 3); test networks are reported for information.

Writes outputs/phase4/dns_rule_incidents.json.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.investigation.correlation import CorrelationConfig, investigate  # noqa: E402
from sentinelai.investigation.live import alerts_frame  # noqa: E402
from sentinelai.platform.shared_memory import SharedMemory  # noqa: E402

NETWORKS = ["fox", "harrison", "wardbeck", "wheeler", "wilson", "santos"]


def size_rule_only_off_dns(a: dict) -> bool:
    return a["detector"] == "rules" and list(a.get("rule_hits") or []) == ["R-DNS-LARGE-QUERY"] and a.get("dst_port") != 53


def describe(alerts: list[dict], label_of: dict) -> dict:
    table = alerts_frame(alerts)
    a, _, _, inc = investigate(table, CorrelationConfig())
    a = a.assign(attack=a["alert_id"].map(label_of).fillna(0).astype(int))
    open_inc = inc[~inc["routine"]]
    share = a[a["incident_id"].isin(open_inc["incident_id"])].groupby("incident_id")["attack"].mean()
    in_inc = a["incident_id"].isin(open_inc["incident_id"])
    return {"alerts": int(len(a)), "incidents": int(len(open_inc)),
            "benign_only_incidents (<=10% attack)": int((share <= 0.1).sum()),
            "attack_majority_incidents (>=90%)": int((share >= 0.9).sum()),
            "mixed_incidents": int(((share > 0.1) & (share < 0.9)).sum()),
            "attack_alerts": int(a["attack"].sum()),
            "attack_alerts_in_an_incident": int(a.loc[in_inc, "attack"].sum()),
            "benign_alerts_in_an_incident": int((in_inc & (a["attack"] == 0)).sum())}


def main() -> int:
    out = {}
    for net in NETWORKS:
        alerts = SharedMemory(str(ROOT / "outputs" / "phase3" / f"live_{net}" / "sentinelai_live.db")).read("Alert")
        lab = pd.read_csv(ROOT / "data" / "processed" / f"features_{net}.csv.gz", usecols=["flow_id", "label"])
        flow_label = dict(zip(lab["flow_id"].astype(str), lab["label"]))
        label_of = {x["message_id"]: int(flow_label[x["evidence_refs"][0][5:]]) for x in alerts}
        v1 = [x for x in alerts if not size_rule_only_off_dns(x)]
        out[net] = {"current": describe(alerts, label_of), "V1_dns_only_size_rule": describe(v1, label_of),
                    "alerts_removed": len(alerts) - len(v1),
                    "attack_alerts_removed": int(sum(label_of[x["message_id"]] for x in alerts if size_rule_only_off_dns(x)))}
        print(net, json.dumps(out[net]), flush=True)
    (ROOT / "outputs" / "phase4").mkdir(parents=True, exist_ok=True)
    (ROOT / "outputs" / "phase4" / "dns_rule_incidents.json").write_text(json.dumps(out, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
