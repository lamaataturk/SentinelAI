"""AIT-ADS raw alerts (Zenodo 8263181, CC BY 4.0) -> one compact parquet per network. No labels are read.

    python scripts/ingest_ait_ads.py --raw <extracted ait_ads folder> --out data/processed/ads \
        --networks fox,harrison,russellmitchell,santos,shaw,wardbeck,wheeler,wilson

Input per network: <net>_wazuh.json (Wazuh host IDS + Suricata network IDS via Wazuh) and
<net>_aminer.json (AMiner log anomaly detector), one JSON object per line. Output columns:
raw_line (0-based line in the source file, the evidence reference), ts (UTC epoch seconds; Wazuh
@timestamp, AMiner DetectionTimestamp), ids_source (wazuh/suricata/aminer), rule_id, level,
signature, groups, location, host_ip (Wazuh agent.ip / AMiner ID), hostname, src_ip, dst_ip,
src_port, dst_port, protocol, suricata_signature, user, full_log (first 300 characters), network.
Wazuh's periodic "The average number ..." statistics lines are not alerts and are skipped.
labels.csv (attack phase time windows) is used only by evaluation scripts, never here.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

try:
    import orjson
    loads = orjson.loads
except ImportError:  # pragma: no cover - same result, slower
    import json
    loads = json.loads

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelai.investigation.ait_ads import _wazuh_time  # noqa: E402

COLUMNS = ["raw_line", "ts", "ids_source", "rule_id", "level", "signature", "groups", "location", "host_ip",
           "hostname", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "suricata_signature", "user",
           "full_log"]


def wazuh_rows(path: Path):
    with open(path, "rb") as fh:
        for n, line in enumerate(fh):
            if b"The average number" in line:
                continue
            j = loads(line)
            r, d, a, pre = j["rule"], j.get("data") or {}, j.get("agent") or {}, j.get("predecoder") or {}
            desc = r.get("description", "")
            alert = d.get("alert") or {}
            yield (n, _wazuh_time(j), "suricata" if desc.startswith("Suricata: ") else "wazuh", str(r.get("id")),
                   int(r.get("level", 0)), desc, ",".join(r.get("groups") or []), j.get("location"), a.get("ip"),
                   pre.get("hostname"), d.get("src_ip") or d.get("srcip"), d.get("dest_ip") or d.get("dstip"),
                   d.get("src_port") or d.get("srcport"), d.get("dest_port") or d.get("dstport"),
                   d.get("proto") or d.get("protocol"), alert.get("signature"), d.get("srcuser") or d.get("dstuser"),
                   (j.get("full_log") or "")[:300])


def aminer_rows(path: Path):
    with open(path, "rb") as fh:
        for n, line in enumerate(fh):
            j = loads(line)
            ac, ld = j["AnalysisComponent"], j["LogData"]
            yield (n, float(ld["DetectionTimestamp"][-1]), "aminer", str(ac.get("AnalysisComponentType")), 0,
                   ac.get("AnalysisComponentName"), "", (ld.get("LogResources") or [None])[0], j["AMiner"]["ID"],
                   None, None, None, None, None, None, None, None, (ld.get("RawLogData") or [""])[0][:300])


def ingest(raw: Path, out: Path, net: str) -> dict:
    w = pd.DataFrame(list(wazuh_rows(raw / f"{net}_wazuh.json")), columns=COLUMNS)
    m = pd.DataFrame(list(aminer_rows(raw / f"{net}_aminer.json")), columns=COLUMNS)
    t = pd.concat([w, m], ignore_index=True)
    t["network"] = net
    for c in ("src_port", "dst_port"):
        t[c] = pd.to_numeric(t[c], errors="coerce").astype("Int64")
    t["protocol"] = t["protocol"].astype("string")
    out.mkdir(parents=True, exist_ok=True)
    t.to_parquet(out / f"ads_{net}.parquet", index=False)
    return {"network": net, "wazuh_and_suricata": len(w), "aminer": len(m), "missing_ts": int(t["ts"].isna().sum())}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--raw", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "processed" / "ads")
    ap.add_argument("--networks", required=True)
    args = ap.parse_args(argv)
    for net in [n for n in args.networks.split(",") if n]:
        print(ingest(args.raw, args.out, net), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
