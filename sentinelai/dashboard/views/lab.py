"""Attack Simulation Lab: trigger a scenario, watch the real agents process the new flows.

Everything shown here is read back from what the agents wrote to the isolated lab database;
the page itself generates nothing but the request to run a scenario.
"""
from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import client, current_mode, fetch

SCENARIO_ICONS = {"normal": "🟢", "port_scan": "🟠", "dns": "🟣"}
FEATURES = ["duration_s", "bytes", "packets", "bytes_per_packet", "dst_port", "protocol",
            "win5_conn_count", "win5_distinct_dst_ports", "win5_distinct_dst_hosts", "win5_dns_count",
            "win5_dns_avg_bytes"]


def _trigger(scenario: str) -> None:
    try:
        with st.spinner("Generating synthetic flows and running the agents…"):
            _, run = client().post("/api/lab/runs", {"scenario": scenario}, timeout=300)
        st.session_state["lab-selected"] = run["run_id"]
        st.session_state["lab-flash"] = ("success", f"{run['run_id']}: {run['flows']:,} synthetic flows processed.")
    except ApiError as exc:
        st.session_state["lab-flash"] = ("error", f"Scenario not run: {exc.detail}")


def _result(run: dict) -> None:
    res = run["result"] or {}
    theme.html_block(theme.badge("SYNTHETIC RECORDS", "#A855F7") + theme.badge(f"Run {run['run_id']}", "#38BDF8")
                     + theme.badge(res.get("title", run["scenario"]), "#94A3B8")
                     + theme.badge(f"event time {theme.fmt_ts(run['first_event'])} → "
                                   f"{theme.fmt_ts(run['last_event'])}", "#64748B"))
    if run["status"] != "finished":
        theme.banner(f"Run {run['status']}: {run.get('error') or ''}", "error")
        return
    incidents = res.get("incidents", [])
    theme.flow([
        ("1", "Synthetic flows", f"{res['flows_generated']:,}", "generated records, no labels", "#A855F7"),
        ("2", "Detection Agent", f"{res['alerts']:,} alerts",
         ", ".join(f"{k} {v:,}" for k, v in res["alerts_by_detector"].items()) or "nothing flagged", "#38BDF8"),
        ("3", "Investigation Agent", f"{len(incidents)} incident(s)",
         "; ".join(", ".join(i["techniques"]) or "no technique" for i in incidents) or "no incident", "#818CF8"),
        ("4", "Response Agent", ", ".join(sorted({i["severity"] or "unassessed" for i in incidents})) or "—",
         f"{len(res['containment'])} simulated action(s)", "#F97316"),
        ("5", "Reporting Agent", f"{len(res['reports'])} report(s)", "Markdown, every line cites evidence",
         "#22C55E"),
    ])
    st.caption(f"Detection {res['detection_seconds']:.2f} s · other agents {res['agents_seconds']:.2f} s. "
               "Alerts, incidents, techniques, severity and actions are exactly what the agents wrote; "
               "nothing on this page is predefined.")
    if res["alerts_by_rule"]:
        st.caption("Rules that fired: " + ", ".join(f"{r} ({n:,})" for r, n in res["alerts_by_rule"].items())
                   + f" · Random Forest flagged {res['rf_flagged_alerts']:,} of the alerts.")

    if incidents:
        theme.section("Incidents from this run")
        for inc in incidents:
            with st.container(border=True):
                c1, c2 = st.columns([4, 1.4])
                with c1:
                    theme.html_block(f"<b>{theme.esc(inc['incident_id'])}</b> "
                                     f"<span class='sx-muted'>· version {inc['version']} · {inc['alerts']:,} alerts"
                                     f"</span><br>" + theme.severity_badge(inc["severity"])
                                     + (theme.badge(f"Policy {inc['policy_rule_id']}", "#38BDF8")
                                        if inc["policy_rule_id"] else "")
                                     + "".join(theme.chip(t) for t in inc["techniques"]))
                with c2:
                    st.button("Open incident", key=f"lab-open-{run['run_id']}-{inc['incident_id']}",
                              on_click=nav.go, args=("incidents",), kwargs={"incident_id": inc["incident_id"]})
        if res["containment"]:
            theme.section("Response Agent: simulated containment")
            st.dataframe(pd.DataFrame([{"Action": c["action"], "Target": c["target"] or "none",
                                        "Operation": c["operation"], "Incident": c["incident_id"],
                                        "Action ID": c["action_id"]} for c in res["containment"]]),
                         hide_index=True)
            st.button("Open Response & Control", key=f"lab-resp-{run['run_id']}", on_click=nav.go,
                      args=("containment",))
        if res["reports"]:
            st.button("Open the report", key=f"lab-rep-{run['run_id']}", on_click=nav.go, args=("reports",),
                      kwargs={"incident_id": incidents[0]["incident_id"]})
    else:
        theme.empty("No incident: the Detection Agent raised no alert for these flows, so the other agents "
                    "had nothing to process.")

    sample = fetch(f"/api/lab/runs/{run['run_id']}/flows", limit=12)
    theme.section(f"Generated flows and the 11 features the Detection Agent computed "
                  f"({sample['total']:,} flows in this run)")
    if sample["items"]:
        st.caption(f"Busiest source host in this run: {sample['busiest_source']} "
                   f"({sample['busiest_source_flows']:,} flows); its last flows first, then ordinary flows.")
        st.dataframe(pd.DataFrame([{"Flow (synthetic)": f["flow_id"], "Source": f["src_ip"],
                                    "Destination": f["dst_ip"], **{k: f.get(k) for k in FEATURES}}
                                   for f in sample["items"]]), hide_index=True)


def render() -> None:
    theme.header("Attack Simulation Lab",
                 "Trigger a controlled scenario: new SYNTHETIC NetFlow records are generated and processed by the "
                 "real feature pipeline, Random Forest, detection rules and the Investigation, Response and "
                 "Reporting agents.")
    if current_mode() != "lab":
        theme.banner("The Attack Simulation Lab runs only in Lab mode (its own database). "
                     "Choose Lab in the sidebar.", "info")
        return
    theme.banner("SYNTHETIC TRAFFIC: these flow records are generated by sentinelai/lab/generator.py with "
                 "private 10.77.x.x addresses. No packet is sent, nothing is captured, and containment is "
                 "simulated. Results are stored only in the isolated lab database.", "demo")
    if flash := st.session_state.pop("lab-flash", None):
        (st.success if flash[0] == "success" else st.error)(flash[1])

    scenarios = fetch("/api/lab/scenarios")["items"]
    cols = st.columns(len(scenarios))
    for col, sc in zip(cols, scenarios):
        with col:
            with st.container(border=True):
                st.markdown(f"**{SCENARIO_ICONS.get(sc['scenario'], '')} {sc['title']}**")
                st.caption(sc["description"])
                st.button("Run scenario", key=f"lab-run-{sc['scenario']}", type="primary",
                          use_container_width=True, on_click=_trigger, args=(sc["scenario"],))

    runs = fetch("/api/lab/runs", limit=50)["items"]
    if not runs:
        theme.empty("No scenario has been run yet. Press one of the buttons above.")
        return
    ids = [r["run_id"] for r in runs]
    if st.session_state.get("lab-selected") not in ids:
        st.session_state["lab-selected"] = ids[0]
    labels = {r["run_id"]: f"{r['run_id']} · {r['scenario']} · {theme.fmt_ts(r['started_at'])} · "
                           f"{(r['result'] or {}).get('alerts', 0):,} alerts" for r in runs}
    theme.section("Result")
    pick = st.selectbox("Run", ids, key="lab-selected", format_func=labels.get)
    _result(next(r for r in runs if r["run_id"] == pick))

    theme.section("All lab runs")
    st.dataframe(pd.DataFrame([{
        "Run": r["run_id"], "Scenario": r["scenario"], "Started (UTC)": theme.fmt_ts(r["started_at"]),
        "Flows": r["flows"], "Alerts": (r["result"] or {}).get("alerts"),
        "Incidents": len((r["result"] or {}).get("incidents", [])),
        "Severity": ", ".join(sorted({i["severity"] or "-" for i in (r["result"] or {}).get("incidents", [])})) or "-",
        "Status": r["status"],
    } for r in runs]), hide_index=True)
