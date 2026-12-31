"""Timing: how long each stage of the live pipeline took (sentinelai/platform/timing.py)."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.dashboard import theme
from sentinelai.dashboard.views.common import fetch, system

LABELS = {"detection_latency_s": "Detection latency (event to alert)",
          "ingest_to_alert_s": "Ingest to alert (processing only)",
          "scoring_s": "Scoring (features + RF + rules)", "replay_lag_s": "Replay lag",
          "time_to_incident_s": "Time to incident", "time_to_assessment_s": "Time to assessment",
          "time_to_containment_s": "Time to containment", "end_to_end_s": "End to end (to report)",
          "incident_update_s": "Incident update"}


def _fmt(v):
    if v is None:
        return "not available"
    return f"{v * 1000:.1f} ms" if v < 1 else f"{v:.2f} s"


def render(embedded: bool = False) -> None:
    sys_info = system()
    if not embedded:
        theme.header("Timing",
                     "Wall-clock time of each stage: flow event, ingest, detection, alert, incident, "
                     "assessment, containment and report. Event = the flow's first packet (in a replay, when its clock reached the flow).")
        theme.demo_banner(sys_info)
    data = fetch("/api/timing")
    s = data["summary"]
    if not data["alerts_measured"]:
        theme.empty("No stage timings in this database. They are recorded by the live pipeline "
                    "(scripts/run_live.py).")
        return
    c = st.columns(4)
    for col, key in zip(c, ("detection_latency_s", "time_to_incident_s", "time_to_containment_s", "end_to_end_s")):
        with col:
            theme.metric(LABELS[key], _fmt(s[key]["mean"]), f"p95 {_fmt(s[key]['p95'])} · n={s[key]['n']:,}")
    theme.section("All metrics (mean, p50, p95, max)")
    table = pd.DataFrame([{"Metric": LABELS[k], "n": v["n"], "Mean": _fmt(v["mean"]), "p50": _fmt(v["p50"]),
                           "p95": _fmt(v["p95"]), "Max": _fmt(v["max"]), "Definition": data["definitions"][k]}
                          for k, v in s.items()])
    st.dataframe(table, hide_index=True, use_container_width=True)
    st.download_button("Download the table (Markdown, for the slides)", data["table_markdown"],
                       file_name="latency_results.md")
    if data["incidents"]:
        theme.section(f"Per incident ({data['incidents_total']:,})")
        df = pd.DataFrame(data["incidents"])
        st.dataframe(df[["incident_id", "versions", "alerts", "trigger_alert", "time_to_incident_s",
                         "time_to_assessment_s", "time_to_containment_s", "end_to_end_s"]],
                     hide_index=True, use_container_width=True,
                     column_config={k: st.column_config.NumberColumn(LABELS[k], format="%.3f s")
                                    for k in ("time_to_incident_s", "time_to_assessment_s", "time_to_containment_s",
                                              "end_to_end_s")})
        long = df.melt(id_vars="incident_id", value_vars=["time_to_incident_s", "time_to_assessment_s",
                                                         "time_to_containment_s", "end_to_end_s"],
                       var_name="stage", value_name="seconds").dropna()
        long["stage"] = long["stage"].map(LABELS)
        st.altair_chart(alt.Chart(long).mark_bar().encode(
            x=alt.X("seconds:Q", title="Seconds after the trigger flow's event"),
            y=alt.Y("incident_id:N", title=None), color=alt.Color("stage:N", title="Stage"),
            yOffset="stage:N", tooltip=["incident_id:N", "stage:N", "seconds:Q"]), use_container_width=True)
