"""Live feed: recorded AIT flows replayed as a stream (scripts/run_live.py), or real packets
captured on a lab network (scripts/run_capture.py)."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from sentinelai.dashboard import theme
from sentinelai.dashboard.views.common import fetch, system


def _status_panel(status: dict | None, counts: dict) -> None:
    if not status:
        theme.empty("No live replay has written to this database. Start one (recorded flows, not packet capture) with "
                    "`python scripts/run_live.py --network fox --speed 60`, then open this dashboard with "
                    "`python scripts/run_platform.py --network fox --runs outputs/live_stream`. "
                    "To capture real lab traffic instead, see docs/live_capture_lab.md.")
        return
    state_color = {"running": "#22C55E", "draining": "#EAB308", "finished": "#94A3B8"}.get(status["state"], "#64748B")
    capture = status.get("source_kind") == "capture"
    theme.html_block(theme.badge(f"{'Capture' if capture else 'Replay'} {status['state']}", state_color)
                     + theme.badge(f"Speed {status['speed'] if status['speed'] == 'max' else 'x' + str(status['speed'])}",
                                   "#38BDF8")
                     + theme.badge(f"Network {status['network']}", "#A78BFA"))
    if capture:                     # no total: the traffic is still happening
        st.markdown(f"**{status['flows_processed']:,}** flows captured and scored so far")
    else:
        total = status["flows_total"] or 1
        st.progress(min(1.0, status["flows_processed"] / total),
                    text=f"{status['flows_processed']:,} of {status['flows_total']:,} recorded flows replayed")
    c = st.columns(5)
    with c[0]:
        theme.metric("Capture clock" if capture else "Replay clock (event time)", theme.fmt_ts(status.get("replay_clock")) or "not available",
                     f"capture {theme.fmt_ts(status.get('first_event'))} to {theme.fmt_ts(status.get('last_event'))}")
    with c[1]:
        theme.metric("Flows per second", "not available" if status.get("flows_per_s") is None else status["flows_per_s"],
                     "average of the run")
    with c[2]:
        theme.metric("Alerts written", f"{status['alerts_written']:,}", f"{counts.get('Alert', 0):,} stored")
    with c[3]:
        theme.metric("Incidents / assessments",
                     f"{counts.get('IncidentUpdate', 0):,} / {counts.get('Assessment', 0):,}",
                     "incident versions / assessments")
    with c[4]:
        theme.metric("Longest wait for a flow" if capture else "Max replay lag",
                     f"{status.get('max_replay_lag_s', 0):.2f} s",
                     "from a flow's first packet to its scoring" if capture
                     else "how far the pipeline fell behind the replay clock", "#EAB308")
    st.caption(f"{'' if status.get('demonstration') else status['note'] + ' '}Last status update {theme.fmt_ts(status['updated_at'])}. "
               f"Rule threshold changes so far: {status.get('threshold_changes', 0)}. "
               f"Dispatcher errors: {status.get('dispatcher_errors', 0)}.")


def _response(data: dict) -> None:
    """What the Response Agent did about it: blocked addresses, on the real laptop firewall or simulated."""
    real, events = data["lab_firewall"]["blocked"], data["lab_firewall"]["events"]
    planned = sorted({b["ip"] for b in data["blocklist"]})
    if real:
        theme.banner(f"Blocked now: {', '.join(real)}. Real firewall rule on the capture laptop. "
                     "Undo it on the Response Center page.", "error")
    elif planned and not events:
        theme.banner(f"Blocked by the Response Agent: {', '.join(planned)}. Simulated only, no real rule.", "info")
    for e in reversed(events[-5:]):
        st.caption(f"{theme.fmt_ts(e['at'])} · {e['event']} {e['ip']}: {e['detail']}")


def _feed() -> None:
    data = fetch("/api/live", limit=30)
    _status_panel(data["status"], data["counts"])
    _response(data)
    left, right = st.columns([3, 2])
    with left:
        theme.section("Newest alerts (Detection Agent, per flow)")
        if not data["recent_alerts"]:
            theme.empty("No alerts yet.")
        else:
            df = pd.DataFrame(data["recent_alerts"])
            df["rule_hits"] = df["rule_hits"].map(lambda r: ", ".join(r) or "none")
            df["first_seen"] = df["first_seen"].map(theme.fmt_ts)
            st.dataframe(df[["first_seen", "alert_id", "detector", "src_ip", "dst_ip", "dst_port", "rf_score",
                             "rule_hits", "rule_version", "flow_ref"]],
                         hide_index=True, use_container_width=True,
                         column_config={"rf_score": st.column_config.NumberColumn("RF score", format="%.3f"),
                                        "first_seen": "Flow start (UTC)", "rule_version": "Rule version",
                                        "flow_ref": "Evidence"})
    with right:
        theme.section("Newest agent messages")
        if not data["recent_messages"]:
            theme.empty("No incident, assessment, containment or report messages yet.")
        for m in data["recent_messages"][:15]:
            color = {"IncidentUpdate": "#A78BFA", "Assessment": "#FBBF24", "ContainmentAction": "#F87171",
                     "ReportRequest": "#38BDF8"}.get(m["message_type"], "#94A3B8")
            theme.html_block(theme.step(
                f"{m['message_type']} · {m.get('incident_id') or ''}"
                + (f" v{m['version']}" if m.get("version") else ""),
                theme.fmt_ts(m["created_at"]), theme.esc(m.get("detail") or ""), color))


def render(embedded: bool = False) -> None:
    sys_info = system()
    if not embedded:
        theme.header("Live Feed",
                     "Each flow is scored as it arrives and the other agents react to every new message. The line "
                     "under the metrics says whether this run replays recorded AIT flows or captures real lab traffic.")
        theme.demo_banner(sys_info)
    auto = st.toggle("Refresh every 2 seconds", value=True, key="live-auto")
    if auto:
        st.fragment(run_every=2)(_feed)()
    else:
        _feed()
