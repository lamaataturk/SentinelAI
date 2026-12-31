"""Page 3: incident investigation workspace.

The top of the page answers the analyst's five questions from the stored incident: what
happened, when, which hosts, why the alerts are related, and what to check next. The tabs
then show the story (real order of events, with the technique and stage support of each
step), the hosts and traffic between them, the agents' reasons for every link, the alerts
down to their original flows, and the Response Agent's assessment.
"""
from __future__ import annotations

from collections import Counter

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.views import assistant, containment, frameworks, reports, reviews
from sentinelai.dashboard.views.alerts import METHOD_NAMES, alert_detail
from sentinelai.dashboard.client import ApiError
from sentinelai.dashboard.views.common import client, fetch, incident_picker, system, tabs

MAX_EVENTS = 300      # above this many alerts the story is grouped by alert type
PAGE_SIZE = 100
SUPPORT_RANK = {"strong": 3, "weak": 2, "unmapped": 1}
LINK_RULES = {
    "strong": "shared host or IP and a gap of 5 minutes or less, in Kill Chain order (or stage unknown)",
    "weak": "a gap over 5 minutes, an out-of-order step, or a long-gap join (up to 24 h)",
}


def _select_incident_view(view: str, incident_id: str | None = None, alert_id: str | None = None) -> None:
    """Set radio state in a widget callback, before the page instantiates that widget."""
    st.session_state["inc-step"] = view
    if incident_id and alert_id:
        st.session_state[f"ev-alert-{incident_id}"] = alert_id


def _support_color(support: str | None) -> str:
    return theme.SUPPORT_COLORS.get(support or "not mapped", "#334155")


def _fmt_gap(seconds) -> str:
    seconds = int(seconds or 0)
    return f"{seconds} s" if seconds < 120 else (f"{seconds // 60} min" if seconds < 7200 else f"{seconds / 3600:.1f} h")


def _evidence_strength(inc: dict) -> str:
    supports = [f["support"] for f in inc["candidate_techniques"] + inc["stage_hypotheses"]]
    best = max(supports, key=lambda s: SUPPORT_RANK.get(s, 0), default=None)
    return {"strong": "strong", "weak": "weak only", "unmapped": "unmapped"}.get(best, "no technique evidence")


# ------------------------------------------------------------------ the five questions
def _five_questions(inc: dict, current: dict | None, timeline: dict, graph: dict) -> None:
    if timeline["grouped"]:
        steps = timeline["story"]
        happened = " → ".join(f"<b>{theme.esc(s['kind'])}</b> ({s['alerts']:,})" for s in steps[:6]) + \
            (f" and {len(steps) - 6} more type(s)" if len(steps) > 6 else "")
    else:
        kinds = []
        for e in timeline["events"]:
            if e["kind"] not in kinds:
                kinds.append(e["kind"])
        happened = " → ".join(f"<b>{theme.esc(k)}</b>" for k in kinds[:6]) or "no stored alerts"
    techniques = ", ".join(f"possible {t['technique_id']} ({t['support']})" for t in inc["candidate_techniques"])
    stages = ", ".join(s["stage"].replace("_", " ") for s in inc["stage_hypotheses"])
    happened += f"<br><span class='sx-muted'>{theme.esc(techniques or 'No ATT&CK technique mapped')}; " \
                f"{theme.esc('stages: ' + stages if stages else 'no Kill Chain stage hypothesis')}.</span>"
    hosts = sorted(graph["nodes"], key=lambda n: -n["alerts"])[:5]
    links = inc["link_summary"]
    reasons = sorted(graph["link_reasons"], key=lambda r: -(r["strong"] + r["weak"]))[:3]
    why = (f"{links['total']} link(s) between alert groups ({links['strong']} strong, {links['weak']} weak). "
           + "; ".join(f"shared {theme.esc(r['shared_entity'])}: {r['strong']} strong / {r['weak']} weak" for r in reasons)
           ) if links["total"] else "A single alert group: no links were needed."
    if current and current["recommendations"]:
        nxt = "; ".join(theme.esc(r["action"]) for r in current["recommendations"][:2])
    else:
        nxt = "No recommendation recorded."
    if not inc["stage_hypotheses"]:
        nxt += " <span class='sx-muted'>No stage is supported yet: reviewing the logs of the scanned and " \
               "contacted hosts is what would confirm or rule out the techniques above.</span>"
    c1, c2 = st.columns(2)
    with c1:
        theme.qa("What happened", happened)
        theme.qa("When", f"{theme.esc(theme.fmt_ts(inc['start_time']))} → {theme.esc(theme.fmt_ts(inc['end_time']))}")
        theme.qa("Which hosts", "".join(theme.chip(f"{n['id']} · {n['alerts']:,}") for n in hosts)
                 + (f" <span class='sx-muted'>of {graph['hosts_total']} hosts</span>" if graph["hosts_total"] > 5 else ""))
    with c2:
        theme.qa("Why SentinelAI links these alerts", why)
        theme.qa("What to check next", nxt)


# ------------------------------------------------------------------ story
def _activity_by_type(timeline: dict) -> alt.Chart:
    df = pd.DataFrame(timeline["buckets"])
    df["start"] = pd.to_datetime(df["start"], format="ISO8601")
    minutes = timeline["bucket_minutes"]
    unit = f"{minutes} min" if minutes < 60 else (f"{minutes // 60} h" if minutes < 1440 else f"{minutes // 1440} day")
    return alt.Chart(df).mark_bar().encode(
        x=theme.utc_axis("start:T", f"Time (UTC), {unit} periods"),
        y=alt.Y("alerts:Q", title="Alerts", stack=True),
        color=alt.Color("kind:N", scale=alt.Scale(range=theme.CHART_COLORS),
                        legend=alt.Legend(title="Alert type", orient="bottom", columns=3, labelLimit=260)),
        tooltip=[alt.Tooltip("utcyearmonthdatehoursminutes(start):T", format="%Y-%m-%d %H:%M",
                             title="period start (UTC)"),
                 alt.Tooltip("kind:N", title="alert type"), "alerts"],
    ).properties(height=240, width="container")


def _step_body(s: dict) -> tuple[str, str]:
    parts = [f"{s['alerts']:,} alert(s)",
             "detected by " + ", ".join(f"{METHOD_NAMES.get(d, d)} {n:,}" for d, n in s["detectors"].items())]
    if s["max_rf_score"] is not None:
        parts.append(f"highest RF score {s['max_rf_score']:.2f}")
    parts.append("mostly to " + ", ".join(s["top_targets"]))
    body = theme.esc(" · ".join(parts))
    color = "#334155"
    if s["techniques"]:
        for t in s["techniques"]:
            stage = ", ".join(f"{k.replace('_', ' ')} ({v})" for k, v in t["stage_hypotheses"].items()) or \
                "no stage hypothesis"
            body += "<br>" + theme.badge(f"Possible {t['technique_id']} · {t['name']} · {t['support']}",
                                         _support_color(t["support"])) + f"<span class='sx-muted'>{theme.esc(stage)}</span>"
            color = _support_color(t["support"])
    else:
        body += "<br><span class='sx-muted'>No ATT&CK technique: a Random Forest score alone is not technique evidence.</span>"
    body += f"<br><span class='sx-muted'>First alert: {theme.esc(s['first_alert'])}</span>"
    return body, color


def _story(inc: dict, timeline: dict) -> None:
    if timeline["grouped"]:
        theme.section(f"Alerts over time ({timeline['events_total']:,} alerts)")
        st.altair_chart(_activity_by_type(timeline))
        for note in timeline.get("order_notes", []):
            theme.banner("Order differs from the Kill Chain: " + note, "warn")
        theme.section("What happened, in the order it happened")
        theme.html_block("".join(theme.step(
            s["kind"], f"{theme.fmt_ts(s['first_seen'])} → {theme.fmt_ts(s['last_seen'])[11:]}", *_step_body(s))
            for s in timeline["story"]))
        first = [s["first_alert"] for s in timeline["story"]]
        pick = st.selectbox("Inspect the first alert of a step", first, key=f"story-pick-{inc['incident_id']}",
                            format_func=lambda a: next(f"{s['kind']} · {a}" for s in timeline["story"]
                                                       if s["first_alert"] == a))
        st.button("Open in the evidence explorer", key=f"story-open-{inc['incident_id']}",
                  on_click=_select_incident_view, args=("Alerts & evidence", inc["incident_id"], pick))
        with st.expander("Complete chronological alert timeline"):
            page_size = 100
            pages = max(1, -(-timeline["events_total"] // page_size))
            page = st.number_input("Timeline page", min_value=1, max_value=pages, value=1, step=1,
                                   key=f"timeline-page-{inc['incident_id']}-v{inc['version']}")
            data = fetch(f"/api/incidents/{inc['incident_id']}/alerts", version=inc["version"],
                         limit=page_size, offset=(page - 1) * page_size, sort="time")
            st.caption(f"Chronological events {(page - 1) * page_size + 1:,}–"
                       f"{min(page * page_size, data['total']):,} of {data['total']:,}. "
                       "Use the page control to inspect every stored alert in time order.")
            st.dataframe(pd.DataFrame([{
                "Time (UTC)": e["first_seen"], "Alert": e["message_id"], "Type": e["kind"],
                "Detector": METHOD_NAMES.get(e["detector"], e["detector"]), "Source": e["src_ip"] or e["host_ip"],
                "Destination": e["dst_ip"], "RF score": e["rf_score"], "Rules": ", ".join(e["rule_hits"]),
            } for e in data["items"]]), hide_index=True, height=360)
    elif timeline["events"]:
        theme.section("Chronological timeline")
        items = []
        for e in timeline["events"]:
            links = "".join(theme.badge(f"linked to {l['linked_to']} via {l['shared_entity']} · "
                                        f"{_fmt_gap(l['gap_seconds'])} · {l['strength']}",
                                        _support_color("strong" if l["strength"] == "strong" else "weak"))
                            for l in e["links"])
            where = " → ".join(theme.esc(theme.fmt_ip(v)) for v in (e["src_ip"], e["dst_ip"]) if v) or \
                f"host {theme.esc(theme.fmt_ip(e['host_ip']))}"
            items.append(
                f'<div class="sx-tl-item"><div class="sx-tl-dot"></div>'
                f'<div class="sx-tl-time">{theme.esc(theme.fmt_ts(e["time"]))} · {theme.esc(e["alert_id"])} · '
                f'{theme.esc(e["kind"])} · RF {theme.esc(theme.fmt_score(e["rf_score"]))}</div>'
                f'<div class="sx-tl-text">{theme.esc(e["summary"])} <span class="sx-muted">({where})</span></div>'
                f"<div>{links}</div></div>")
        theme.html_block(f'<div class="sx-tl">{"".join(items)}</div>')
    else:
        theme.empty("None of this incident's alerts are stored.")


def _version_changes(previous: dict, item: dict) -> list[str]:
    """What changed from one incident version to the next (alerts, hosts, techniques, stages,
    confidence, severity), from the stored IncidentUpdates and Assessments only."""
    delta = item["alert_count"] - previous["alert_count"]
    lines = [f"alerts {previous['alert_count']:,} → {item['alert_count']:,} ({delta:+,})"]
    if "ip_count" in item and item.get("ip_count") != previous.get("ip_count"):
        lines.append(f"IP addresses {previous.get('ip_count', 0):,} → {item['ip_count']:,}")
    for field, label in (("techniques", "technique"), ("stages", "stage")):
        before, after = previous.get(field) or {}, item.get(field) or {}
        for key in sorted(set(after) - set(before)):
            lines.append(f"{label} {key.replace('_', ' ')} added ({after[key]} support)")
        for key in sorted(set(before) - set(after)):
            lines.append(f"{label} {key.replace('_', ' ')} removed")
        for key in sorted(set(before) & set(after)):
            if before[key] != after[key]:
                lines.append(f"{label} {key.replace('_', ' ')} support {before[key]} → {after[key]}")
    if item.get("end_time") and item.get("end_time") != previous.get("end_time"):
        lines.append(f"incident end {previous.get('end_time')} → {item['end_time']}")
    if item["confidence"] != previous["confidence"]:
        lines.append(f"link confidence {previous['confidence']} → {item['confidence']}")
    if item["severity"] != previous["severity"]:
        lines.append(f"severity {previous['severity'] or 'unassessed'} → {item['severity'] or 'unassessed'}")
    if item["new_observations"]:
        lines.append(f"{len(item['new_observations'])} new observation group(s) cited")
    return lines


def _version_progression(versions: dict) -> None:
    items = versions["items"]
    if len(items) < 2:
        return
    theme.section("Evidence and assessment progression")
    st.caption("Support and finding types are preserved per version. Raw-log references are citations; "
               "the underlying log artifacts are not stored or validated by this platform.")
    if any(observation["evidence_class"] in {"synthetic_demo", "unverified_untracked", "unverified_legacy"}
           for item in items for observation in item["new_observations"]):
        theme.banner("One or more version changes cite synthetic or unverified historical observations. "
                     "The stored assessment is preserved as recorded, but those references are not verified "
                     "as genuine telemetry and are excluded from current inference.", "warn")
    labels = [f"v{x['version']} {x['severity'] or 'unassessed'}" for x in items]
    theme.html_block(" <span class='sx-muted'>→</span> ".join(
        theme.badge(theme.esc(label), _support_color("strong") if label.endswith("Medium") else "#94A3B8")
        for label in labels))
    for previous, item in zip(items, items[1:]):
        changes = _version_changes(previous, item)
        with st.expander(f"v{item['version']} changes · {item['severity'] or 'unassessed'} · "
                         f"{changes[0]}"):
            for line in changes:
                theme.html_block(f"<div class='sx-tl-text'>• {theme.esc(line)}</div>")
            if not item["new_observations"]:
                st.caption("No new raw-log observations were cited by this version.")
            for observation in item["new_observations"]:
                st.markdown(f"**{observation['finding_type'].title()}: {observation['finding']}** "
                            f"· {observation['support']} support")
                st.caption("Provenance: " + observation["evidence_class"].replace("_", " "))
                binding = ("Linked alert(s): " + ", ".join(observation["alert_ids"])
                           if observation["alert_binding_available"] else
                           f"Finding cites {observation['alerts_referenced']:,} alert(s); the saved version "
                           "does not bind this log reference to one alert.")
                st.caption(binding + " · Cited raw-log reference(s): "
                           + ", ".join(observation["evidence_refs"]))


def _correlated_evidence(incident_id: str, version: int) -> None:
    first = fetch(f"/api/incidents/{incident_id}/evidence", version=version, limit=1)
    total, page_size = first["total"], 100
    page_count = max(1, -(-total // page_size))
    page = st.number_input("Telemetry page", min_value=1, max_value=page_count, value=1, step=1,
                           key=f"telemetry-page-{incident_id}-v{version}")
    offset = (page - 1) * page_size
    data = fetch(f"/api/incidents/{incident_id}/evidence", version=version,
                 limit=page_size, offset=offset)
    theme.section(f"Correlated telemetry ({data['total']:,})")
    st.caption("Correlated records are preserved as context. This phase has no registered source-to-ATT&CK "
               "mapping for external telemetry, so they do not create technique or stage hypotheses.")
    if not data["items"]:
        theme.empty("No external telemetry records are linked to this incident version.")
        return
    st.caption(f"Correlated events {offset + 1:,}–{min(offset + len(data['items']), total):,} of {total:,}. "
               "Use the page control to inspect every record in event-time order.")
    st.dataframe(pd.DataFrame([{
        "Observed (UTC)": item["event"]["observed_at"],
        "Source": item["event"]["source_type"],
        "Event": item["event"]["event_type"],
        "Provenance": item["event"]["provenance"]["origin"],
        "Verification": item["event"]["provenance"]["verification_status"],
        "Support / inference": item["support"],
        "Evidence ref": (f"flow:{item['event']['identifiers'].get('flow_id')}"
                         if item["event"]["identifiers"].get("flow_id") else
                         f"raw_log:{item['event']['provenance']['source_id']}/{item['event']['event_id']}"),
        "Correlation": item["match_method"] + " · " + item["match_status"],
        "ATT&CK use": "context only",
    } for item in data["items"]]), hide_index=True, height=min(440, 38 + 35 * len(data["items"])))


def _behavioral_findings(incident_id: str, version: int) -> None:
    data = fetch(f"/api/incidents/{incident_id}/findings", version=version, limit=200)
    if not data["total"]:
        return
    theme.section(f"Behavioural findings ({data['total']:,} from {data['signals']:,} signals)")
    st.caption(f"{data['sustained']} buckets contain 5+ signals, {data['isolated']} contain one, "
               f"{data['persistent_across_windows']} recur across adjacent windows; "
               f"{data['direct_alert_overlap']} directly match an alert and {data['no_direct_alert_match']} "
               "have no direct alert match. All flow references remain available in the signal list. " + data["note"])
    st.dataframe(pd.DataFrame([{
        "Finding": f["finding_id"], "Pattern (within bucket)": f["pattern"],
        "Adjacent windows": f["adjacent_windows"], "Source host": f["src_ip"], "Service": f["service"],
        "Destination ports": ", ".join(map(str, f["destination_ports"])),
        "Protocols": ", ".join(f["protocols"]), "Window (UTC)": f["window_start"],
        "Flows": f["signals"], "Destinations": len(f["destinations"]),
        "Detection relationship": f["classification"], "Alert refs": ", ".join(f["alert_refs"]),
        "Highest score": f["max_score"], "Main deviation": f["dominant_deviation"],
        "Provenance": ", ".join(f["telemetry_origins"]) + " / " + ", ".join(f["verification_statuses"]),
        "Evidence (first refs)": ", ".join(f["evidence_refs"][:3])
                                 + (f" … +{f['evidence_refs_total'] - 3:,}" if f["evidence_refs_total"] > 3 else ""),
    } for f in data["findings"]]), hide_index=True, height=min(420, 38 + 35 * len(data["findings"])))


def _behavioral_signals(incident_id: str, version: int) -> None:
    _behavioral_findings(incident_id, version)
    first = fetch(f"/api/incidents/{incident_id}/signals", version=version, limit=1)
    total, page_size = first["total"], 100
    page_count = max(1, -(-total // page_size))
    page = st.number_input("Signal page", min_value=1, max_value=page_count, value=1, step=1,
                           key=f"signal-page-{incident_id}-v{version}")
    offset = (page - 1) * page_size
    data = fetch(f"/api/incidents/{incident_id}/signals", version=version,
                 limit=page_size, offset=offset)
    theme.section(f"Behavioural anomaly signals, Isolation Forest ({data['total']:,})")
    theme.banner("An anomaly score marks deviation from the training-network behavior. It is not a probability, "
                 "attack confirmation, ATT&CK mapping, or severity input. Review the cited flow and its source "
                 "provenance before drawing conclusions.", "info")
    if not data["items"]:
        theme.empty("No model anomaly signals are stored for this incident version. Run the opt-in investigation scorer after telemetry ingestion.")
        return
    st.caption(f"Signals {offset + 1:,}–{min(offset + len(data['items']), total):,} of {total:,}.")
    st.dataframe(pd.DataFrame([{
        "Observed (UTC)": item["observed_at"],
        "Flow evidence": item["evidence_ref"],
        "Anomaly score": item["anomaly_score"],
        "Validation percentile": item["anomaly_percentile"],
        "Cutoff": item["threshold"],
        "Signal support": item["support"],
        "Telemetry provenance": item["telemetry_origin"] + " · " + item["telemetry_verification"],
        "Correlation": item["correlation_method"] + " · " + item["correlation_status"],
        "Largest training-relative feature deviations": "; ".join(
            f"{f['feature']} {f['direction']} (robust deviation {f['robust_deviation']:.2f})"
            for f in item["feature_deviations"]),
    } for item in data["items"]]), hide_index=True,
       height=min(600, 38 + 45 * len(data["items"])))


# ------------------------------------------------------------------ relationships
def _dot(graph: dict) -> str:
    def node_id(h):
        return '"' + h.replace('"', "") + '"'
    shared = {r["shared_entity"].split(":", 1)[-1]: r for r in graph["link_reasons"]}
    lines = ['digraph G {', 'bgcolor="transparent"; layout=circo; mindist=0.35; splines=true; outputorder=edgesfirst;',
             'node [shape=box, style="rounded,filled", fillcolor="#0F1622", color="#334155", fontcolor="#E5E7EB", '
             'fontname="Segoe UI", fontsize=10, penwidth=1];',
             'edge [color="#3B82F6", fontcolor="#8B95A7", fontname="Segoe UI", fontsize=8, arrowsize=0.6];',
             'size="13,8";']
    for n in graph["nodes"]:
        link = shared.get(n["id"])
        style = ""
        if link and link["strong"]:
            style = ', color="#22D3EE", penwidth=2'
        elif link and link["weak"]:
            style = ', color="#EAB308", penwidth=1.5, style="rounded,filled,dashed"'
        lines.append(f'{node_id(n["id"])} [label="{n["id"]}\\n{n["alerts"]:,} alerts"{style}];')
    biggest = max((e["alerts"] for e in graph["edges"]), default=1)
    for e in graph["edges"]:
        kind = next(iter(e["kinds"]))
        width = 0.6 + 3 * (e["alerts"] / biggest)
        lines.append(f'{node_id(e["source"])} -> {node_id(e["target"])} '
                     f'[label="{kind.replace(chr(34), "")} ({e["alerts"]:,})", penwidth={width:.2f}];')
    lines.append("}")
    return "\n".join(lines)


def _relationships(inc: dict, graph: dict) -> None:
    theme.section(f"Hosts and the alert traffic between them ({len(graph['edges'])} busiest of "
                  f"{graph['edges_total']:,} host pairs)")
    st.caption("Arrows: alerts from source to destination, labelled with the main alert type; thicker = more alerts. "
               "Cyan border: host that links alert groups through a strong link; dashed amber: weak links only.")
    if graph["edges"]:
        st.graphviz_chart(_dot(graph), width="stretch")
    else:
        theme.empty("No host pairs stored for this incident.")
    ids = [n["id"] for n in sorted(graph["nodes"], key=lambda n: -n["alerts"])]
    if not ids:
        return
    host = st.selectbox("Inspect a host", ids, key=f"graph-host-{inc['incident_id']}")
    out_edges = [e for e in graph["edges"] if e["source"] == host]
    in_edges = [e for e in graph["edges"] if e["target"] == host]
    link = next((r for r in graph["link_reasons"] if r["shared_entity"].split(":", 1)[-1] == host), None)
    c1, c2 = st.columns(2)
    with c1:
        theme.kv([("Alerts involving it", f"{next(n['alerts'] for n in graph['nodes'] if n['id'] == host):,}"),
                  ("Named in the incident", "yes" if next(n for n in graph["nodes"] if n["id"] == host)
                   ["named_in_incident"] else "no"),
                  ("Links through this host", f"{link['strong']} strong, {link['weak']} weak, longest gap "
                   f"{_fmt_gap(link['max_gap_seconds'])}" if link else "none")])
    with c2:
        rows = [{"direction": "sends to", "host": e["target"], "alerts": e["alerts"], "main type": next(iter(e["kinds"]))}
                for e in out_edges] + \
               [{"direction": "receives from", "host": e["source"], "alerts": e["alerts"], "main type": next(iter(e["kinds"]))}
                for e in in_edges]
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True, height=min(260, 38 + 35 * len(rows)))


# ------------------------------------------------------------------ reasoning
def _reasoning(inc: dict, graph: dict) -> None:
    theme.section("Why each alert group belongs to the incident")
    st.caption(f"Strong link: {LINK_RULES['strong']}. Weak link: {LINK_RULES['weak']}. "
               "Being close in time alone never links alerts.")
    links = inc.get("links_preview", [])
    if links:
        st.dataframe(pd.DataFrame([{
            "Alert group (first alert)": l["alert_id"], "Linked to": l["linked_to"],
            "Shared host / IP": l["shared_entity"], "Time gap": _fmt_gap(l["gap_seconds"]),
            "Strength": l["strength"],
            "Why": ("long-gap join: same host up to 24 h later, stages move forward" if l.get("long_gap") else
                    "step from an earlier Kill Chain stage" if l.get("order") == "out_of_order" else
                    "same host, gap over 5 minutes" if l["strength"] == "weak" else
                    "same host within 5 minutes, in stage order"),
        } for l in links]), hide_index=True, height=min(420, 38 + 35 * len(links)))
        if inc["link_summary"]["total"] > len(links):
            st.caption(f"First {len(links)} of {inc['link_summary']['total']:,} links shown.")
    else:
        theme.empty("This incident is one alert group: there are no links to explain.")
    c1, c2 = st.columns(2)
    with c1:
        theme.section("Observed, inferred, unknown")
        techniques = inc["candidate_techniques"]
        theme.kv([
            ("Observed", f"{inc['alert_count']:,} alerts from the Detection Agent with their flows and rule hits"),
            ("Inferred", "; ".join(f"possible {t['technique_id']} ({t['support']})" for t in techniques)
             or "no technique"),
            ("Stage hypotheses", "; ".join(f"{s['stage'].replace('_', ' ')} ({s['support']})"
                                           for s in inc["stage_hypotheses"]) or "none"),
            ("Confirmed", "nothing: only an analyst can confirm a finding"),
        ])
        for note in inc["uncertainty"]:
            theme.html_block(f"<div class='sx-rec'>{theme.esc(note)}</div>")
    with c2:
        theme.section("Possible innocent explanations")
        for b in inc["benign_explanations"] or []:
            theme.html_block(f"<div class='sx-rec'><div class='sx-rec-action'>{theme.esc(b['technique_id'])}</div>"
                             f"<div class='sx-rec-reason'>{theme.esc(b['text'])}</div>"
                             f"<div class='sx-muted'>Source: {theme.esc(b['source'])}</div></div>")
        if not inc["benign_explanations"]:
            theme.empty("The knowledge base lists no benign explanation for this incident's techniques.")


# ------------------------------------------------------------------ alerts and evidence
def _alerts_and_evidence(inc: dict, incident_id: str, version: int) -> None:
    f1, f2, f3 = st.columns([2.4, 1.6, 1])
    kind_slot = f1.empty()
    order = f2.selectbox("Order", ["Highest RF score first", "Oldest first"], key="inc-al-sort")
    kind = st.session_state.get(f"inc-al-kind-{incident_id}", "All")
    page = st.session_state.get(f"inc-al-page-{incident_id}", 1)
    data = fetch(f"/api/incidents/{incident_id}/alerts", version=version, limit=PAGE_SIZE,
                 offset=(page - 1) * PAGE_SIZE, sort="score" if order.startswith("Highest") else "time",
                 kind=None if kind == "All" else kind,
                 alert_id=st.session_state.get(f"ev-alert-{incident_id}"))
    with kind_slot:
        st.selectbox("Alert type", ["All"] + list(data["kind_counts"]), key=f"inc-al-kind-{incident_id}",
                     format_func=lambda k: k if k == "All" else f"{k} ({data['kind_counts'].get(k, 0):,})")
    total = data["total"]
    pages = max(1, -(-total // PAGE_SIZE))
    if pages > 1:
        st.session_state[f"inc-al-page-{incident_id}"] = min(page, pages)
        f3.number_input("Page", 1, pages, key=f"inc-al-page-{incident_id}")
    alerts = data["items"]
    if not alerts:
        theme.empty("No stored alerts match.")
    else:
        st.caption(f"Showing {(page - 1) * PAGE_SIZE + 1:,}–{min(page * PAGE_SIZE, total):,} of {total:,} alert(s). "
                   + " · ".join(f"{METHOD_NAMES.get(d, d)}: {n:,}" for d, n in data["detector_counts"].items()))
        st.dataframe(pd.DataFrame([{
            "Alert": a["message_id"], "First seen (UTC)": theme.fmt_ts(a["first_seen"]),
            "Alert type": a["kind"], "RF score": a["rf_score"],
            "Detected by": METHOD_NAMES.get(a["detector"], a["detector"]),
            "Source": theme.fmt_ip(a["src_ip"] or a["host_ip"]),
            "Destination": theme.fmt_ip(a["dst_ip"]) + ("" if a["dst_port"] is None else f" : {a['dst_port']}"),
            "Rules": ", ".join(a["rule_hits"]) or "none",
        } for a in alerts]), hide_index=True, height=min(380, 38 + 35 * len(alerts)),
            column_config={"RF score": st.column_config.ProgressColumn(
                "RF score", min_value=0.0, max_value=1.0, format="%.3f")})
    if inc["missing_alerts"]:
        theme.banner(f"{inc['missing_alerts_total']} referenced alert(s) not found in shared memory: "
                     + ", ".join(inc["missing_alerts"]), "error")

    theme.section("Evidence explorer: incident → incident version → alert → original flow")
    # The selection is kept per incident VERSION, so an alert picked in one version never
    # appears under another version's chip. An alert linked from the Detection page
    # (ev-alert-<incident>) is used only if it belongs to the version on screen.
    key = f"ev-alert-{incident_id}-v{version}"
    choices = [a["message_id"] for a in alerts]
    linked = st.session_state.get(f"ev-alert-{incident_id}")
    if linked:
        if linked in choices or data.get("contains_alert"):
            st.session_state[key] = linked
            st.session_state.pop(f"ev-alert-{incident_id}", None)
        else:
            st.caption(f"Alert {linked} is not part of version {version} of this incident; "
                       "showing this version's alerts instead.")
    if st.session_state.get(key) and st.session_state[key] not in choices:
        choices = [st.session_state[key]] + choices   # same version, on another page
    if not choices:
        return
    picked = st.selectbox("Alert", choices, key=key)
    theme.html_block(theme.chip(f"incident {incident_id}") + " → "
                     + theme.chip(f"IncidentUpdate {inc['message_id']} (v{inc['version']})") + " → "
                     + theme.chip(f"alert {picked}") + " → " + theme.chip("flow (below)"))
    alert_detail(picked, key_prefix=f"inc-{incident_id}")


# ------------------------------------------------------------------ assessment
def _assessment(inc: dict, current: dict | None, incident_id: str) -> None:
    if current is None:
        theme.empty("No assessment exists for the latest version of this incident.")
        return
    c1, c2 = st.columns([3, 2])
    with c1:
        with st.container(border=True):
            theme.html_block(theme.severity_badge(current["severity"])
                             + theme.badge(f"Policy rule: {current['policy_rule_id']}", "#3B82F6")
                             + theme.badge(f"Judged version: v{current['incident_version']}", "#94A3B8"))
            st.markdown("**Why this severity**")
            for reason in current["severity_reasons"]:
                theme.html_block(f"<div class='sx-tl-text'>• {theme.esc(reason)}</div>")
            more = current.get("evidence_refs_total", len(current["evidence_refs"])) - len(current["evidence_refs"])
            st.markdown("**Evidence the assessment cites**")
            theme.html_block("".join(theme.chip(r) for r in current["evidence_refs"])
                             + (f" <span class='sx-muted'>… and {more:,} more</span>" if more > 0 else ""))
        _triage(current)
        _risk(current)
    with c2:
        with st.container(border=True):
            rs = current["review_summary"]
            st.markdown("**Recommendations (advice only, nothing is executed)**")
            theme.html_block(theme.badge(f"{rs['pending']} pending", "#EAB308")
                             + theme.badge(f"{rs['approved']} approved", "#22C55E")
                             + theme.badge(f"{rs['rejected']} rejected", "#EF4444"))
            for rec in current["recommendations"]:
                why = rec.get("reason") or ""
                theme.html_block(f"<div class='sx-rec'><div class='sx-rec-action'>{theme.esc(rec['action'])}</div>"
                                 + (f"<div class='sx-rec-reason'>{theme.esc(why)}</div>" if why else "")
                                 + f"<div>{theme.decision_badge(rec['review_decision'])}</div></div>")
    b1, b2, b3 = st.columns(3)
    if current["recommendations"] and b1.button("Review the recommendations", key="inc-to-review"):
        nav.go("reviews", review_assessment=current["message_id"])
    if b2.button("ATT&CK and Kill Chain view", key="inc-to-fw"):
        nav.go("frameworks", incident_id=incident_id)
    if b3.button("Generate & view report", key="inc-to-report", type="primary"):
        try:
            _, report = client().post("/api/reports", {"assessment_id": current["message_id"]})
            st.session_state["report_id"] = report["request_id"]
            st.session_state["rep-flash"] = f"Report generated by the Reporting Agent for {incident_id}."
            nav.go("reports")
        except ApiError as exc:
            theme.banner(f"Report not generated: {exc.detail}", "error")
    outdated = [a for a in inc["assessments"] if not a["is_current"]]
    if outdated:
        st.caption("Earlier versions were assessed as: "
                   + ", ".join(f"v{a['incident_version']} {a['severity']} ({a['policy_rule_id']})" for a in outdated))


def _ask(incident_id: str, inc: dict) -> None:
    """Retrieval-augmented questions about this incident (advisory; cited and checked in code)."""
    status, error = assistant.assistant_status()
    if error:
        theme.empty(error)
        return
    if not status["installed"]:
        theme.empty("The assistant needs its optional dependencies: pip install -r requirements-rag.txt")
        return
    theme.banner("Answers come only from this incident's stored evidence and the ATT&CK / playbook notes. "
                 "Every claim cites a passage and is checked in code; claims that fail are withheld. The "
                 "assistant cannot change the incident, its severity or a review.", "info")
    if not status["llm_configured"]:
        st.caption("Shows the most relevant evidence. How to turn on written answers is on the Ask SentinelAI page.")
    if inc["status"] != "open":
        theme.empty("This incident is closed; ask about the incident that absorbed it.")
        return
    examples = ["Which hosts are involved and why are the alerts linked?", "Why is the severity what it is?",
                "What does the suggested technique mean and what should I check?",
                "Which other incidents involve the same hosts?", "What evidence is missing?"]
    pick = st.selectbox("Example questions", ["(write your own)"] + examples, key=f"ask-ex-{incident_id}")
    question = st.text_input("Question", value="" if pick == "(write your own)" else pick, max_chars=500,
                             key=f"ask-q-{incident_id}-{pick}")
    if not st.button("Ask", key=f"ask-go-{incident_id}") or not question.strip():
        return
    with st.spinner("Retrieving evidence and checking the answer…"):
        result, error = assistant.ask(question, incident_id)
    if error:
        theme.banner(error, "error")
        return
    assistant.render_result(result)


TRIAGE_COLORS = {1: "#EF4444", 2: "#EAB308", 3: "#94A3B8"}


def _triage(current: dict) -> None:
    """Advisory triage of the assessment, when the run produced one (model estimate, not a verdict)."""
    triage = current.get("triage")
    if not triage:
        return
    with st.container(border=True):
        share = triage.get("expected_attack_share")
        theme.html_block(
            theme.badge(f"Triage priority P{triage['priority']}", TRIAGE_COLORS.get(triage["priority"], "#94A3B8"))
            + theme.badge(triage["assessment"].replace("_", " "), "#A78BFA")
            + (theme.badge(f"Expected attack share {share['estimate']:.0%} "
                           f"({share['low']:.0%}-{share['high']:.0%})", "#22D3EE") if share else ""))
        st.caption("Model estimate from calibrated alert scores. It orders the queue; it does not change the "
                   "severity above and is not a confirmed finding.")
        for reason in triage.get("reasons", []):
            label, color = KIND_LABELS.get(reason["kind"], ("Model estimate", "#A78BFA"))
            if reason["kind"] == "model_estimate":
                label, color = "Model estimate", "#A78BFA"
            theme.html_block(theme.badge(label, color)
                             + f"<span class='sx-tl-text'>{theme.esc(reason['text'])}</span> "
                             + "".join(theme.chip(r) for r in reason.get("evidence_refs", [])[:3]))


RISK_COLORS = {"confirmed_malicious": "#EF4444", "high_confidence_suspicious": "#F97316",
               "insufficient_evidence": "#EAB308", "unclassified": "#94A3B8"}


def _risk(current: dict) -> None:
    """Uncertainty-aware risk, when the run produced one: kept apart from severity."""
    risk = current.get("risk")
    if not risk:
        return
    with st.container(border=True):
        theme.html_block(
            theme.badge(risk["category"].replace("_", " "), RISK_COLORS.get(risk["category"], "#94A3B8"))
            + theme.badge(f"Evidence confidence: {risk['evidence_confidence']}", "#22D3EE")
            + theme.badge(f"Potential impact: {risk['potential_impact']}", "#A78BFA"))
        st.caption("How strongly independent sensors agree, and what the activity would mean if real. "
                   "Missing telemetry is shown as insufficient evidence, never as low risk. Severity above is "
                   "the policy decision and is not changed by this.")
        for reason in risk.get("reasons", []):
            label, color = KIND_LABELS.get(reason["kind"], ("Model estimate", "#A78BFA"))
            theme.html_block(theme.badge(label, color)
                             + f"<span class='sx-tl-text'>{theme.esc(reason['text'])}</span> "
                             + "".join(theme.chip(r) for r in reason.get("evidence_refs", [])[:3]))


KIND_LABELS = {
    "observed_fact": ("Observed fact", "#E2E8F0"),
    "verified_detection": ("Verified detection evidence", "#22D3EE"),
    "model_observation": ("Model observation (not an alert)", "#A78BFA"),
    "statistical_deviation": ("Statistical deviation", "#F472B6"),
    "hypothesis": ("Hypothesis to check", "#EAB308"),
    "analyst_conclusion": ("Analyst conclusion", "#22C55E"),
}


def _signal_count(incident_id: str, version: int) -> str:
    """The Investigation Agent's anomaly signals for this version (model observations, not support)."""
    try:
        total = client().get(f"/api/incidents/{incident_id}/signals", version=version, limit=1).get("total", 0)
    except ApiError:
        return "not available"
    return (f"{total:,} (model observations only: they map no technique and do not change the severity; "
            "see Detection Agent → Behavioural signals)") if total else "none"


def _investigation(incident_id: str, version: int) -> None:
    """The structured investigation workflow: every statement labelled by what kind of knowledge it is."""
    inv = fetch(f"/api/incidents/{incident_id}/investigation", version=version)
    theme.banner("Each statement says what it is: observed facts and verified detections come from stored "
                 "alerts; model observations and deviations come from the label-free behavioural baseline and "
                 "are not alerts; hypotheses are things to check, not conclusions.", "info")
    concl = inv.get("conclusion")
    if concl:
        with st.container(border=True):
            theme.html_block(theme.badge("Workflow summary (not an analyst decision)", "#EAB308")
                             + theme.badge(f"Uncertainty: {concl['uncertainty']}", "#94A3B8") + "<br>"
                             + theme.esc(concl["statement"]) + "<br><span class='sx-muted'>Why uncertain: "
                             + theme.esc("; ".join(concl["uncertainty_reasons"])) + "</span>")
    la, lf = inv.get("linked_alerts", {}), inv.get("linked_findings", {})
    if la:
        theme.kv([("Linked alerts", f"{la['stored']:,} stored of {la['referenced']:,} referenced"
                   + (f" ({la['missing']:,} missing from the store)" if la["missing"] else "")),
                  ("Linked findings", ("findings file not available" if not lf.get("available") else
                                       f"{lf['on_incident_hosts']} on incident hosts, {lf['on_peer_hosts']} on peers; "
                                       f"links {lf['links_by_relation'] or 'none'} (strength {lf['links_by_level'] or 'n/a'})"))])
    sections = [("Observed facts", "observed_facts"), ("Existing detection explanations", "verified_detection_evidence"),
                ("Behavioural findings near this incident", "model_observations"),
                ("Observations no alert explains", "unexplained_observations"),
                ("Repeated behaviour", "repeated_behaviour"), ("Conflicting evidence", "conflicting_evidence"),
                ("Across hosts and time", "cross_host_and_time"), ("Hypotheses", "hypotheses"),
                ("Statistical deviations", "statistical_deviations"), ("Analyst conclusions", "analyst_conclusions")]
    for title, key in sections:
        items = inv.get(key) or []
        theme.section(f"{title} ({len(items)})")
        if not items:
            theme.empty("Nothing here.")
            continue
        for s in items[:20]:
            label, color = KIND_LABELS.get(s["kind"], (s["kind"], "#64748B"))
            refs = f" <span class='sx-muted'>· {s['evidence_refs_total']:,} evidence ref(s)</span>" \
                if s.get("evidence_refs_total") else ""
            check = f"<br><span class='sx-muted'>Check: {theme.esc(s['check'])}</span>" if s.get("check") else ""
            counter = (f"<br><span class='sx-muted'>Against: {theme.esc('; '.join(s['counter_evidence']))}</span>"
                       if s.get("counter_evidence") else "")
            theme.html_block(theme.badge(label, color) + " " + theme.esc(s["statement"]) + refs + check + counter)
    tl = inv.get("timeline")
    if tl:
        theme.section(f"Timeline ({tl['events_total']} events{', alerts grouped per 15 min' if tl['grouped'] else ''})")
        st.caption(tl["order_note"])
        st.dataframe(pd.DataFrame([{
            "time": e["time"], "type": e["type"], "evidence type": e["evidence_type"], "host": e.get("host") or
            ", ".join(e.get("hosts", {})), "what": e.get("finding_id") or e.get("alert_id") or
            ", ".join(f"{k} ({v})" for k, v in e.get("alert_types", {}).items()),
            "alerts / flows": e.get("alerts") or e.get("flows") or 1} for e in tl["events"]]),
            hide_index=True, use_container_width=True, height=260)
    ind = inv.get("attack_indicators")
    if ind:
        theme.section("Attack indicators (from detections and the incident's mapper, not from findings)")
        theme.kv([("Rules fired", ", ".join(f"{k} ({v:,})" for k, v in ind["rules_fired"].items()) or "none"),
                  ("Top destination ports", ", ".join(f"{k} ({v:,})" for k, v in ind["top_destination_ports"].items())),
                  ("Destinations", f"{ind['distinct_destination_hosts']:,} hosts, {ind['distinct_destination_ports']:,} ports"),
                  ("Mapper candidates", ", ".join(f"{t.get('technique_id')} ({t.get('support')})"
                                                  for t in ind["candidate_techniques"]) or "none")])
    tel = inv.get("telemetry")
    if tel:
        theme.section("Telemetry available to this investigation")
        theme.html_block(" ".join(theme.badge(k.replace("_", " "), "#22C55E" if v["available"] else "#64748B")
                                  for k, v in tel.items())
                         + "<br><span class='sx-muted'>Grey sources are not in this dataset; nothing is inferred "
                           "for them.</span>")
    theme.section("Missing evidence")
    for m in inv["missing_evidence"]:
        theme.html_block("• " + theme.esc(m))
    conf = inv["confidence"]
    theme.section("Confidence and uncertainty")
    theme.kv([("Link confidence (how firmly the alerts are linked, not whether it is an attack)", str(conf["incident_confidence"])),
              ("LOF behavioural-finding support", conf["behavioral_support"]),
              ("Isolation Forest anomaly signals", _signal_count(incident_id, version)),
              ("Uncertainty", "; ".join(conf["uncertainty"]) or "none recorded")])
    if inv["related_finding_ids"]:
        if st.button("Open behavioural findings", key="open-findings"):
            nav.go("findings")


# ------------------------------------------------------------------ incident-centric workspace
STEPS = ["Detection", "Investigation", "Assessment", "Report", "Human Review", "Ask SentinelAI"]
STEP_LABELS = {"Detection": "1 · Detection Agent", "Investigation": "2 · Investigation Agent",
               "Assessment": "3 · Response Agent", "Report": "4 · Reporting Agent",
               "Human Review": "5 · Human Review", "Ask SentinelAI": "Ask SentinelAI"}
# Earlier single-level views, so links and saved selections still land on the right place.
LEGACY_STEPS = {"Story": ("Investigation", "Story"), "Relationships": ("Investigation", "Relationships"),
                "Reasoning": ("Investigation", "Reasoning"), "Correlated telemetry": ("Detection", "Correlated telemetry"),
                "Behavioural signals (Isolation Forest)": ("Detection", "Behavioural signals (Isolation Forest)"),
                "Alerts & evidence": ("Detection", "Alerts & evidence")}
DETECTION_VIEWS = ["Alerts & evidence", "Behavioural signals (Isolation Forest)", "Correlated telemetry"]
INVESTIGATION_VIEWS = ["Story", "Investigation", "Relationships", "Reasoning", "ATT&CK & Kill Chain", "Versions"]


def _optional(path: str, **params):
    """GET that never stops the page (for the workflow strip); None when unavailable."""
    try:
        return client().get(path, **params)
    except ApiError:
        return None


def _agent_workflow(inc: dict, current: dict | None, incident_id: str) -> None:
    """Detection → Investigation → Response → Reporting → Human review, from stored records only."""
    techniques = inc["candidate_techniques"]
    strong = sum(t["support"] == "strong" for t in techniques)
    hosts = inc["entities"].get("ips", [])
    contain = _optional(f"/api/incidents/{incident_id}/containment") or {}
    actions = contain.get("items", [])
    by_status = Counter(a["status"] for a in actions)
    reports_all = (_optional("/api/reports") or {}).get("items", [])
    mine = [r for r in reports_all if r["incident_id"] == incident_id]
    generated = [r for r in mine if r["generated"]]
    rs = current["review_summary"] if current else None
    response_value = f"{current['severity']} · {current['policy_rule_id']}" if current else "No assessment"
    response_note = (", ".join(f"{n} {s}" for s, n in by_status.items()) + " action(s)") if actions \
        else "no containment action recorded"
    theme.agent_strip([
        ("Detection Agent", f"{inc['alert_count']:,} alerts", f"{len(hosts)} host(s) / IP(s) in the evidence",
         "#22D3EE"),
        ("Investigation Agent", f"v{inc['version']} · link confidence {inc['confidence']}",
         f"{len(techniques)} possible technique(s), {strong} strong · {len(inc['stage_hypotheses'])} stage(s)",
         "#3B82F6"),
        ("Response Agent", response_value, response_note,
         theme.SEVERITY_COLORS.get(current["severity"] if current else None, "#475569")),
        ("Reporting Agent", f"{len(generated)} report(s)" if generated else "No report yet",
         f"latest {theme.fmt_ts(generated[-1]['generated_at'])}" if generated else
         (f"{len(mine)} requested, not generated" if mine else "generate one in the Reporting Agent tab"), "#22C55E"),
        ("Human Review", f"{rs['pending']} pending" if rs else "Nothing to review",
         f"{rs['approved']} approved · {rs['rejected']} rejected" if rs else "no recommendation recorded", "#EAB308"),
    ])


def _detection_tab(inc: dict, incident_id: str, version: int) -> None:
    st.caption("Detection Agent: the alerts grouped into this incident, down to their original flows, and the "
               "detection evidence around them.")
    view = tabs("inc-det", DETECTION_VIEWS)
    if view == "Behavioural signals (Isolation Forest)":
        _behavioral_signals(incident_id, version)
    elif view == "Correlated telemetry":
        _correlated_evidence(incident_id, version)
    else:
        _alerts_and_evidence(inc, incident_id, version)


def _investigation_tab(inc: dict, incident_id: str, version: int, timeline: dict, graph: dict,
                       version_history: dict) -> None:
    st.caption("Investigation Agent: how the alerts were correlated, the timeline, the relationships between "
               "hosts and the possible ATT&CK techniques and Kill Chain stages (hypotheses, not confirmations).")
    view = tabs("inc-inv", INVESTIGATION_VIEWS)
    if view == "Investigation":
        _investigation(incident_id, version)
    elif view == "Relationships":
        _relationships(inc, graph)
    elif view == "Reasoning":
        _reasoning(inc, graph)
    elif view == "ATT&CK & Kill Chain":
        frameworks.render(incident_id=incident_id, embedded=True)
    elif view == "Versions":
        _version_progression(version_history)
    else:
        _story(inc, timeline)


def _response_tab(inc: dict, current: dict | None, incident_id: str) -> None:
    st.caption("Response Agent: severity assessment and its reasons, the recommendations, and the containment "
               "actions it took (targets, status, approval and undo).")
    _assessment(inc, current, incident_id)
    theme.section("Containment actions for this incident")
    containment.render(incident_id=incident_id, embedded=True)


def _why(incident_id: str) -> None:
    """The plain-language explanation the Live Monitor also shows (sentinelai/platform/explain.py)."""
    with st.expander("Why did this happen?"):
        data = _optional(f"/api/incidents/{incident_id}/explain")
        if not data:
            theme.empty("No explanation is available for this incident.")
            return
        for item in data["sections"]:
            theme.qa(item["question"], theme.esc(item["answer"]) + "".join(
                f"<div class='sx-muted'>• {theme.esc(fact)}</div>" for fact in item["facts"]))


def render(embedded: bool = False) -> None:
    sys_info = system()
    if not embedded:
        theme.header("Incident Investigation",
                     "One incident at a time: what happened, when, which hosts, why the alerts are linked, "
                     "and what to check next.")
        theme.demo_banner(sys_info)

    incidents = fetch("/api/incidents")["items"]
    if not incidents:
        theme.empty("No incidents stored yet.")
        return
    c1, c2 = st.columns([3, 1])
    with c1:
        incident_id = incident_picker(incidents)
    summary = next(i for i in incidents if i["incident_id"] == incident_id)
    versions = summary["versions_available"]
    with c2:
        version = st.selectbox("Version", list(reversed(versions)), key=f"ver-{incident_id}",
                               format_func=lambda v: f"v{v} (latest)" if v == versions[-1] else f"v{v}")
    inc = fetch(f"/api/incidents/{incident_id}", version=version, compact="true")
    version_history = fetch(f"/api/incidents/{incident_id}/versions")
    current = inc["current_assessment"]
    timeline = fetch(f"/api/incidents/{incident_id}/timeline", version=version, max_events=MAX_EVENTS)
    graph = fetch(f"/api/incidents/{incident_id}/graph", version=version)

    if not inc["is_latest_version"]:
        theme.banner(f"You are viewing version {version}. The latest version is {inc['latest_version']}; "
                     "severity and recommendations below belong to the latest version.", "info")

    _agent_workflow(inc, current, incident_id)
    with st.container(border=True):
        hosts = inc["entities"].get("ips", [])
        # Most alerted hosts first (graph nodes carry alert counts); then the rest of the evidence IPs.
        ranked = [n["id"] for n in sorted((n for n in graph.get("nodes", []) if n.get("alerts")),
                                          key=lambda n: -n["alerts"])]
        hosts = list(dict.fromkeys([h for h in ranked if h in hosts] + hosts))
        theme.html_block(
            f"<span style='font-size:1.2rem;font-weight:650'>{theme.esc(inc['incident_id'])}</span> "
            f"<span class='sx-muted'>version {inc['version']} · {theme.esc(inc['status'])} · "
            f"network {theme.esc(inc['network'])}</span><br>"
            + theme.severity_badge(current["severity"] if current else None)
            + theme.badge(f"Link confidence: {inc['confidence']}", "#94A3B8")
            + theme.badge(f"Evidence: {_evidence_strength(inc)}", _support_color(
                max((f["support"] for f in inc["candidate_techniques"] + inc["stage_hypotheses"]),
                    key=lambda s: SUPPORT_RANK.get(s, 0), default=None)))
            + theme.badge(f"{inc['alert_count']:,} alerts", "#3B82F6")
            + theme.badge("Possible incident, not confirmed", "#EAB308")
            + "<div class='sx-muted' style='margin-top:.3rem'>Affected hosts / IPs: "
            + ("".join(theme.chip(h) for h in hosts[:12]) or "not recorded")
            + (f" … and {len(hosts) - 12} more" if len(hosts) > 12 else "") + "</div>")
        st.write("")
        _five_questions(inc, current, timeline, graph)

    st.button("Ask SentinelAI about this incident", key=f"open-ask-{incident_id}",
              on_click=_select_incident_view, args=("Ask SentinelAI",))
    legacy = LEGACY_STEPS.get(st.session_state.get("inc-step"))
    if legacy:                                  # e.g. "Story" from an older link: open its agent tab
        st.session_state["inc-step"] = legacy[0]
        st.session_state["inc-det" if legacy[0] == "Detection" else "inc-inv"] = legacy[1]
    _why(incident_id)
    step = tabs("inc-step", STEPS, format_func=STEP_LABELS.get)
    if step == "Detection":
        _detection_tab(inc, incident_id, version)
    elif step == "Investigation":
        _investigation_tab(inc, incident_id, version, timeline, graph, version_history)
    elif step == "Report":
        st.caption("Reporting Agent: the Markdown report of this incident's current assessment.")
        reports.render(incident_id=incident_id, embedded=True)
    elif step == "Human Review":
        st.caption("Human review: approve or reject each recommendation; decisions are recorded with your name and "
                   "comment, and nothing is executed.")
        reviews.render(incident_id=incident_id, embedded=True)
    elif step == "Ask SentinelAI":
        _ask(incident_id, inc)
    else:
        _response_tab(inc, current, incident_id)
