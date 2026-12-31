"""Page 2: attack activity and detection: what the Detection Agent flagged, how confident
it was, which hosts are involved, the alerts with their original flows, and (separately,
from the offline evaluation) how well the detector does against ground truth."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.dashboard import nav, theme
from sentinelai.dashboard.views.common import client, fetch, system
from sentinelai.dashboard.client import ApiError

DETECTORS = ["All", "hybrid", "rf", "rules", "context", "ids"]
METHOD_NAMES = {"hybrid": "Random Forest + rule", "rf": "Random Forest", "rules": "Rule", "ids": "IDS",
                "context": "Host context (second stage)"}
SEVERITIES = ["All", "Critical", "High", "Medium", "Low", "Not in an incident"]
PAGE_SIZE = 100


def _table(items: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([{
        "Alert": a["message_id"],
        "First seen (UTC)": theme.fmt_ts(a["first_seen"]),
        "Alert type": a["kind"],
        "RF score": a["rf_score"],
        "Detected by": METHOD_NAMES.get(a["detector"], a["detector"]),
        "Source": theme.fmt_ip(a["src_ip"] or a["host_ip"]),
        "Destination": theme.fmt_ip(a["dst_ip"]) + ("" if a["dst_port"] is None else f" : {a['dst_port']}"),
        "Incident": ", ".join(a["incident_ids"]) or "not in an incident",
        "Incident severity": a["incident_severity"] or "-",
    } for a in items])


def _score_chart(rows: list[dict]) -> alt.Chart:
    df = pd.DataFrame(rows, columns=["low", "high", "detector", "alerts"])
    df["method"] = df["detector"].map(lambda d: METHOD_NAMES.get(d, d))
    return alt.Chart(df).mark_bar().encode(
        x=alt.X("low:Q", title="Random Forest score", scale=alt.Scale(domain=[0, 1])),
        x2="high:Q",
        y=alt.Y("alerts:Q", title="Alerts", stack=True),
        color=alt.Color("method:N", title="Detected by",
                        scale=alt.Scale(domain=[METHOD_NAMES[k] for k in theme.METHOD_COLORS],
                                        range=list(theme.METHOD_COLORS.values())),
                        legend=alt.Legend(orient="bottom")),
        tooltip=[alt.Tooltip("low:Q", title="from"), alt.Tooltip("high:Q", title="to"), "method:N", "alerts:Q"],
    ).properties(height=230, width="container")


def _hosts_chart(rows: list[dict], title: str) -> alt.Chart:
    # Explicit types everywhere: Altair cannot guess them for an empty table, and live data starts empty.
    df = pd.DataFrame([{"ip": str(r["ip"]), "alerts": r["alerts"]} for r in rows or []
                       if isinstance(r, dict) and r.get("ip") and isinstance(r.get("alerts"), (int, float))],
                      columns=["ip", "alerts"])
    return alt.Chart(df).mark_bar(color=theme.CHART_COLORS[1], height=14).encode(
        x=alt.X("alerts:Q", title=title), y=alt.Y("ip:N", sort="-x", title=None, axis=alt.Axis(labelOverlap=False)),
        tooltip=[alt.Tooltip("ip:N", title="address"), alt.Tooltip("alerts:Q", title="alerts")]).properties(height=230, width="container")


def _activity(stats: dict, detection: dict) -> None:
    c1, c2 = st.columns(2)
    with c1:
        theme.section("Random Forest score of every alert")
        if detection["score_histogram"]:
            st.altair_chart(_score_chart(detection["score_histogram"]))
            st.caption("The score is the forest's averaged attack probability (the mean of its trees' "
                       "probabilities). It is not a calibrated probability and 1.00 is not certainty. "
                       "Rule-only alerts sit below the model's threshold.")
        else:
            theme.empty("No scored alerts.")
    with c2:
        theme.section("Alert activity over time")
        if stats["alert_activity"]["items"]:
            df = pd.DataFrame(stats["alert_activity"]["items"])
            df["start"] = pd.to_datetime(df["start"], format="ISO8601")
            st.altair_chart(alt.Chart(df).mark_bar(color=theme.CHART_COLORS[0]).encode(
                x=theme.utc_axis("start:T", "Time (UTC)"), y=alt.Y("alerts:Q", title="Alerts"),
                tooltip=[alt.Tooltip("utcyearmonthdatehoursminutes(start):T", format="%Y-%m-%d %H:%M",
                                     title="period start (UTC)"), "alerts:Q"]).properties(
                height=230, width="container"))
    for col, name, rows, title in zip(st.columns(2), ("Busiest sources", "Busiest destinations"),
                                      (detection["top_sources"], detection["top_targets"]),
                                      ("Alerts sent", "Alerts received")):
        with col:
            theme.section(name)
            if rows:
                st.altair_chart(_hosts_chart(rows, title))
            else:                               # a live capture before its first alert
                theme.empty("No alerts yet.")


def _fusion_and_curves(data: dict) -> None:
    """Training against test results, the ROC curve and the ways to combine RF and rules (outputs/fusion)."""
    if data.get("train_validation_test"):
        theme.section("Random Forest: training, validation and test")
        df = pd.DataFrame(data["train_validation_test"])
        df = df[~((df["model"] == "fitted on train") & (df["split"] == "training (seen)"))]
        st.dataframe(df[["split", "network", "precision", "recall", "f1", "f1_weighted", "false_positive_rate",
                         "tp", "fp", "fn", "tn"]].round(3), hide_index=True)
        st.caption("Training rows were seen while fitting, so they are almost perfect by construction. Only the rows "
                   "from unseen networks say how well the model generalises.")
    if data.get("roc_points"):
        theme.section("ROC curve on the test networks")
        df = pd.DataFrame(data["roc_points"])
        df = df[(df["scope"] == "ALL TEST") & (df["model"] == "Random Forest")]
        auc = next((a["roc_auc"] for a in data["auc"] if a["scope"] == "ALL TEST" and a["model"] == "Random Forest"), None)
        line = alt.Chart(df).mark_line(color=theme.CHART_COLORS[0], strokeWidth=2, interpolate="step-after").encode(
            x=alt.X("fpr:Q", title="False-positive rate", scale=alt.Scale(domain=[0, 1])),
            y=alt.Y("tpr:Q", title="Recall (true-positive rate)", scale=alt.Scale(domain=[0, 1])),
            order="fpr:Q", tooltip=[alt.Tooltip("fpr:Q", format=".3f"), alt.Tooltip("tpr:Q", format=".3f")])
        st.altair_chart(line.properties(height=300, width="container"))
        if auc is not None:
            st.caption(f"Random Forest, all five test networks together: area under the curve {auc:.3f}.")
    if data.get("fusion_selection"):
        theme.section("Combining the Random Forest and the rules (non-test networks, one held out at a time)")
        df = pd.DataFrame(data["fusion_selection"])
        st.dataframe(df[["method", "russellmitchell", "shaw", "santos", "mean_f1", "mean_precision", "mean_recall"]]
                     .round(3), hide_index=True)
        st.caption("F1 on each held-out network. The agent keeps RF OR rules unless another method beats it here.")
    if data.get("fusion_test"):
        theme.section("The same methods on the test networks (for information, not used to choose)")
        df = pd.DataFrame(data["fusion_test"])
        df = df[df["network"] == "ALL TEST"]
        st.dataframe(df[["method", "precision", "recall", "f1", "f2", "f1_weighted", "false_positive_rate"]].round(3),
                     hide_index=True)


def held_out() -> None:
    """The trained model on recorded networks it never saw. The same in Demo and Live Mode; never fixture numbers."""
    data = fetch("/api/evaluation")["held_out"]
    rows = pd.DataFrame(data["per_network"] or [])
    theme.section("Detection results on unseen networks")
    if rows.empty:
        theme.empty("Not evaluated on this computer. Run: python scripts/evaluate_detection.py (needs the AIT feature files).")
        return
    manifest = data["manifest"] or {}
    total = rows[rows["network"] == "ALL TEST"].set_index("approach")
    deployed = manifest.get("deployed_policy") if manifest.get("deployed_policy") in total.index else next(
        (a for a in total.index if a.startswith("Hybrid OR")), total.index[0])
    names = {deployed: "Detection Agent (forest or rules)"}
    for a in total.index:
        if a not in names:
            names[a] = ("Until 31 Dec 2026: " + ("rules" if a.startswith("Rules") else "forest or rules") if "until 31 Dec" in a else
                        "Random Forest alone" if a.startswith("RF no IP") else "Rules alone" if a.startswith("Rules") else
                        "Forest and rules agree" if a.startswith("Hybrid AND") else a)
    st.caption(f"{manifest.get('test_flows', int(total.iloc[0][['tp', 'fp', 'fn', 'tn']].sum())):,} recorded flows of five "
               "simulated company networks (AIT): fox, harrison, wardbeck, wheeler, wilson. They were never used for training "
               "or tuning. Your own live traffic has no labels, so no accuracy can be stated for it."
               + (f" Measured {manifest['created_at'][:10]}." if manifest else ""))
    if manifest and not manifest.get("model_is_deployed"):
        theme.banner("These results were measured with another model file than the one installed here. Run "
                     "python scripts/evaluate_detection.py to measure this one.", "warn")
    pick = st.selectbox("Detector", list(names), format_func=names.get, key="eval-held-approach")
    row = total.loc[pick]
    for column, (label, key, note) in zip(st.columns(5), (
            ("Accuracy", "accuracy", "all flows judged correctly"), ("Precision", "precision", "alerts that are real attacks"),
            ("Recall", "recall", "attack flows found"), ("F1", "f1", "balance of the two"),
            ("False-positive rate", "false_positive_rate", "normal flows flagged"))):
        with column:
            theme.metric(label, f"{row[key]:.1%}" if key != "f1" else f"{row[key]:.3f}", note)
    left, right = st.columns([2, 3])
    with left:
        theme.section("Confusion matrix")
        st.dataframe(pd.DataFrame({"Predicted normal": [f"{int(row['tn']):,}", f"{int(row['fn']):,}"],
                                   "Predicted attack": [f"{int(row['fp']):,}", f"{int(row['tp']):,}"]},
                                  index=["Actually normal", "Actually attack"]))
    with right:
        theme.section("Per network")
        nets = rows[(rows["approach"] == pick) & (rows["network"] != "ALL TEST")]
        st.dataframe(nets[["network", "accuracy", "precision", "recall", "f1", "false_positive_rate"]].round(3), hide_index=True)
    theme.section("All detectors")
    st.dataframe(total.rename(index=names)[["accuracy", "precision", "recall", "f1", "false_positive_rate", "tp", "fp", "fn", "tn"]]
                 .reset_index().rename(columns={"approach": "detector"}).round(3), hide_index=True)
    st.caption("Wardbeck shows the model's limit: more than half of its alerts there are false. Accuracy looks high because most "
               "flows are normal, so read precision and recall first.")
    if fox := data.get("fox_replay"):
        _fox(fox)
    c1, c2 = st.columns(2)
    for column, title, key, first, prefix in ((c1, "Recall per attack step", "recall_per_attack", "attack_label", "recall "),
                                              (c2, "Where false positives come from", "false_positives_by_type", "benign_label",
                                               "false positives ")):
        frame = pd.DataFrame(data[key] or [])
        if not frame.empty and prefix + pick in frame.columns:
            with column:
                theme.section(title)
                value = prefix.strip()
                frame = frame[[first, "flows", prefix + pick]].rename(columns={prefix + pick: value})
                frame = frame[frame[value] > 0].sort_values(value, ascending=False) if value != "recall" else frame
                st.dataframe(frame.round(3), hide_index=True, height=320)


def _fox(fox: dict) -> None:
    before, after = fox["before"], fox["after"]
    theme.section("FOX replay: recorded AIT data, before and after the audit")
    big = lambda x: max(x["incidents"], key=lambda i: i["alerts"])  # noqa: E731
    rows = [("Alerts", f"{before['alerts']:,}", f"{after['alerts']:,}"),
            ("Attack flows found", f"{before['metrics']['tp']:,}", f"{after['metrics']['tp']:,}"),
            ("False alarms", f"{before['metrics']['fp']:,}", f"{after['metrics']['fp']:,}"),
            ("Missed attack flows", f"{before['metrics']['fn']:,}", f"{after['metrics']['fn']:,}"),
            ("Precision", f"{before['metrics']['precision']:.2%}", f"{after['metrics']['precision']:.2%}"),
            ("Recall", f"{before['metrics']['recall']:.2%}", f"{after['metrics']['recall']:.2%}"),
            ("False-positive rate", f"{before['metrics']['false_positive_rate']:.2%}", f"{after['metrics']['false_positive_rate']:.2%}"),
            ("Largest incident", f"{big(before)['alerts']:,} alerts, {big(before)['severity']}",
             f"{big(after)['alerts']:,} alerts, {big(after)['severity']}")]
    st.dataframe(pd.DataFrame(rows, columns=["", "Before", "After"]), hide_index=True)
    st.caption(f"{fox['dataset']}. {after['attack_flows']:,} of its {after['flows']:,} flows really are attack traffic: one host scans "
               f"the whole network. {after['bursts']} bursts of alerts share that host, so one incident is right. No alert is "
               "counted twice.")


def _evaluation() -> None:
    data = fetch("/api/evaluation")
    demo = bool(data.get("demonstration"))
    if demo:
        theme.banner("Demo numbers only, to show how the evaluation works. They are not the trained "
                     "Random Forest's performance; the held-out results above are.", "demo")
    else:
        theme.banner("Evaluation only. These results compare the detector with AIT's ground-truth labels from the "
                     "offline evaluation scripts. The agents never read labels.", "info")
    if not data["available"]:
        theme.empty("Not evaluated: no evaluation outputs were found.")
        return
    per_network = pd.DataFrame(data["per_network"]) if data["per_network"] else pd.DataFrame()
    metric_cols = [c for c in ("accuracy", "precision", "recall", "f1", "false_positive_rate")
                   if c in per_network.columns]
    if data["comparison"]:
        theme.section("Detection approaches on the five unseen test networks")
        df = pd.DataFrame(data["comparison"])
        st.dataframe(df[["approach", "precision", "recall", "f1", "false_positive_rate", "tp", "fp", "fn", "tn"]]
                     .round(3), hide_index=True)
    elif not per_network.empty:
        # scripts/evaluate_detection.py: one row per approach for all five test networks together
        theme.section("Demo flows (all 32 together)" if demo else
                      "Detection approaches on the five unseen test networks (all test flows together)")
        total = per_network[per_network["network"] == "ALL TEST"]
        st.dataframe(total[["approach", *metric_cols, "tp", "fp", "fn", "tn"]].round(4), hide_index=True)
        if demo:
            st.caption("Each metric is computed from the confusion matrix below (accuracy = (TP+TN)/all, "
                       "precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2PR/(P+R), FPR = FP/(FP+TN)).")
        else:
            st.caption("From outputs/evaluation/confusion_per_network.csv (scripts/evaluate_detection.py): the saved "
                   "Random Forest bundle and its stored thresholds scored once on fox, harrison, wardbeck, wheeler "
                       "and wilson. Nothing was retrained or re-tuned. Hybrid OR is the deployed Detection Agent "
                       "(alert when the forest OR a rule fires).")
        theme.section("Confusion matrix (all test flows)")
        approaches = list(total["approach"])
        pick = st.selectbox("Approach", approaches, key="eval-cm-approach")
        row = total[total["approach"] == pick].iloc[0]
        st.dataframe(pd.DataFrame({"Predicted normal": [int(row["tn"]), int(row["fn"])],
                                   "Predicted attack": [int(row["fp"]), int(row["tp"])]},
                                  index=["Actual normal", "Actual attack"]))
        theme.section("Per test network")
        net_pick = st.selectbox("Approach ", approaches, key="eval-net-approach")
        nets = per_network[(per_network["approach"] == net_pick) & (per_network["network"] != "ALL TEST")]
        st.dataframe(nets[["network", *metric_cols, "tp", "fp", "fn", "tn"]].round(4), hide_index=True)
        per_network = pd.DataFrame()          # shown above; skip the generic table below
    _fusion_and_curves(data)
    if data["model_families_lono"]:
        theme.section("Model families: leave-one-network-out on the non-test networks (used to choose)")
        df = pd.DataFrame(data["model_families_lono"])
        st.dataframe(df[["candidate", "threshold", "mean_f1", "std_f1", "mean_pr_auc", "mean_roc_auc",
                         "fit_seconds_3_folds", "score_seconds_per_100k"]].round(3), hide_index=True)
        decision = data.get("model_family_decision") or {}
        st.caption(f"Decision rule: {decision.get('rule', 'not recorded')}. Replacement: "
                   f"{decision.get('replacement') or 'none, the deployed Random Forest stays'}.")
    if data["model_families_test"]:
        theme.section("Model families on the test networks (scored once, after the decision; for information)")
        df = pd.DataFrame(data["model_families_test"])
        st.dataframe(df[["candidate", "precision", "recall", "f1", "false_positive_rate", "pr_auc", "roc_auc",
                         "model_mb", "score_seconds_per_100k"]].round(3), hide_index=True)
    if not per_network.empty:
        theme.section("Deployed model per test network")
        df = pd.DataFrame(data["per_network"])
        df = df[df["approach"] == df["approach"].iloc[0]]
        st.dataframe(df[["network", "precision", "recall", "f1", "false_positive_rate", "tp", "fp", "fn", "tn"]]
                     .round(3), hide_index=True)
    c1, c2 = st.columns(2)
    if data["recall_per_attack"]:
        with c1:
            theme.section("Recall per attack step")
            df = pd.DataFrame(data["recall_per_attack"])
            col = next(c for c in df.columns if c.startswith("recall"))
            st.dataframe(df[["attack_label", "flows", col]].rename(columns={col: "recall"}).round(3),
                         hide_index=True, height=320)
    if data["false_positives_by_type"]:
        with c2:
            theme.section("Where false positives come from")
            df = pd.DataFrame(data["false_positives_by_type"])
            col = next(c for c in df.columns if c.startswith("false positives"))
            df = df[df[col] > 0].sort_values(col, ascending=False)
            st.dataframe(df[["benign_label", "flows", col]].rename(columns={col: "false positives"}),
                         hide_index=True, height=320)


def _alerts() -> None:
    with st.container(border=True):
        c1, c2, c3, c4 = st.columns([2, 2, 1.3, 1.3])
        q = c1.text_input("Search", placeholder="alert ID, summary, signature, host…", key="al-q")
        kind_slot = c2.empty()
        detector = c3.selectbox("Detection method", DETECTORS, key="al-det",
                                format_func=lambda d: METHOD_NAMES.get(d, d))
        severity = c4.selectbox("Incident severity", SEVERITIES, key="al-sev")
        c5, c6, c7 = st.columns([2, 2, 2.6])
        ip = c5.text_input("IP address", placeholder="source, destination or host IP", key="al-ip")
        sort = c6.selectbox("Order", ["Highest RF score first", "Newest first", "Oldest first"], key="al-sort")
        min_score = c7.slider("Minimum RF score", 0.0, 1.0, 0.0, 0.05, key="al-min")

    kind = st.session_state.get("al-kind", "All")
    page = st.session_state.get("al-page", 1)
    data = fetch("/api/alerts", q=q.strip() or None, detector=None if detector == "All" else detector,
                 ip=ip.strip() or None, min_score=min_score or None,
                 kind=None if kind == "All" else kind,
                 severity={"All": None, "Not in an incident": "none"}.get(severity, severity),
                 sort={"Highest RF score first": "score", "Newest first": "recent"}.get(sort, "time"),
                 limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE)
    kinds = ["All"] + list(data["kind_counts"])
    if kind not in kinds:
        kinds.append(kind)
    with kind_slot:
        st.selectbox("Alert type", kinds, key="al-kind",
                     format_func=lambda k: k if k == "All" else f"{k} ({data['kind_counts'].get(k, 0):,})")

    items, total = data["items"], data["total"]
    if not items and total and page > 1:     # a filter shrank the results: back to page 1
        st.session_state["al-page"] = 1
        st.rerun()
    st.caption(f"{total} alert(s) match. RF score = Random Forest output between 0 and 1. "
               "It is not a calibrated probability or an accuracy figure. An empty score means the "
               "detector produced no score; it is not a score of zero.")
    if not items:
        theme.empty("No alerts match these filters.")
        return
    pages = max(1, -(-total // PAGE_SIZE))
    if pages > 1:
        st.session_state["al-page"] = min(page, pages)
        p1, p2 = st.columns([1, 5])
        p1.number_input("Page", 1, pages, key="al-page")
        p2.caption(f"Showing {(page - 1) * PAGE_SIZE + 1:,}–{min(page * PAGE_SIZE, total):,} of {total:,}")
    st.dataframe(_table(items), hide_index=True, height=min(460, 38 + 35 * len(items)),
                 column_config={"RF score": st.column_config.ProgressColumn(
                     "RF score", min_value=0.0, max_value=1.0, format="%.3f")})

    theme.section("Alert details")
    ids = [a["message_id"] for a in items]
    if st.session_state.get("alert_id") not in ids:
        st.session_state["alert_id"] = ids[0]
    alert_id = st.selectbox("Alert", ids, key="alert_id")
    alert_detail(alert_id)


def _rule_evidence(alert: dict) -> list[str]:
    """'R-DNS-LARGE-QUERY: win5_dns_avg_bytes = 1,264 ≥ 450 (rule set fox/v1)' for each rule that
    fired, from the values and thresholds stored in the alert itself (nothing is recomputed)."""
    from sentinelai.detection.rules import RULE_DEFINITIONS
    rules = alert.get("rules") or {}
    values, thresholds = rules.get("values") or {}, rules.get("thresholds") or {}
    lines = []
    for rule_id in alert.get("rule_hits") or []:
        feature = (RULE_DEFINITIONS.get(rule_id) or {}).get("feature")
        if feature is None or feature not in values or rule_id not in thresholds:
            continue
        lines.append(f"{rule_id}: {feature} = {values[feature]:,.0f} ≥ {thresholds[rule_id]:,.0f}"
                     + (f" (rule set {rules['set_id']})" if rules.get("set_id") else ""))
    return lines


def alert_detail(alert_id: str, key_prefix: str = "al") -> None:
    """One alert, its evidence and its original flow (also used by the incident page)."""
    alert = fetch(f"/api/alerts/{alert_id}")
    c1, c2 = st.columns([3, 2])
    with c1:
        with st.container(border=True):
            theme.html_block(f"<b>{theme.esc(alert['kind'])}</b><br>"
                             + theme.badge(f"Detected by: {METHOD_NAMES.get(alert['detector'], alert['detector'])}",
                                           "#3B82F6")
                             + theme.badge(f"RF score: {theme.fmt_score(alert['rf_score'])}", "#22D3EE"))
            theme.kv([
                ("Summary", alert["summary"]),
                ("First / last seen", f"{theme.fmt_ts(alert['first_seen'])} → {theme.fmt_ts(alert['last_seen'])}"),
                ("Source", f"{theme.fmt_ip(alert['src_ip'])} : {alert['src_port'] if alert['src_port'] is not None else '-'}"),
                ("Destination", f"{theme.fmt_ip(alert['dst_ip'])} : {alert['dst_port'] if alert['dst_port'] is not None else '-'}"),
                ("Host IP", theme.fmt_ip(alert["host_ip"])),
                ("Protocol", "not recorded" if alert["protocol"] is None else str(alert["protocol"])),
                ("Hostname / user", f"{alert['hostname'] or '-'} / {alert['user'] or '-'}"),
                ("IDS source / signature", f"{alert['ids_source'] or '-'} / {alert['signature'] or '-'}"),
                ("Network", alert["network"]),
                ("Producer", alert["producer"]),
            ])
    with c2:
        with st.container(border=True):
            st.markdown("**Rule hits**")
            theme.html_block("".join(theme.chip(r) for r in alert["rule_hits"])
                             or "<span class='sx-muted'>none recorded</span>")
            evidence = _rule_evidence(alert)
            if evidence:
                st.markdown("**Rule evidence (value at detection vs threshold)**")
                for line in evidence:
                    theme.html_block(f"<div class='sx-tl-text'>• {theme.esc(line)}</div>")
            context = alert.get("context")
            if context:
                st.markdown("**Host context (second stage)**")
                theme.html_block(theme.badge(f"Context score: {theme.fmt_score(context['score'])} "
                                             f"(alerts at ≥ {context['threshold']:.2f})", "#A78BFA"))
                for f in context.get("factors", []):
                    direction = "raised" if f["effect"] > 0 else "lowered"
                    theme.html_block(f"<div class='sx-tl-text'>• {theme.esc(f['description'])} = "
                                     f"{f['value']:g} {direction} the score by {abs(f['effect']):.2f}</div>")
                st.caption("Calibrated on the validation network; past-only context of the source host. "
                           "It explains the model's score, not the attack.")
            st.markdown("**Evidence references**")
            theme.html_block("".join(theme.ref_chip(e) for e in alert["evidence"]))
            st.markdown("**Part of incident(s)**")
            if alert["incident_ids"]:
                for inc in alert["incident_ids"]:
                    st.button(
                        f"Continue to incident · {inc}",
                        key=f"{key_prefix}-open-{inc}",
                        on_click=nav.go,
                        args=("incidents",),
                        kwargs={"incident_id": inc},
                    )
            else:
                st.caption("Not linked to any incident (latest versions).")
    flows = [e["id"] for e in alert["evidence"] if e["kind"] == "flow"]
    if flows:
        with st.container(border=True):
            st.markdown(f"**Original flow** `{flows[0]}`")
            try:
                flow = client().get(f"/api/flows/{flows[0]}")
                theme.kv([(k, str(v)) for k, v in flow.items() if k != "flow_id"])
                st.caption("Feature values exactly as the Detection Agent read them (labels are not shown).")
            except ApiError as exc:
                st.caption("Not available: " + (exc.detail or "no feature file is configured."))


def render(embedded: bool = False) -> None:
    sys_info = system()
    if not embedded:
        theme.header("Activity & Detection",
                     "What the Detection Agent flagged, how confident the model was, which hosts are involved, "
                     "and each alert's original flow.")
        theme.demo_banner(sys_info)
    tab_activity, tab_alerts, tab_eval = st.tabs(["Activity", "Alerts", "Model evaluation (ground truth)"])
    with tab_activity:
        _activity(fetch("/api/stats"), fetch("/api/detection"))
    with tab_alerts:
        _alerts()
    with tab_eval:
        _evaluation()
