"""Visual identity and small UI components for the SentinelAI dashboard.

Every value placed inside custom HTML goes through esc() first, so text from
agent messages (summaries, signatures, recommendations) is always shown as text.
"""
from __future__ import annotations

import html

import streamlit as st

SEVERITY_COLORS = {
    "Critical": "#DC2626",
    "High": "#F97316",
    "Medium": "#EAB308",
    "Low": "#7C8AA0",
    "Unassessed": "#475569",
    None: "#475569",
}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Unassessed"]
SUPPORT_COLORS = {"strong": "#22D3EE", "weak": "#EAB308", "unmapped": "#64748B", "no_hypothesis": "#1F2937",
                  "reviewed": "#A78BFA", "not mapped": "#475569"}
DECISION_COLORS = {"approved": "#22C55E", "rejected": "#EF4444", "pending": "#EAB308"}
REF_STATUS = {
    "resolved": ("#22C55E", "resolved"),
    "missing": ("#EF4444", "missing"),
    "outside_incident": ("#F97316", "outside incident"),
    "not_checked": ("#64748B", "not checked"),
    "not_verified": ("#94A3B8", "rule not verified"),
}
# Restrained: blues and greys for data, colour only where it carries meaning.
CHART_COLORS = ["#22D3EE", "#3B82F6", "#94A3B8", "#6366F1", "#0EA5E9", "#475569", "#A5B4FC"]
METHOD_COLORS = {"hybrid": "#22D3EE", "rf": "#3B82F6", "rules": "#94A3B8", "ids": "#A78BFA"}

CSS = """
<style>
:root {
  --sx-bg: #0A0F1A; --sx-panel: #0F1622; --sx-panel-2: #141C2A; --sx-border: #1E293B;
  --sx-text: #E5E7EB; --sx-muted: #8B95A7; --sx-accent: #22D3EE; --sx-blue: #3B82F6;
}
html, body, [class*="css"] { font-family: "Inter", "Segoe UI", system-ui, -apple-system, Roboto, sans-serif; }
.block-container { padding-top: 4.2rem; padding-bottom: 3rem; max-width: 1440px; }
[data-testid="stSidebar"] { background: #090D16; border-right: 1px solid var(--sx-border); }
h1, h2, h3 { letter-spacing: -0.01em; }
.sx-header { margin-bottom: .9rem; padding-bottom:.7rem; border-bottom:1px solid var(--sx-border); }
.sx-header h1 { font-size:1.45rem; font-weight:650; margin:0; color:var(--sx-text); }
.sx-header p { color:var(--sx-muted); margin:.2rem 0 0 0; font-size:.88rem; }
.sx-card { background:var(--sx-panel); border:1px solid var(--sx-border); border-radius:6px;
  padding:.85rem 1rem; height:100%; }
.sx-metric-label { color:var(--sx-muted); font-size:.7rem; text-transform:uppercase; letter-spacing:.08em; }
.sx-metric-value { color:var(--sx-text); font-size:1.6rem; font-weight:650; margin-top:.1rem;
  font-variant-numeric: tabular-nums; }
.sx-metric-note { color:var(--sx-muted); font-size:.76rem; margin-top:.1rem; }
.sx-accent-bar { height:2px; border-radius:1px; margin-bottom:.6rem; }
.sx-badge { display:inline-block; padding:.08rem .5rem; border-radius:4px; font-size:.72rem;
  font-weight:600; border:1px solid; margin:0 .25rem .2rem 0; white-space:nowrap; }
.sx-chip { display:inline-block; padding:.05rem .4rem; border-radius:4px; font-size:.72rem;
  font-family: "Cascadia Mono", Consolas, monospace; background:#0B111B; border:1px solid var(--sx-border);
  color:#CBD5E1; margin:0 .25rem .25rem 0; }
.sx-banner { border-radius:6px; padding:.55rem .85rem; margin-bottom:.9rem; font-size:.86rem; border:1px solid; }
.sx-banner-demo { background:rgba(234,179,8,.07); border-color:rgba(234,179,8,.4); color:#FDE68A; }
.sx-banner-info { background:rgba(59,130,246,.07); border-color:rgba(59,130,246,.35); color:#BFDBFE; }
.sx-banner-warn { background:rgba(249,115,22,.07); border-color:rgba(249,115,22,.4); color:#FED7AA; }
.sx-banner-error { background:rgba(239,68,68,.08); border-color:rgba(239,68,68,.45); color:#FECACA; }
.sx-section { color:var(--sx-muted); font-size:.74rem; font-weight:650; text-transform:uppercase;
  letter-spacing:.09em; margin:1.3rem 0 .5rem 0; }
.sx-muted { color:var(--sx-muted); font-size:.84rem; }
.sx-empty { text-align:center; padding:1.4rem 1rem; color:var(--sx-muted); border:1px dashed var(--sx-border);
  border-radius:6px; background:rgba(15,22,34,.6); }
.sx-kc { display:grid; grid-template-columns: repeat(7, minmax(0, 1fr)); gap:.4rem; margin-bottom:.4rem; }
.sx-kc-stage { border-radius:6px; padding:.55rem .55rem; border:1px solid var(--sx-border); min-height:104px; }
.sx-kc-order { font-size:.66rem; color:var(--sx-muted); }
.sx-kc-name { font-size:.82rem; font-weight:650; color:var(--sx-text); margin:.1rem 0 .35rem 0; }
.sx-tl { position:relative; margin-left:.4rem; padding-left:1.1rem; border-left:1px solid var(--sx-border); }
.sx-tl-item { position:relative; margin-bottom:.8rem; }
.sx-tl-dot { position:absolute; left:-1.43rem; top:.32rem; width:.6rem; height:.6rem; border-radius:50%;
  background:var(--sx-accent); box-shadow:0 0 0 3px var(--sx-bg); }
.sx-tl-time { color:var(--sx-muted); font-size:.72rem; font-family: "Cascadia Mono", Consolas, monospace; }
.sx-tl-text { color:var(--sx-text); font-size:.88rem; }
.sx-kv { display:grid; grid-template-columns: 170px 1fr; gap:.28rem .8rem; font-size:.85rem; }
.sx-kv dt { color:var(--sx-muted); } .sx-kv dd { margin:0; color:var(--sx-text); word-break:break-word; }
.sx-rec { background:var(--sx-panel-2); border:1px solid var(--sx-border); border-radius:6px;
  padding:.7rem .85rem; margin-bottom:.4rem; }
.sx-rec-action { font-weight:650; color:var(--sx-text); }
.sx-rec-reason { color:var(--sx-muted); font-size:.85rem; margin-top:.2rem; }
.st-key-report-view h1 { font-size:1.45rem !important; }
.st-key-report-view h2 { font-size:1.08rem !important; color:#BFDBFE; border-bottom:1px solid var(--sx-border);
  padding-bottom:.2rem; margin-top:1.1rem; }
.st-key-report-view h3 { font-size:.96rem !important; color:#C7D2FE; }
.st-key-report-view p, .st-key-report-view li { font-size:.88rem; }
.sx-flow { display:flex; align-items:stretch; gap:0; margin:.2rem 0 .6rem 0; border:1px solid var(--sx-border);
  border-radius:6px; background:var(--sx-panel); }
.sx-flow-step { flex:1 1 0; padding:.7rem .85rem; min-width:0; }
.sx-flow-arrow { align-self:center; color:#334155; font-size:1.05rem; }
.sx-flow-num { font-size:.66rem; color:var(--sx-muted); text-transform:uppercase; letter-spacing:.08em; }
.sx-flow-name { font-size:.86rem; font-weight:600; color:var(--sx-text); margin:.1rem 0 .25rem 0; }
.sx-flow-value { font-size:1.35rem; font-weight:650; font-variant-numeric: tabular-nums; }
.sx-flow-note { color:var(--sx-muted); font-size:.74rem; margin-top:.15rem; }
.sx-run { display:flex; flex-wrap:wrap; gap:.4rem 1.6rem; font-size:.8rem; color:var(--sx-muted);
  padding:.55rem .85rem; border:1px solid var(--sx-border); border-radius:6px; background:var(--sx-panel);
  margin-bottom:.9rem; }
.sx-run b { color:var(--sx-text); font-weight:600; }
.sx-step { border:1px solid var(--sx-border); border-left:3px solid var(--sx-border); border-radius:6px;
  background:var(--sx-panel); padding:.6rem .85rem; margin-bottom:.45rem; }
.sx-step-head { display:flex; justify-content:space-between; gap:1rem; align-items:baseline; }
.sx-step-title { font-weight:650; color:var(--sx-text); font-size:.92rem; }
.sx-step-time { color:var(--sx-muted); font-size:.74rem; font-family:"Cascadia Mono", Consolas, monospace;
  white-space:nowrap; }
.sx-step-body { color:var(--sx-muted); font-size:.8rem; margin-top:.25rem; }
.sx-q { font-size:.7rem; color:var(--sx-muted); text-transform:uppercase; letter-spacing:.08em; }
.sx-a { font-size:.92rem; color:var(--sx-text); margin:.1rem 0 .6rem 0; }
/* --- unified dashboard (Demo / Live) --- */
.sx-mode { display:flex; flex-wrap:wrap; align-items:center; gap:.3rem 1rem; border-radius:6px; padding:.45rem .85rem;
  margin:0 0 .8rem 0; font-size:.82rem; border:1px solid; }
.sx-mode b { letter-spacing:.06em; }
.sx-mode-demo { background:rgba(234,179,8,.06); border-color:rgba(234,179,8,.38); color:#FDE68A; }
.sx-mode-live { background:rgba(34,211,238,.06); border-color:rgba(34,211,238,.35); color:#A5F3FC; }
.sx-mode-lab { background:rgba(168,85,247,.08); border-color:rgba(168,85,247,.45); color:#E9D5FF; }
.sx-mode span { color:var(--sx-muted); }
.sx-agents { display:grid; grid-template-columns:repeat(5, minmax(0,1fr)); gap:.4rem; margin:.3rem 0 .7rem 0; }
.sx-agent { background:var(--sx-panel); border:1px solid var(--sx-border); border-top:2px solid var(--sx-border);
  border-radius:6px; padding:.5rem .65rem; min-width:0; }
.sx-agent-name { font-size:.68rem; color:var(--sx-muted); text-transform:uppercase; letter-spacing:.07em; }
.sx-agent-value { font-size:.95rem; font-weight:650; color:var(--sx-text); margin:.1rem 0; overflow-wrap:anywhere; }
.sx-agent-note { font-size:.74rem; color:var(--sx-muted); overflow-wrap:anywhere; }
.sx-badge { max-width:100%; overflow:hidden; text-overflow:ellipsis; vertical-align:middle; }
.sx-chip { overflow-wrap:anywhere; }
.sx-flow { flex-wrap:wrap; }
.sx-flow-step { min-width:140px; }
.sx-kv { grid-template-columns: minmax(120px, 190px) minmax(0, 1fr); }
/* sub-section tabs (horizontal radios): pills, no radio circle */
.sx-tabs, div[class*="st-key-tab-"], div.st-key-inc-step, div.st-key-inc-det, div.st-key-inc-inv { width:100% !important; }
div[class*="st-key-tab-"] [role="radiogroup"], div.st-key-inc-step [role="radiogroup"],
div.st-key-inc-det [role="radiogroup"], div.st-key-inc-inv [role="radiogroup"] {
  gap:.35rem; flex-wrap:wrap; border-bottom:1px solid var(--sx-border); padding-bottom:.5rem; margin-bottom:.4rem; }
div[class*="st-key-tab-"] label[data-testid="stRadioOption"], div.st-key-inc-step label[data-testid="stRadioOption"],
div.st-key-inc-det label[data-testid="stRadioOption"], div.st-key-inc-inv label[data-testid="stRadioOption"] {
  background:var(--sx-panel); border:1px solid var(--sx-border); border-radius:6px; padding:.28rem .75rem;
  margin:0 !important; cursor:pointer; }
div[class*="st-key-tab-"] label[data-testid="stRadioOption"][data-selected="true"],
div.st-key-inc-step label[data-testid="stRadioOption"][data-selected="true"],
div.st-key-inc-det label[data-testid="stRadioOption"][data-selected="true"],
div.st-key-inc-inv label[data-testid="stRadioOption"][data-selected="true"] {
  border-color:var(--sx-accent); background:rgba(34,211,238,.10); }
div[class*="st-key-tab-"] label[data-testid="stRadioOption"] > div > div:not([data-testid="stMarkdownContainer"]),
div.st-key-inc-step label[data-testid="stRadioOption"] > div > div:not([data-testid="stMarkdownContainer"]),
div.st-key-inc-det label[data-testid="stRadioOption"] > div > div:not([data-testid="stMarkdownContainer"]),
div.st-key-inc-inv label[data-testid="stRadioOption"] > div > div:not([data-testid="stMarkdownContainer"]) {
  display:none; }
[data-testid="stSidebar"] .sx-side-title { font-size:.95rem; font-weight:650; color:var(--sx-text); margin:.2rem 0 0 0; }
[data-testid="stSidebar"] .sx-side-note { font-size:.75rem; color:var(--sx-muted); margin:0 0 .4rem 0; }
[data-testid="stSidebar"] [data-testid="stExpander"] details { background:var(--sx-panel); }
[data-testid="stSidebarUserContent"] { padding-bottom:4rem; }
[data-testid="stSidebar"] .sx-badge { white-space:normal; }
.sx-empty { margin-top:.6rem; }
.sx-chat-q { font-size:.82rem; color:var(--sx-text); font-weight:600; margin-top:.4rem; }
.sx-state { display:flex; flex-wrap:wrap; align-items:center; gap:.3rem .4rem; margin:0 0 .9rem 0; }
/* compact sidebar, floating assistant, live monitor frame, sign-in gate */
[data-testid="stSidebar"]:not([data-collapsed="true"]):not([aria-expanded="false"]) { width:252px !important; min-width:252px !important; }
[data-testid="stSidebarUserContent"] { padding-left:1rem !important; padding-right:1rem !important; }
[data-testid="stSidebar"] [data-testid="stButtonGroup"] > div { flex-wrap:nowrap; } [data-testid="stSidebar"] [data-testid="stButtonGroup"] button { padding-inline:.7rem; }
[data-testid="stSidebar"] [data-testid="stSidebarHeader"] { padding-bottom:.4rem; }
[data-testid="stSidebar"] [data-testid="stVerticalBlock"] { gap:.35rem; }
.sx-side-note { font-size:.76rem; color:var(--sx-muted); margin:.1rem 0 0 0; padding-bottom:1.4rem; }
.sx-header p { padding:0; } .sx-header h1 { padding:0; }
.sx-side-user { font-size:.8rem; color:var(--sx-muted); border-top:1px solid var(--sx-border); padding-top:.7rem; margin-top:.6rem; }
.sx-side-user { overflow-wrap:anywhere; } .sx-side-user b { display:block; color:var(--sx-text); }
.st-key-_sign_out { margin-top:1.1rem; }
/* labels are never cut: they wrap */
[data-testid="stSidebarUserContent"] { padding-left:1.1rem !important; padding-right:1.1rem !important; }
[data-testid="stSidebar"] [data-testid="stPageLink-NavLink"] span, [data-testid="stSidebar"] [data-testid="stPageLink-NavLink"] p { white-space:normal !important; overflow:visible !important; text-overflow:clip !important; }
.stButton button, .stDownloadButton button, .stFormSubmitButton button { height:auto; min-height:2.4rem; white-space:normal; } .stButton button p { white-space:normal; overflow:visible; }
.st-key-assistant-fab { position:fixed; right:1.4rem; bottom:1.3rem; z-index:999; width:auto !important; }
.st-key-assistant-fab button { border-radius:999px; background:#2563EB; border:1px solid #3B82F6; color:#fff; font-weight:600;
  padding:.55rem 1.1rem; box-shadow:0 10px 30px rgba(0,0,0,.45); }
.st-key-assistant-fab button:hover { background:#3B82F6; color:#fff; }
[data-testid="stPopoverBody"] { width:min(430px, 92vw) !important; max-height:72vh; }
.st-key-monitor-frame iframe { height:calc(100dvh - 2.2rem) !important; display:block; border:0; }
.sx-gate { max-width:420px; margin:18vh auto 0; text-align:center; } .sx-gate h1 { font-size:2rem; } .sx-gate p { color:var(--sx-muted); }
.sx-gate-go { display:inline-block; margin-top:.8rem; padding:.65rem 1.4rem; border-radius:8px; background:#2563EB; color:#fff !important;
  text-decoration:none !important; font-weight:600; }
@media (max-width: 1100px) { .sx-agents { grid-template-columns:repeat(2, minmax(0,1fr)); } }
@media (max-width: 900px) { .sx-kc { grid-template-columns: repeat(2, minmax(0,1fr)); }
  .sx-flow { flex-direction:column; } .sx-flow-arrow { transform:rotate(90deg); } }
</style>
"""


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def apply() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def html_block(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def header(title: str, subtitle: str = "") -> None:
    html_block(f'<div class="sx-header"><h1>{esc(title)}</h1>'
               + (f"<p>{esc(subtitle)}</p>" if subtitle else "") + "</div>")


def section(title: str) -> None:
    html_block(f'<div class="sx-section">{esc(title)}</div>')


def badge(text: str, color: str) -> str:
    return (f'<span class="sx-badge" style="color:{color};border-color:{color}66;'
            f'background:{color}1A">{esc(text)}</span>')


def severity_badge(severity: str | None) -> str:
    label = severity or "Unassessed"
    return badge(f"Severity: {label}", SEVERITY_COLORS.get(severity, SEVERITY_COLORS[None]))


def support_badge(support: str) -> str:
    labels = {"strong": "strong support", "weak": "weak support", "unmapped": "unmapped",
              "no_hypothesis": "no hypothesis"}
    return badge(labels.get(support, support), SUPPORT_COLORS.get(support, "#64748B"))


def decision_badge(decision: str) -> str:
    return badge(decision.capitalize(), DECISION_COLORS.get(decision, "#64748B"))


def chip(text: str) -> str:
    return f'<span class="sx-chip">{esc(text)}</span>'


def ref_chip(evidence: dict) -> str:
    color, label = REF_STATUS.get(evidence["status"], ("#64748B", evidence["status"]))
    return (f'<span class="sx-chip" title="{esc(label)}" style="border-color:{color}88">'
            f'<span style="color:{color}">●</span> {esc(evidence["ref"])}'
            f' <span style="color:var(--sx-muted)">· {esc(label)}</span></span>')


def metric(label: str, value, note: str = "", color: str = "#38BDF8") -> None:
    html_block(
        f'<div class="sx-card"><div class="sx-accent-bar" style="background:{color}"></div>'
        f'<div class="sx-metric-label">{esc(label)}</div><div class="sx-metric-value">{esc(value)}</div>'
        + (f'<div class="sx-metric-note">{esc(note)}</div>' if note else "") + "</div>"
    )


def flow(steps: list[tuple[str, str, str, str, str]]) -> None:
    """Steps joined by arrows; each step is (number, name, value, note, colour)."""
    cards = [f'<div class="sx-flow-step"><div class="sx-flow-num">{esc(num)}</div>'
             f'<div class="sx-flow-name">{esc(name)}</div>'
             f'<div class="sx-flow-value" style="color:{color}">{esc(value)}</div>'
             f'<div class="sx-flow-note">{esc(note)}</div></div>' for num, name, value, note, color in steps]
    html_block('<div class="sx-flow">' + '<div class="sx-flow-arrow">→</div>'.join(cards) + "</div>")


def utc_axis(field: str, title: str):
    """Time axis in UTC, as the labels say (Vega-Lite would otherwise show the viewer's local time)."""
    import altair as alt
    return alt.X(field, title=title, scale=alt.Scale(type="utc"),
                 axis=alt.Axis(format="%m-%d %H:%M", labelAngle=0, labelOverlap=True))


def run_bar(run: dict | None) -> None:
    """Which data is on screen: run, network(s), freshness, flows processed."""
    if not run:
        return
    na = "Not available"
    items = [
        ("Data", "Demo data (synthetic)" if run.get("is_demo_data") else
         ("Agent output" if run.get("data_source") == "agents" else run.get("data_source") or na)),
        ("Run", run.get("run_id") or na),
        ("Network", ", ".join(run.get("networks") or []) or na),
        ("Flows processed", f"{run['flows_processed']:,}" if run.get("flows_processed") else na),
        ("Last agent message", fmt_ts(run.get("last_message_at")) or na),
    ]
    html_block('<div class="sx-run">' + "".join(f"<span>{esc(k)} <b>{esc(v)}</b></span>" for k, v in items)
               + "</div>")


def step(title: str, time: str, body: str, color: str = "#1E293B") -> str:
    """One story step; body is trusted HTML built by the caller from escaped parts."""
    return (f'<div class="sx-step" style="border-left-color:{color}"><div class="sx-step-head">'
            f'<span class="sx-step-title">{esc(title)}</span><span class="sx-step-time">{esc(time)}</span></div>'
            f'<div class="sx-step-body">{body}</div></div>')


def qa(question: str, answer_html: str) -> None:
    html_block(f'<div class="sx-q">{esc(question)}</div><div class="sx-a">{answer_html}</div>')


def banner(text: str, kind: str = "info") -> None:
    html_block(f'<div class="sx-banner sx-banner-{kind}">{esc(text)}</div>')


def demo_banner(system: dict | None) -> None:
    """Per-page demo banner removed on request; the mode bar already says DEMO MODE."""
    return None


MODE_TEXT = {
    "demo": ("DEMO MODE", "Synthetic demonstration data"),
    "live": ("LIVE MODE", "Actual agent output from the live database"),
    "lab": ("LAB MODE · SYNTHETIC", "Attack Simulation Lab: generated flows, isolated lab database"),
}


def run_state(state: dict) -> None:
    """Where the traffic comes from and whether anything real was changed (monitor.run_state), the same on every page."""
    html_block('<div class="sx-state">' + badge(state["source"]["label"], "#22D3EE" if state["source"]["kind"] == "capture" else "#94A3B8")
               + badge(state["enforcement"]["label"], "#22C55E" if state["enforcement"]["kind"] == "real" else "#EAB308")
               + f'<span class="sx-muted">{esc(state["enforcement"]["detail"])}</span></div>')


def mode_bar(mode: str, detail: str = "") -> None:
    """Which data the whole dashboard shows."""
    title, text = MODE_TEXT.get(mode, (mode.upper(), ""))
    html_block(f'<div class="sx-mode sx-mode-{esc(mode)}"><b>{esc(title)}</b>{esc(text)}'
               + (f"<span>{esc(detail)}</span>" if detail else "")
               + "</div>")


def agent_strip(agents: list[tuple[str, str, str, str]]) -> None:
    """Concise agent workflow: (agent, value, note, colour) per step, all from stored records."""
    html_block('<div class="sx-agents">' + "".join(
        f'<div class="sx-agent" style="border-top-color:{color}"><div class="sx-agent-name">{esc(name)}</div>'
        f'<div class="sx-agent-value">{esc(value)}</div><div class="sx-agent-note">{esc(note)}</div></div>'
        for name, value, note, color in agents) + "</div>")


def empty(text: str) -> None:
    html_block(f'<div class="sx-empty">{esc(text)}</div>')


def kv(rows: list[tuple[str, str]], raw: bool = False) -> None:
    """Key/value list. Values are escaped unless raw=True (then they must already be safe HTML)."""
    body = "".join(f"<dt>{esc(k)}</dt><dd>{v if raw else esc(v)}</dd>" for k, v in rows)
    html_block(f'<dl class="sx-kv">{body}</dl>')


def fmt_score(score) -> str:
    return "not available" if score is None else f"{float(score):.2f}"


def fmt_ip(value) -> str:
    return "not recorded" if value in (None, "") else str(value)


def fmt_ts(value) -> str:
    """2026-01-10T08:00:00.123Z -> 2026-01-10 08:00:00 UTC"""
    if not value:
        return ""
    text = str(value).replace("T", " ").replace("Z", "")
    return text.split(".")[0] + " UTC"
