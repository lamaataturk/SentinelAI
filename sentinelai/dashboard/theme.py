"""Visual identity and small UI components for the SentinelAI dashboard.

Every value placed inside custom HTML goes through esc() first, so text from
agent messages (summaries, signatures, recommendations) is always shown as text.

Colour roles
------------
* Status colours (severity, review decision, evidence status) are reserved for
  state and always appear next to a text label, never as colour alone.
* Chart series colours live in charts.py (validated categorical order).
* The CSS tokens below match .streamlit/config.toml.
"""
from __future__ import annotations

import html

import streamlit as st

from sentinelai.dashboard import charts

# Status palette (fixed): critical / serious / warning / good, plus a neutral.
CRITICAL, SERIOUS, WARNING, GOOD, NEUTRAL = "#dc3c3d", "#f18a59", "#fbb315", "#0aac23", "#64748B"

SEVERITY_COLORS = {
    "Critical": CRITICAL,
    "High": SERIOUS,
    "Medium": WARNING,
    "Low": GOOD,
    "Unassessed": NEUTRAL,
    None: NEUTRAL,
}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Unassessed"]
SUPPORT_COLORS = {"strong": charts.SERIES[0], "weak": charts.SERIES[3], "unmapped": NEUTRAL,
                  "no_hypothesis": "#1E293B"}
DECISION_COLORS = {"approved": GOOD, "rejected": CRITICAL, "pending": WARNING}
REF_STATUS = {
    "resolved": (GOOD, "resolved"),
    "missing": (CRITICAL, "missing"),
    "outside_incident": (SERIOUS, "outside incident"),
    "not_checked": (NEUTRAL, "not checked"),
    "not_verified": ("#8FA0BC", "rule not verified"),
}
CHART_COLORS = charts.SERIES

# Accent colours for KPI tiles, badges and icons (identity, not state).
ACCENT = {"blue": "#4C8DF6", "violet": "#8B7CF6", "teal": "#22C1A4", "amber": "#F5B544",
          "sky": "#5AB8F0", "slate": "#8FA0BC"}

# 24x24 stroke icons (drawn for this dashboard), rendered in currentColor.
_ICON_PATHS = {
    "alert": '<path d="M12 3.5 2.8 19.5h18.4L12 3.5z"/><path d="M12 10v4.5"/><path d="M12 17.2h.01"/>',
    "layers": '<path d="m12 3 9 5-9 5-9-5 9-5z"/><path d="m3 12.5 9 5 9-5"/><path d="m3 17 9 5 9-5"/>',
    "shield": '<path d="M12 3 4.5 6v5.5c0 4.8 3.2 8.2 7.5 9.5 4.3-1.3 7.5-4.7 7.5-9.5V6L12 3z"/>'
              '<path d="M12 8.5v4.5"/><path d="M12 16h.01"/>',
    "check": '<circle cx="12" cy="12" r="9"/><path d="m8.2 12.2 2.6 2.6 5-5.6"/>',
    "file": '<path d="M6.5 3h7.5l4.5 4.5V21h-12z"/><path d="M14 3v4.5h4.5"/><path d="M9.5 13h5"/>'
            '<path d="M9.5 16.5h5"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/>',
    "link": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/>'
            '<path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    "activity": '<path d="M3 12h4l2.5-6.5 5 13L17 12h4"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5"/><path d="M12 7.6h.01"/>',
    "flask": '<path d="M9.5 3h5"/><path d="M10.5 3v6L5 19a1.5 1.5 0 0 0 1.3 2h11.4A1.5 1.5 0 0 0 19 19l-5.5-10V3"/>'
             '<path d="M7.5 15h9"/>',
    "x": '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6"/><path d="m15 9-6 6"/>',
}

CSS = """
<style>
:root {
  --sx-bg: #080D1A; --sx-panel: #0F1729; --sx-panel-2: #131D33; --sx-raised: #17223B;
  --sx-border: #1E2A44; --sx-border-2: #2A3A5C;
  --sx-text: #E6EDF7; --sx-muted: #8FA0BC; --sx-faint: #5F6F8C;
  --sx-accent: #4C8DF6; --sx-accent-2: #8B7CF6; --sx-accent-text: #8DBBFF;
  --sx-mono: "Source Code Pro", ui-monospace, Consolas, "Cascadia Mono", monospace;
  --sx-shadow: 0 12px 32px -20px rgba(0,0,0,.9), inset 0 1px 0 rgba(255,255,255,.035);
}

/* ---------- page ---------- */
.stApp {
  background:
    radial-gradient(1100px 520px at 85% -12%, rgba(76,141,246,.10), transparent 60%),
    radial-gradient(800px 460px at 8% -18%, rgba(139,124,246,.08), transparent 60%),
    var(--sx-bg);
}
[data-testid="stHeader"] { background: transparent; }
[data-testid="stMainBlockContainer"], .block-container { padding-top: 2.2rem; padding-bottom: 3rem; max-width: 1400px; }
h1, h2, h3 { letter-spacing: -0.015em; }
[data-testid="stCaptionContainer"], .stCaption { color: #7A8BA8 !important; }
::selection { background: rgba(76,141,246,.35); }
* { scrollbar-width: thin; scrollbar-color: #24324F transparent; }

/* ---------- sidebar ---------- */
[data-testid="stSidebar"] {
  background: linear-gradient(180deg, #0B1326 0%, #080E1C 100%);
  border-right: 1px solid #1A2540;
}
[data-testid="stSidebarNav"] { padding-top: .25rem; }
[data-testid="stSidebarNavLink"] {
  border-radius: 9px; margin: 1px 0; padding: .42rem .7rem; transition: background .15s ease;
}
[data-testid="stSidebarNavLink"] p { color: var(--sx-muted); font-weight: 500; }
[data-testid="stSidebarNavLink"]:hover { background: rgba(76,141,246,.08); }
[data-testid="stSidebarNavLink"]:hover p { color: var(--sx-text); }
[data-testid="stSidebarNavLink"][aria-current="page"] {
  background: linear-gradient(90deg, rgba(76,141,246,.20), rgba(76,141,246,.04));
  box-shadow: inset 3px 0 0 var(--sx-accent);
}
[data-testid="stSidebarNavLink"][aria-current="page"] p { color: #FFFFFF; font-weight: 650; }
[data-testid="stSidebarNavSeparator"] { border-color: #1A2540; }
.sx-side-card {
  background: rgba(17,26,47,.65); border: 1px solid var(--sx-border); border-radius: 12px;
  padding: .75rem .85rem .6rem; margin: .1rem 0 .8rem;
}
.sx-side-title {
  font-size: .68rem; letter-spacing: .14em; text-transform: uppercase; color: var(--sx-faint);
  font-weight: 700; margin-bottom: .45rem;
}
.sx-side-row { display: flex; align-items: center; gap: .55rem; font-size: .85rem; color: var(--sx-text);
  padding: .22rem 0; }
.sx-side-note { font-size: .78rem; color: var(--sx-muted); line-height: 1.55; margin-bottom: .6rem; }
.sx-side-note code { font-size: .74rem; color: #C9D6EE; background: #0B1324; padding: .05rem .3rem;
  border-radius: 5px; border: 1px solid var(--sx-border); }
[data-testid="stSidebar"] [data-testid="stButton"] button { width: 100%; }

/* status dot (colour + text label, never colour alone) */
.sx-dot { position: relative; width: 8px; height: 8px; border-radius: 50%; background: var(--c); flex: none;
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--c) 22%, transparent); }
.sx-dot-live::after { content: ""; position: absolute; inset: -3px; border-radius: 50%;
  border: 2px solid var(--c); opacity: 0; animation: sx-pulse 2.4s ease-out infinite; }
@keyframes sx-pulse { 0% { transform: scale(.6); opacity: .7; } 100% { transform: scale(2.2); opacity: 0; } }

/* ---------- page header & sections ---------- */
.sx-header { margin: 0 0 1.4rem 0; padding-bottom: 1.15rem; border-bottom: 1px solid var(--sx-border); }
.sx-eyebrow { display: inline-flex; align-items: center; gap: .5rem; font-size: .72rem; font-weight: 700;
  letter-spacing: .14em; text-transform: uppercase; color: var(--sx-accent-text); margin-bottom: .45rem; }
.sx-eyebrow::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--sx-accent);
  box-shadow: 0 0 10px 2px rgba(76,141,246,.6); }
.sx-header h1 { font-size: 2rem !important; font-weight: 750 !important; margin: 0 !important; padding: 0 !important;
  line-height: 1.15 !important; color: #F3F6FD; }
.sx-header p { color: var(--sx-muted); margin: .45rem 0 0 0; font-size: .96rem; max-width: 78ch; }
.sx-header [data-testid="stHeaderActionElements"] { display: none; }
.sx-section { display: flex; align-items: center; gap: .6rem; color: var(--sx-text); font-size: 1rem;
  font-weight: 650; margin: 1.5rem 0 .75rem 0; }
.sx-section::before { content: ""; width: 4px; height: 16px; border-radius: 4px; flex: none;
  background: linear-gradient(180deg, var(--sx-accent), var(--sx-accent-2)); }
.sx-section::after { content: ""; flex: 1; height: 1px; background: linear-gradient(90deg, var(--sx-border), transparent); }
.sx-muted { color: var(--sx-muted); font-size: .85rem; }

/* ---------- cards (st.container(border=True, key="sxcard-…" / "sxrow-…")) ---------- */
[class*="st-key-sxcard-"], [class*="st-key-sxrow-"], .st-key-report-view {
  background: linear-gradient(180deg, rgba(19,29,51,.92), rgba(15,23,41,.92));
  border: 1px solid var(--sx-border) !important; border-radius: 14px !important;
  box-shadow: var(--sx-shadow);
}
[class*="st-key-sxcard-"] { padding: 1.05rem 1.15rem !important; }
[class*="st-key-sxcard-"] .sx-section { margin-top: 0; }
[class*="st-key-sxrow-"] { padding: .85rem 1.1rem !important; border-left-width: 3px !important;
  transition: border-color .15s ease, transform .15s ease; }
[class*="st-key-sxrow-"]:hover { transform: translateX(2px); border-color: var(--sx-border-2) !important; }
[class*="st-key-sxrow-critical"] { border-left-color: #dc3c3d !important; }
[class*="st-key-sxrow-high"] { border-left-color: #f18a59 !important; }
[class*="st-key-sxrow-medium"] { border-left-color: #fbb315 !important; }
[class*="st-key-sxrow-low"] { border-left-color: #0aac23 !important; }
[class*="st-key-sxrow-unassessed"] { border-left-color: #64748B !important; }
.sx-card { background: linear-gradient(180deg, var(--sx-panel-2), var(--sx-panel)); border: 1px solid var(--sx-border);
  border-radius: 14px; padding: 1rem 1.1rem; height: 100%; box-shadow: var(--sx-shadow); }

/* ---------- KPI tiles ---------- */
.sx-kpi { position: relative; overflow: hidden; height: 100%;
  background: linear-gradient(180deg, var(--sx-panel-2), var(--sx-panel));
  border: 1px solid var(--sx-border); border-radius: 14px; padding: 1rem 1.1rem .95rem;
  box-shadow: var(--sx-shadow); transition: transform .15s ease, border-color .15s ease; }
.sx-kpi::before { content: ""; position: absolute; left: 0; top: 0; right: 0; height: 2px;
  background: linear-gradient(90deg, var(--c), transparent 85%); }
.sx-kpi::after { content: ""; position: absolute; right: -46px; top: -46px; width: 130px; height: 130px;
  border-radius: 50%; background: radial-gradient(circle, color-mix(in srgb, var(--c) 20%, transparent), transparent 70%);
  pointer-events: none; }
.sx-kpi:hover { transform: translateY(-2px); border-color: color-mix(in srgb, var(--c) 45%, var(--sx-border)); }
.sx-kpi-top { display: flex; align-items: flex-start; justify-content: space-between; gap: .5rem; min-height: 30px; }
.sx-kpi-icon { order: 2; width: 28px; height: 28px; border-radius: 9px; display: grid; place-items: center; flex: none;
  color: var(--c); background: color-mix(in srgb, var(--c) 14%, transparent);
  border: 1px solid color-mix(in srgb, var(--c) 30%, transparent); }
.sx-kpi-label, .sx-metric-label { color: var(--sx-muted); font-size: .72rem; font-weight: 650; letter-spacing: .05em;
  white-space: nowrap;
  text-transform: uppercase; }
.sx-kpi-label { padding-top: .35rem; }
.sx-kpi-value, .sx-metric-value { color: #F3F6FD; font-size: 2.05rem; font-weight: 700; line-height: 1.1;
  margin-top: .35rem; letter-spacing: -.02em; }
.sx-kpi-note, .sx-metric-note { color: var(--sx-muted); font-size: .8rem; margin-top: .3rem; }

/* ---------- badges & chips ---------- */
.sx-badge { display: inline-flex; align-items: center; gap: .4rem; padding: .16rem .62rem; border-radius: 999px;
  font-size: .74rem; font-weight: 600; line-height: 1.45; margin: 0 .3rem .3rem 0; white-space: nowrap;
  color: color-mix(in srgb, var(--c) 50%, #FFFFFF);
  background: color-mix(in srgb, var(--c) 13%, transparent);
  border: 1px solid color-mix(in srgb, var(--c) 38%, transparent); }
.sx-badge::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--c); flex: none; }
.sx-chip { display: inline-flex; align-items: center; gap: .3rem; padding: .13rem .5rem; border-radius: 7px;
  font-size: .76rem; font-family: var(--sx-mono); background: #0B1324; border: 1px solid var(--sx-border);
  color: #C9D6EE; margin: 0 .3rem .3rem 0; }

/* ---------- banners & empty states ---------- */
.sx-banner { display: flex; gap: .7rem; align-items: flex-start; border-radius: 12px; padding: .75rem 1rem;
  margin-bottom: 1.1rem; font-size: .88rem; line-height: 1.55; border: 1px solid; border-left-width: 3px; }
.sx-banner svg { flex: none; margin-top: .12rem; }
.sx-banner b { font-weight: 700; letter-spacing: .02em; }
.sx-banner-demo { background: linear-gradient(90deg, rgba(251,179,21,.10), rgba(251,179,21,.025));
  border-color: rgba(251,179,21,.30); border-left-color: #fbb315; color: #F8E3B0; }
.sx-banner-info { background: linear-gradient(90deg, rgba(76,141,246,.10), rgba(76,141,246,.025));
  border-color: rgba(76,141,246,.30); border-left-color: #4C8DF6; color: #C7DCFF; }
.sx-banner-error { background: linear-gradient(90deg, rgba(220,60,61,.12), rgba(220,60,61,.03));
  border-color: rgba(220,60,61,.35); border-left-color: #dc3c3d; color: #FBD0D0; }
.sx-empty { text-align: center; padding: 1.8rem 1rem; color: var(--sx-muted); border: 1px dashed var(--sx-border-2);
  border-radius: 14px; background: repeating-linear-gradient(135deg, rgba(255,255,255,.012) 0 10px, transparent 10px 20px); }

/* ---------- key/value lists ---------- */
.sx-kv { display: grid; grid-template-columns: minmax(130px, 36%) 1fr; font-size: .88rem; margin: 0; }
.sx-kv dt, .sx-kv dd { padding: .5rem 0; border-bottom: 1px solid rgba(30,42,68,.75); margin: 0; }
.sx-kv dt { color: var(--sx-muted); padding-right: .8rem; }
.sx-kv dd { color: var(--sx-text); word-break: break-word; }
.sx-kv dt:nth-last-of-type(1), .sx-kv dd:last-of-type { border-bottom: 0; }

/* ---------- incident rows (overview) ---------- */
.sx-row-title { display: flex; align-items: baseline; gap: .5rem; flex-wrap: wrap; margin-bottom: .2rem; }
.sx-row-id { font-size: 1.05rem; font-weight: 700; color: #F3F6FD; font-family: var(--sx-mono); }
.sx-row-ver { font-size: .72rem; font-weight: 700; color: var(--sx-accent-text); background: rgba(76,141,246,.12);
  border: 1px solid rgba(76,141,246,.3); border-radius: 6px; padding: 0 .35rem; }
.sx-row-time { color: var(--sx-muted); font-size: .8rem; font-family: var(--sx-mono); margin-bottom: .45rem; }
.sx-row-label { color: var(--sx-faint); font-size: .68rem; font-weight: 700; letter-spacing: .12em;
  text-transform: uppercase; margin-bottom: .35rem; }

/* ---------- Cyber Kill Chain ---------- */
.sx-kc { display: grid; grid-template-columns: repeat(7, minmax(0, 1fr)); gap: .6rem; margin-bottom: .5rem; }
.sx-kc-stage { position: relative; border-radius: 12px; padding: .75rem .7rem; border: 1px solid var(--sx-border);
  min-height: 128px; background: var(--sx-panel); }
.sx-kc-stage:not(:last-child)::after { content: "›"; position: absolute; right: -.3rem; top: 50%;
  transform: translate(50%, -50%); color: var(--sx-faint); font-size: 1.15rem; z-index: 1; }
.sx-kc-stage.sx-kc-on::before { content: ""; position: absolute; left: 10px; right: 10px; top: -1px; height: 3px;
  border-radius: 0 0 3px 3px; background: var(--c); }
.sx-kc-order { display: inline-grid; place-items: center; width: 22px; height: 22px; border-radius: 50%;
  font-size: .7rem; font-weight: 700; color: var(--sx-muted); background: #0B1324; border: 1px solid var(--sx-border-2); }
.sx-kc-on .sx-kc-order { color: #fff; background: color-mix(in srgb, var(--c) 40%, #0B1324);
  border-color: color-mix(in srgb, var(--c) 70%, transparent); }
.sx-kc-name { font-size: .86rem; font-weight: 650; color: var(--sx-text); margin: .45rem 0 .35rem 0; line-height: 1.25; }
.sx-kc-state { font-size: .74rem; font-weight: 600; display: flex; align-items: flex-start; gap: .4rem; line-height: 1.35; }
.sx-kc-state .sx-dot { margin-top: .3rem; width: 7px; height: 7px; }
.sx-kc-evidence { color: var(--sx-faint); font-size: .72rem; margin-top: .3rem; }

/* ---------- timeline ---------- */
.sx-tl { position: relative; margin: .4rem 0 0 .45rem; padding-left: 1.5rem; }
.sx-tl::before { content: ""; position: absolute; left: 0; top: .4rem; bottom: .4rem; width: 2px; border-radius: 2px;
  background: linear-gradient(180deg, var(--sx-accent), var(--sx-accent-2) 60%, var(--sx-border)); opacity: .55; }
.sx-tl-item { position: relative; margin-bottom: .65rem; padding: .65rem .9rem; background: var(--sx-panel);
  border: 1px solid var(--sx-border); border-radius: 11px; }
.sx-tl-dot { position: absolute; left: calc(-1.5rem - 6px + 1px); top: 1rem; width: 12px; height: 12px;
  border-radius: 50%; background: var(--c, var(--sx-accent)); box-shadow: 0 0 0 3px var(--sx-bg),
  0 0 12px color-mix(in srgb, var(--c, #4C8DF6) 70%, transparent); }
.sx-tl-time { color: var(--sx-muted); font-size: .74rem; font-family: var(--sx-mono); margin-bottom: .15rem; }
.sx-tl-text { color: var(--sx-text); font-size: .9rem; line-height: 1.5; }
.sx-tl-item .sx-badge { margin-top: .4rem; }

/* ---------- recommendation / note blocks ---------- */
.sx-rec { background: var(--sx-panel-2); border: 1px solid var(--sx-border); border-left: 3px solid var(--sx-accent);
  border-radius: 10px; padding: .72rem .95rem; margin-bottom: .5rem; color: var(--sx-text); font-size: .9rem; }
.sx-rec-action { font-weight: 650; color: #F3F6FD; }
.sx-rec-reason { color: var(--sx-muted); font-size: .86rem; margin-top: .2rem; }

/* ---------- widgets ---------- */
[data-testid="stWidgetLabel"] p { color: var(--sx-muted) !important; font-size: .8rem !important; font-weight: 600 !important;
  letter-spacing: .02em; }
[data-baseweb="select"] > div, [data-testid="stTextInputRootElement"], [data-testid="stTextAreaRootElement"] {
  transition: box-shadow .15s ease, border-color .15s ease; }
[data-baseweb="select"] > div:focus-within, [data-testid="stTextInputRootElement"]:focus-within,
[data-testid="stTextAreaRootElement"]:focus-within { box-shadow: 0 0 0 3px rgba(76,141,246,.2); }

[data-testid="stBaseButton-primary"], [data-testid="stBaseButton-primaryFormSubmit"] {
  background: linear-gradient(135deg, #4C8DF6, #6D6AF6) !important; border: 1px solid rgba(255,255,255,.08) !important;
  color: #fff !important; font-weight: 600 !important; box-shadow: 0 8px 20px -10px rgba(76,141,246,.85);
  transition: transform .12s ease, filter .12s ease; }
[data-testid="stBaseButton-primary"]:hover, [data-testid="stBaseButton-primaryFormSubmit"]:hover {
  filter: brightness(1.1); transform: translateY(-1px); }
[data-testid="stBaseButton-secondary"], [data-testid="stBaseButton-secondaryFormSubmit"] {
  background: rgba(255,255,255,.02) !important; border: 1px solid var(--sx-border-2) !important;
  color: var(--sx-text) !important; font-weight: 600 !important; transition: all .12s ease; }
[data-testid="stBaseButton-secondary"]:hover, [data-testid="stBaseButton-secondaryFormSubmit"]:hover {
  border-color: var(--sx-accent) !important; background: rgba(76,141,246,.10) !important; color: #fff !important; }

/* investigation steps: radio shown as a segmented control */
.st-key-inc-step [data-testid="stRadioGroup"] { display: inline-flex; flex-wrap: wrap; gap: .25rem; padding: .3rem;
  background: var(--sx-panel); border: 1px solid var(--sx-border); border-radius: 12px; }
.st-key-inc-step [data-testid="stRadioOption"] { margin: 0 !important; padding: .45rem 1rem; border-radius: 9px;
  cursor: pointer; transition: background .15s ease; }
.st-key-inc-step [data-testid="stRadioOption"] > div > div:first-child:not([data-testid]) { display: none; }
.st-key-inc-step [data-testid="stRadioOption"] p { color: var(--sx-muted); font-weight: 600; font-size: .88rem; }
.st-key-inc-step [data-testid="stRadioOption"]:hover { background: rgba(255,255,255,.04); }
.st-key-inc-step [data-testid="stRadioOption"][data-selected="true"] {
  background: linear-gradient(135deg, rgba(76,141,246,.28), rgba(109,106,246,.18));
  box-shadow: inset 0 0 0 1px rgba(76,141,246,.5); }
.st-key-inc-step [data-testid="stRadioOption"][data-selected="true"] p { color: #fff; }

[data-testid="stDataFrame"] { border-radius: 12px; overflow: hidden; }
[data-testid="stExpander"] details { background: var(--sx-panel); border-color: var(--sx-border) !important;
  border-radius: 12px !important; }
[data-testid="stExpander"] summary p { font-weight: 600; }
[data-testid="stAlert"] > div { border-radius: 12px; }
[data-testid="stVegaLiteChart"] { background: transparent; }

/* ---------- report viewer ---------- */
.st-key-report-view { padding: 1.2rem 1.5rem !important; }
.st-key-report-view h1 { font-size: 1.55rem !important; }
.st-key-report-view h2 { font-size: 1.12rem !important; color: #B9D3FF; border-bottom: 1px solid var(--sx-border);
  padding-bottom: .3rem; margin-top: 1.2rem; }
.st-key-report-view h3 { font-size: .98rem !important; color: #C9C2FF; }
.st-key-report-view p, .st-key-report-view li { font-size: .9rem; line-height: 1.6; }
.st-key-report-view code { font-family: var(--sx-mono); }

@media (max-width: 1100px) { .sx-kc { grid-template-columns: repeat(4, minmax(0, 1fr)); }
  .sx-kc-stage::after { display: none; } }
@media (max-width: 700px) { .sx-kc { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .sx-kv { grid-template-columns: 1fr; } .sx-kv dt { border-bottom: 0; padding-bottom: 0; } }
@media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } }
</style>
"""


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def apply() -> None:
    st.markdown(CSS, unsafe_allow_html=True)


def html_block(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def icon(name: str, size: int = 16) -> str:
    """Inline SVG icon (decorative: hidden from screen readers; text always sits beside it)."""
    return (f'<svg width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
            f'{_ICON_PATHS.get(name, _ICON_PATHS["info"])}</svg>')


def header(title: str, subtitle: str = "", eyebrow: str = "SentinelAI") -> None:
    html_block(f'<div class="sx-header"><div class="sx-eyebrow">{esc(eyebrow)}</div><h1>{esc(title)}</h1>'
               + (f"<p>{esc(subtitle)}</p>" if subtitle else "") + "</div>")


def section(title: str) -> None:
    html_block(f'<div class="sx-section">{esc(title)}</div>')


def card(key: str, **kwargs):
    """A styled panel: st.container with a border and a key the CSS recognises."""
    return st.container(border=True, key=f"sxcard-{key}", **kwargs)


def row(key: str, severity: str | None):
    """A panel with a severity stripe on its left edge (the severity is also printed inside)."""
    slug = (severity or "Unassessed").lower()
    return st.container(border=True, key=f"sxrow-{slug}-{key}")


def badge(text: str, color: str) -> str:
    return f'<span class="sx-badge" style="--c:{color}">{esc(text)}</span>'


def severity_badge(severity: str | None) -> str:
    label = severity or "Unassessed"
    return badge(f"Severity: {label}", SEVERITY_COLORS.get(severity, SEVERITY_COLORS[None]))


def support_badge(support: str) -> str:
    labels = {"strong": "strong support", "weak": "weak support", "unmapped": "unmapped",
              "no_hypothesis": "no hypothesis"}
    return badge(labels.get(support, support), SUPPORT_COLORS.get(support, NEUTRAL))


def decision_badge(decision: str) -> str:
    return badge(decision.capitalize(), DECISION_COLORS.get(decision, NEUTRAL))


def dot(color: str, live: bool = False) -> str:
    return f'<span class="sx-dot{" sx-dot-live" if live else ""}" style="--c:{color}"></span>'


def chip(text: str) -> str:
    return f'<span class="sx-chip">{esc(text)}</span>'


def ref_chip(evidence: dict) -> str:
    color, label = REF_STATUS.get(evidence["status"], (NEUTRAL, evidence["status"]))
    return (f'<span class="sx-chip" title="{esc(label)}" style="border-color:{color}88">'
            f'<span style="color:{color}">●</span> {esc(evidence["ref"])}'
            f' <span style="color:var(--sx-muted)">· {esc(label)}</span></span>')


def metric(label: str, value, note: str = "", color: str = ACCENT["blue"], icon_name: str | None = None) -> None:
    top = (f'<div class="sx-kpi-icon">{icon(icon_name)}</div>' if icon_name else "") + \
          f'<div class="sx-kpi-label">{esc(label)}</div>'
    html_block(
        f'<div class="sx-kpi" style="--c:{color}"><div class="sx-kpi-top">{top}</div>'
        f'<div class="sx-kpi-value">{esc(value)}</div>'
        + (f'<div class="sx-kpi-note">{esc(note)}</div>' if note else "") + "</div>"
    )


_BANNER_ICONS = {"demo": "flask", "info": "info", "error": "x"}


def banner(text: str, kind: str = "info", title: str = "") -> None:
    lead = f"<b>{esc(title)}</b>: " if title else ""
    html_block(f'<div class="sx-banner sx-banner-{kind}">{icon(_BANNER_ICONS.get(kind, "info"), 18)}'
               f"<div>{lead}{esc(text)}</div></div>")


def demo_banner(system: dict | None) -> None:
    if system and system.get("is_demo_data"):
        banner("everything on this page comes from synthetic fixtures "
               "(fixtures/*.json), not from real agent output. Random Forest scores in the fixtures "
               "are hand-written values, not measured model results.", "demo", title="DEMONSTRATION DATA")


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
