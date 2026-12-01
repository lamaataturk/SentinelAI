"""Chart styling for the dashboard: one validated palette, recessive chrome, one axis per chart.

Registers an Altair theme ("sentinelai") so every chart shares the same fonts,
grid, legend and mark specs. Render charts with ``show(chart)``, which turns off
Streamlit's own chart theme so this one applies.

Palette: the dark-surface steps of a categorical order checked for colour-vision
deficiency (adjacent CVD delta E >= 11 and contrast >= 3:1 against SURFACE).
Slots are assigned in fixed order and follow the entity (detector, support
level), never its rank.
"""
from __future__ import annotations

import altair as alt
import streamlit as st

# Chart surface = card background in theme.py. Marks use a 2px gap in this colour.
SURFACE = "#0F1729"
INK = "#E6EDF7"       # primary text
INK_2 = "#8FA0BC"     # axis ticks and titles, legend
GRID = "#1A2540"      # hairline gridlines
AXIS = "#2A3A5C"      # baseline
FONT = '"Source Sans 3", "Source Sans Pro", "Segoe UI", system-ui, sans-serif'

SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"]

# Entity -> colour, fixed so a filter never repaints the survivors.
DETECTOR_ORDER = ["hybrid", "rf", "rules", "ids"]
DETECTOR_LABELS = {"hybrid": "Hybrid (RF + rules)", "rf": "Random Forest", "rules": "Rules", "ids": "IDS"}
DETECTOR_COLORS = dict(zip(DETECTOR_ORDER, SERIES))

BAR_SIZE = 16  # bars stay thin (<= 24px) and never fill their slot


@alt.theme.register("sentinelai", enable=True)
def _sentinelai_theme() -> alt.theme.ThemeConfig:
    axis = {
        "labelColor": INK_2, "titleColor": INK_2, "labelFont": FONT, "titleFont": FONT,
        "labelFontSize": 12, "titleFontSize": 12, "titleFontWeight": 500,
        "gridColor": GRID, "gridWidth": 1, "domainColor": AXIS, "tickColor": AXIS,
        "tickSize": 4, "labelPadding": 6, "titlePadding": 10,
    }
    return {
        "config": {
            "background": "transparent",
            "font": FONT,
            "padding": {"left": 4, "right": 12, "top": 8, "bottom": 4},
            "view": {"stroke": None},
            "axis": axis,
            "axisBand": {"grid": False, "domain": False, "ticks": False},
            "legend": {
                "labelColor": INK_2, "titleColor": INK_2, "labelFont": FONT, "titleFont": FONT,
                "labelFontSize": 12, "titleFontSize": 12, "titleFontWeight": 500,
                "symbolType": "circle", "symbolSize": 90, "symbolStrokeWidth": 0, "rowPadding": 6,
            },
            "range": {"category": SERIES},
            "bar": {"cornerRadiusEnd": 4},
            "line": {"strokeWidth": 2, "strokeCap": "round", "strokeJoin": "round"},
            "point": {"size": 90, "filled": True},
            "circle": {"size": 90},
            "text": {"font": FONT, "color": INK_2, "fontSize": 12},
            "title": {"font": FONT, "color": INK, "fontSize": 14, "fontWeight": 600, "anchor": "start"},
        }
    }


def value_axis(title: str | None, **kwargs) -> alt.Axis:
    """Axis that carries the measured value: hairline grid, no baseline line, whole-number ticks."""
    return alt.Axis(title=title, grid=True, domain=False, ticks=False, tickMinStep=1, **kwargs)


def time_axis(title: str | None, **kwargs) -> alt.Axis:
    """Category or time axis: baseline only, no grid."""
    return alt.Axis(title=title, grid=False, domain=True, ticks=False, **kwargs)


def show(chart: alt.TopLevelMixin) -> None:
    """Render with this module's theme (Streamlit's own chart theme would override it)."""
    st.altair_chart(chart, theme=None)
