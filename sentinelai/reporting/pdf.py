"""A stored Markdown report as a PDF. The text is the report file's own text: nothing is added, summarised or re-scored.

Only the Markdown the Reporting Agent writes is supported: headings, paragraphs, bullets (two levels), **bold**, `code`
and simple tables. Everything else is printed as it is. Needs reportlab (requirements.txt).
"""
from __future__ import annotations

import importlib.util
import io
import re
from pathlib import Path
from xml.sax.saxutils import escape

REF = re.compile(r"(\[(?:Alert|Incident|Assessment|Action|Containment|Review)[^\]]*\])")


def available() -> bool:
    return importlib.util.find_spec("reportlab") is not None


def _fonts() -> tuple[str, str, str]:
    """DejaVu (shipped with matplotlib) has arrows and dashes; without it, reportlab's own Vera."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    names = ("SentinelBody", "SentinelBold", "SentinelMono")
    if names[0] in pdfmetrics.getRegisteredFontNames():
        return names
    spec = importlib.util.find_spec("matplotlib")
    folder = Path(spec.origin).parent / "mpl-data" / "fonts" / "ttf" if spec and spec.origin else None
    files = ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSansMono.ttf")
    if folder is None or not all((folder / f).is_file() for f in files):
        folder, files = None, ("Vera.ttf", "VeraBd.ttf", "Vera.ttf")
    for name, file in zip(names, files):
        pdfmetrics.registerFont(TTFont(name, str(folder / file) if folder else file))
    return names


def _inline(text: str, bold: str, mono: str) -> str:
    text = escape(text)
    text = re.sub(r"\*\*(.+?)\*\*", rf'<font name="{bold}">\1</font>', text)
    text = re.sub(r"`([^`]+)`", rf'<font name="{mono}">\1</font>', text)
    return REF.sub(r'<font size="7" color="#64748B">\1</font>', text)


def report_pdf(markdown: str, *, label: str, generated_at: str = "") -> bytes:
    """label: where the data comes from ("Synthetic demo data", "Real packet capture", ...). Printed on every page."""
    from reportlab.lib.colors import HexColor
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    body, bold, mono = _fonts()
    ink = HexColor("#0F172A")
    # wordWrap CJK: IDs without spaces may break anywhere instead of leaving the page
    text = ParagraphStyle("text", fontName=body, fontSize=9.5, leading=13.5, textColor=ink, spaceAfter=3, splitLongWords=1)
    heads = {1: ParagraphStyle("h1", parent=text, fontName=bold, fontSize=18, leading=23, spaceAfter=8),
             2: ParagraphStyle("h2", parent=text, fontName=bold, fontSize=12.5, leading=17, spaceBefore=11, spaceAfter=4,
                               keepWithNext=1, textColor=HexColor("#1D4F91")),
             3: ParagraphStyle("h3", parent=text, fontName=bold, fontSize=10.5, leading=14, spaceBefore=6, keepWithNext=1)}
    bullets = [ParagraphStyle(f"b{n}", parent=text, leftIndent=12 + 12 * n, bulletIndent=2 + 12 * n) for n in range(3)]
    story, rows = [], []

    def flush_table():
        if not rows:
            return
        width = A4[0] - 36 * mm
        cells = [[Paragraph(_inline(c, bold, mono), text) for c in r] for r in rows]
        table = Table(cells, colWidths=[width / len(rows[0])] * len(rows[0]), repeatRows=1)
        table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, HexColor("#CBD5E1")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                   ("BACKGROUND", (0, 0), (-1, 0), HexColor("#E2E8F0"))]))
        story.extend([table, Spacer(1, 6)])
        rows.clear()

    for line in markdown.splitlines():
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            cells = [c.strip() for c in stripped[1:-1].split("|")]
            if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells) and (not rows or len(cells) == len(rows[0])):
                rows.append(cells)
            continue
        flush_table()
        if not stripped:
            continue
        if m := re.match(r"(#{1,6})\s+(.*)", stripped):
            story.append(Paragraph(_inline(m[2], bold, mono), heads[min(3, len(m[1]))]))
        elif m := re.match(r"(\s*)[-*]\s+(.*)", line):
            story.append(Paragraph(_inline(m[2], bold, mono), bullets[min(2, len(m[1]) // 2)], bulletText="•"))
        else:
            story.append(Paragraph(_inline(stripped, bold, mono), text))
    flush_table()

    def page(canvas, doc):
        canvas.saveState()
        canvas.setFont(body, 7.5)
        canvas.setFillColor(HexColor("#64748B"))
        canvas.drawString(18 * mm, A4[1] - 11 * mm, f"SentinelAI. {label}.")
        canvas.drawString(18 * mm, 10 * mm, f"Report written {generated_at}. Suspicious activity is not a confirmed attack."
                          if generated_at else "Suspicious activity is not a confirmed attack.")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    out = io.BytesIO()
    title = next((ln.lstrip("# ") for ln in markdown.splitlines() if ln.startswith("# ")), "SentinelAI report")
    SimpleDocTemplate(out, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
                      title=title, author="SentinelAI Reporting Agent").build(story, onFirstPage=page, onLaterPages=page)
    return out.getvalue()
