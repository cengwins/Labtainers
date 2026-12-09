#!/usr/bin/env python3
"""Render the lab's Markdown sources to paginated PDFs using ReportLab."""

import argparse
import csv
import os
import re
from html import escape
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Table, TableStyle,
)

LAB = Path(__file__).resolve().parents[1]
NAVY = colors.HexColor("#182C44")
TEAL = colors.HexColor("#006E66")
GREY = colors.HexColor("#536374")
PALE = colors.HexColor("#EFF5F4")
RULE = colors.HexColor("#C5D5D8")
WIDTH = 483

FONT_DIR = Path(os.getenv("CENG519_FONT_DIR", "/usr/share/fonts/truetype/dejavu"))
pdfmetrics.registerFont(TTFont("LabSans", str(FONT_DIR / "DejaVuSans.ttf")))
pdfmetrics.registerFont(TTFont("LabSans-Bold", str(FONT_DIR / "DejaVuSans-Bold.ttf")))
pdfmetrics.registerFontFamily("LabSans", normal="LabSans", bold="LabSans-Bold")

STYLES = {
    "title": ParagraphStyle("Title", fontName="LabSans-Bold", fontSize=28, leading=34,
                            textColor=NAVY, spaceAfter=17, keepWithNext=True),
    "section": ParagraphStyle("Section", fontName="LabSans-Bold", fontSize=15, leading=19,
                              textColor=TEAL, spaceBefore=12, spaceAfter=6, keepWithNext=True),
    "body": ParagraphStyle("Body", fontName="LabSans", fontSize=10.3, leading=15,
                           textColor=NAVY, spaceAfter=9),
    "list": ParagraphStyle("List", fontName="LabSans", fontSize=10.3, leading=15,
                           textColor=NAVY, leftIndent=17, firstLineIndent=-17, spaceAfter=5),
    "code": ParagraphStyle("Code", fontName="Courier", fontSize=9, leading=13,
                           textColor=NAVY, leftIndent=10, spaceBefore=6, spaceAfter=10),
}


def inline(content):
    text = escape(content).replace("–", "-").replace("—", "-")
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)",
                  r'<link href="\2" color="#006E66">\1</link>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    return re.sub(r"`([^`]+)`", r'<font name="Courier" size="9.5">\1</font>', text)


RESULTS = LAB / "eval/live-results"
CONDITIONS = {"fast": "Fast (0.25 s)", "medium": "Medium (1 s)", "slow": "Slow (10 s)",
              "benign-only": "Benign only"}


def read_csv(name):
    with (RESULTS / name).open(newline="") as stream:
        return list(csv.DictReader(stream))


def fmt(value, digits=2):
    return "-" if value in ("", None) else f"{float(value):.{digits}f}"


def styled(rows, widths, divider=None, size=8.5):
    table = Table(rows, colWidths=widths, hAlign="LEFT", repeatRows=1)
    style = [
        ("FONTNAME", (0, 0), (-1, 0), "LabSans-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "LabSans"),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("TEXTCOLOR", (0, 1), (-1, -1), NAVY),
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [PALE, colors.white]),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), size),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if divider:
        style.append(("LINEBEFORE", (divider, 1), (divider, -1), 0.6, RULE))
    table.setStyle(TableStyle(style))
    return table


def results_table():
    """Table 1: detection on live windows, from eval/live-results/summary.csv."""
    result = {(row["condition"], row["method"], row["unit"]): row for row in read_csv("summary.csv")}
    rows = [["Condition", "Runs", "A P", "A R", "A FPR", "B TP", "B FP", "B TN", "B FN",
             "B R", "B FPR", "Delay s"]]
    for key, title in CONDITIONS.items():
        if (key, "B", "episode") not in result:
            continue
        a, b = result[(key, "A", "query")], result[(key, "B", "episode")]
        rows.append([title, a["runs"], fmt(a["precision"]), fmt(a["recall"]), fmt(a["fpr"], 3)]
                    + [b[f] for f in ("tp", "fp", "tn", "fn")]
                    + [fmt(b["recall"]), fmt(b["fpr"]), fmt(b["first_alert_s"], 1)])
    return styled(rows, [88, 30, 33, 33, 40, 35, 35, 35, 35, 33, 38, 48], divider=5)


def metrics_table():
    """Table 2: data reaching evil-ns before a block, from eval/live-results/leak-summary.csv."""
    rows = [["Response", "Pacing", "Runs", "Alerted", "Blocked", "Alert s", "Block s",
             "Chunks recv.", "Complete"]]
    for row in read_csv("leak-summary.csv"):
        mode = "Manual (scripted)" if row["mode"] == "manual" else "Auto (sustain 5 s)"
        chunks = "%s of %s (%s-%s)" % (fmt(row["chunks_mean"], 1), row["chunks_total"],
                                       row["chunks_min"], row["chunks_max"])
        rows.append([mode, CONDITIONS[row["speed"]].split(" ")[0], row["runs"], row["alerted_runs"],
                     row["blocked_runs"], fmt(row["alert_s_mean"], 1), fmt(row["block_s_mean"], 1),
                     chunks, row["complete_runs"]])
    return styled(rows, [92, 46, 32, 44, 44, 42, 42, 92, 49])


def flowables(source):
    code = None
    for line in source.read_text().splitlines():
        if line.startswith("```"):
            if code is None:
                code = []
            else:
                yield Preformatted("\n".join(code), STYLES["code"])
                code = None
        elif code is not None:
            code.append(line)
        elif not line.strip():
            continue
        elif line == "[[page]]":
            yield PageBreak()
        elif line == "[[results]]":
            yield results_table()
        elif line == "[[metrics]]":
            yield metrics_table()
        elif line.startswith("# "):
            yield Paragraph(inline(line[2:]), STYLES["title"])
        elif line.startswith("## "):
            yield Paragraph(inline(line[3:]), STYLES["section"])
        elif line.startswith("- ") or re.match(r"^\d+\. ", line):
            text = "&#8226; &nbsp;" + inline(line[2:]) if line.startswith("- ") else inline(line)
            yield Paragraph(text, STYLES["list"])
        else:
            yield Paragraph(inline(line), STYLES["body"])
    if code is not None:
        raise ValueError(f"unterminated code block in {source}")


def chrome(canvas, doc):
    canvas.setStrokeColor(TEAL)
    canvas.setLineWidth(2)
    canvas.line(56, 788, 539, 788)
    canvas.setFillColor(GREY)
    canvas.setFont("LabSans", 9)
    canvas.drawString(56, 801, "CENG519  /  NETWORK SECURITY")
    canvas.setStrokeColor(RULE)
    canvas.setLineWidth(0.6)
    canvas.line(56, 44, 539, 44)
    canvas.drawString(56, 29, doc.author)
    canvas.drawRightString(539, 29, f"{doc.title}   /   {doc.page}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("title")
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(args.output), pagesize=(595, 842),
                            leftMargin=(595 - WIDTH) / 2, rightMargin=(595 - WIDTH) / 2,
                            topMargin=73, bottomMargin=58,
                            title=args.title, author="Fevzi Fırat Tatar")
    doc.build(list(flowables(args.source)), onFirstPage=chrome, onLaterPages=chrome)


if __name__ == "__main__":
    main()
