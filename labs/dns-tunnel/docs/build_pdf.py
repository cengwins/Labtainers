#!/usr/bin/env python3
"""Render the lab's Markdown sources to paginated PDFs using ReportLab."""

import argparse
import os
import re
from html import escape
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    PageBreak, Paragraph, Preformatted, SimpleDocTemplate,
)

NAVY = colors.HexColor("#182C44")
TEAL = colors.HexColor("#006E66")
GREY = colors.HexColor("#536374")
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
