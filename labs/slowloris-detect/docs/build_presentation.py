#!/usr/bin/env python3
"""Render slides.md to editable PowerPoint and an audience PDF, entirely offline."""

import csv
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from fpdf import FPDF
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, MSO_AUTO_SIZE, PP_ALIGN
from pptx.util import Pt

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "eval"))
from build_figures import BLUE, INK, MUTED, TEAL, font  # noqa: E402

WIDTH, HEIGHT = 960, 540  # points, 16:9
WHITE, MINT, PALE, RULE = "#FFFFFF", "#80E3CF", "#F1F6F9", "#CFDDE5"
OUT = ROOT / "slowloris-detect-slides"
SLIDE_COUNT = 10


@dataclass
class Slide:
    title: str
    section: str
    items: list
    figure: str
    notes: str


def load_slides():
    text = (ROOT / "slides.md").read_text(encoding="utf-8")
    slides = []
    for block in re.split(r"^# ", text, flags=re.M)[1:]:
        body, notes = block.split("\nNotes: ", 1)
        title, section, *lines = body.splitlines()
        items = [line[2:].split(" | ") for line in lines if line.startswith("- ")]
        figure = re.search(r"^!\[.*?\]\((.+?)\)$", body, re.M)
        slides.append(Slide(title, section.removeprefix("Section: "), items,
                            figure[1] if figure else "", notes.strip()))
    if len(slides) != SLIDE_COUNT or not all(s.notes for s in slides):
        raise ValueError(f"Expected {SLIDE_COUNT} slides with speaker notes")
    verify_proxy_results(slides[-1].items)
    return slides


def verify_proxy_results(items):
    """Keep the readable Markdown comparison in sync with the retained Docker rows."""
    labels = {"open": "Open proxy", "backend_timeout": "Backend timeout", "edge": "Edge limiting"}
    with (ROOT.parent / "eval/results_haproxy.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 3 or {row["label"] for row in rows} != labels.keys():
        raise ValueError("Expected one HAProxy observation for each condition")
    for row in rows:
        record = [labels[row["label"]], f'{row["probes_ok"]}/{row["probes_total"]}',
                  row["backend1_busy"], row["backend2_busy"]]
        if record not in items[1:-1] or f'N = {row["n_conn"]} connections' not in items[0][0]:
            raise ValueError(f"Q6 slide differs from results_haproxy.csv: {row['label']}")


def rgb(color):
    return RGBColor.from_string(color[1:])


class Deck:
    """One layout in points for both formats. Notes go only to PowerPoint."""

    def __init__(self, title, authors):
        self.ppt = Presentation()
        self.ppt.slide_width, self.ppt.slide_height = Pt(WIDTH), Pt(HEIGHT)
        # python-pptx updates the dimensions but retains the default 4:3 preset.
        self.ppt._element.sldSz.set("type", "screen16x9")
        self.ppt.core_properties.title = title
        self.ppt.core_properties.author = authors
        self.pdf = FPDF(unit="pt", format=(WIDTH, HEIGHT))
        self.pdf.set_auto_page_break(False)
        self.pdf.set_title(title)
        self.pdf.set_author(authors)
        self.family = font(20).getname()[0]
        for bold in (False, True):
            self.pdf.add_font("Lab", style="B" if bold else "", fname=font(20, bold).path)

    def rect(self, x, y, w, h, color):
        shape = self.slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, *map(Pt, (x, y, w, h)))
        shape.fill.solid()
        shape.fill.fore_color.rgb = rgb(color)
        shape.line.fill.background()
        shape.shadow.inherit = False
        self.pdf.set_fill_color(*rgb(color))
        self.pdf.rect(x, y, w, h, style="F")

    def text(self, x, y, width, height, value, size, color=INK, bold=False, placeholder=None):
        # Match line breaks across renderers; leave room for font substitution in Office.
        while size >= 13:
            self.pdf.set_font("Lab", "B" if bold else "", size)
            lines = [""]
            for word in value.split():
                candidate = (lines[-1] + " " + word).strip()
                if self.pdf.get_string_width(candidate) > width * .97:
                    lines.append(word)
                else:
                    lines[-1] = candidate
            pitch = size * 1.24
            if pitch * len(lines) <= height and all(self.pdf.get_string_width(s) <= width for s in lines):
                break
            size -= 1
        else:
            raise ValueError(f"Text does not fit: {value}")
        box = tuple(map(Pt, (x, y, width, height)))
        if placeholder is not None:
            shape = self.slide.placeholders[placeholder]
            shape.left, shape.top, shape.width, shape.height = box
        else:
            shape = self.slide.shapes.add_textbox(*box)
        shape.name = value[:60]
        frame = shape.text_frame
        frame.clear()
        frame.word_wrap = False
        frame.auto_size = MSO_AUTO_SIZE.NONE
        frame.margin_top = frame.margin_bottom = frame.margin_left = frame.margin_right = 0
        frame.vertical_anchor = MSO_ANCHOR.TOP
        paragraph = frame.paragraphs[0]
        paragraph.alignment = PP_ALIGN.LEFT
        paragraph.space_after = paragraph.space_before = Pt(0)
        paragraph.line_spacing = Pt(pitch)
        paragraph.text = "\v".join(lines)
        style = paragraph.font
        style.name, style.size, style.bold = self.family, Pt(size), bold
        style.color.rgb = rgb(color)
        self.pdf.set_text_color(*rgb(color))
        for i, line in enumerate(lines):
            self.pdf.text(x, y + size + i*pitch, line)

    def picture(self, filename, x, y, width):
        path = ROOT / filename
        with Image.open(path) as image:
            height = width * image.height / image.width
        if y + height > 499:
            raise ValueError(f"Figure overlaps the footer: {filename}")
        alt = path.with_suffix(".png.txt").read_text(encoding="utf-8").strip()
        picture = self.slide.shapes.add_picture(str(path), *map(Pt, (x, y, width, height)))
        picture.name = path.name
        picture._element.nvPicPr.cNvPr.set("descr", alt)
        self.pdf.image(str(path), x, y, width, height, alt_text=alt)

    def render(self, n, content):
        dark = n in (1, 9, 10)
        layout = self.ppt.slide_layouts[0 if n == 1 else 5]  # Title Slide / Title Only
        self.slide = self.ppt.slides.add_slide(layout)
        self.slide.notes_slide.notes_text_frame.text = content.notes
        self.pdf.add_page()
        background = INK if dark else WHITE
        fill = self.slide.background.fill
        fill.solid()
        fill.fore_color.rgb = rgb(background)
        self.pdf.set_fill_color(*rgb(background))
        self.pdf.rect(0, 0, WIDTH, HEIGHT, style="F")
        accent = MINT if dark else TEAL
        secondary = RULE if dark else MUTED
        self.rect(40, 34, 29, 5, accent)
        self.text(80, 26, 830, 23, content.section.upper(), 15, accent, True)
        self.rect(40, 500, 880, 1, MUTED if dark else RULE)
        self.text(40, 509, 810, 22, "SLOWLORIS-DETECT    /    LABTAINERS", 13, secondary, True)
        self.text(865, 509, 60, 22, f"{n:02} / {SLIDE_COUNT}", 13, secondary, True)
        if n == 1:
            self.cover(content)
            return
        self.text(40, 59, 884, 50, content.title, 36, WHITE if dark else INK, True, 0)
        if n == 3:
            self.picture(content.figure, 40, 110, 880)
        elif n in (5, 6):
            self.results(content)
        elif n == 9:
            self.recovery(content.items)
        elif n == 10:
            self.proxy_comparison(content.items)
        else:
            self.columns(n, content.items)

    def cover(self, content):
        question, authors, result = content.items
        self.text(40, 128, 565, 78, content.title, 57, WHITE, True, 0)
        self.text(42, 224, 520, 139, question[0], 29, RULE, placeholder=1)
        self.text(42, 411, 550, 40, authors[0], 22, WHITE, True)
        self.rect(629, 114, 291, 327, TEAL)
        self.text(654, 152, 247, 100, result[0], 72, WHITE, True)
        self.text(655, 266, 241, 153, result[1], 21, WHITE)

    def columns(self, n, items):
        top = 141
        if n == 2:
            self.text(40, 112, 880, 35, items[0][0], 21, MUTED)
            items = items[1:]
            top = 170
        count = len(items)-1
        width = (880 - 22*(count-1))/count
        for index, item in enumerate(items[:-1]):
            x = 40 + index*(width+22)
            accent = (BLUE, TEAL, INK)[index]
            self.rect(x, top, width, 387-top, PALE)
            self.rect(x, top, width, 5, accent)
            left, inner = x+19, width-35
            if n == 4:
                self.text(left, 160, inner, 48, f"0{index+1}", 33, accent, True)
                self.text(left, 215, inner, 37, item[0], 24, INK, True)
                self.text(left, 261, inner, 117, item[1], 19, MUTED)
            elif n == 8:
                self.text(left, 157, inner, 62, item[0], 44, accent, True)
                self.text(left, 223, inner, 37, item[1], 23, INK, True)
                self.text(left, 270, inner, 105, item[2], 20, MUTED)
            elif n == 7:
                self.text(left, 169, inner, 76, item[0], 55, accent, True)
                self.text(left, 251, inner, 127, item[1], 22)
            else:
                self.text(left, 193, inner, 51, item[0], 32, accent, True)
                self.text(left, 251, inner, 127, item[1], 22)
        self.rect(40, 417, 5, 55, TEAL)
        self.text(61, 418, 859, 60, items[-1][0], 22, INK, True)

    def results(self, content):
        self.picture(content.figure, 21, 113, 635)
        self.rect(670, 124, 250, 355, PALE)
        for i, (number, body) in enumerate(content.items):
            y = 142 + 155*i
            self.text(687, y, 219, 51, number, 37, BLUE if i == 0 else TEAL, True)
            self.text(687, y+54, 220, 122 if i else 96, body, 18)

    def recovery(self, items):
        self.text(40, 151, 870, 88, items[0][0], 60, MINT, True)
        self.text(42, 253, 830, 96, items[1][0], 28, WHITE)
        self.rect(42, 379, 5, 83, MINT)
        self.text(64, 378, 182, 38, items[2][0], 20, MINT, True)
        self.text(248, 378, 655, 90, items[2][1], 20, RULE)

    def proxy_comparison(self, items):
        self.text(40, 114, 880, 33, items[0][0], 21, RULE)
        columns = [(54, 249), (315, 184), (510, 193), (719, 197)]
        headings = ("Condition", "Probes passed", "Busy workers · B1", "Busy workers · B2")
        for (x, width), heading in zip(columns, headings):
            self.text(x, 171, width, 31, heading, 19, MINT, True)
        for i, row in enumerate(items[1:-1]):
            top = 208 + 58*i
            self.rect(40, top, 880, 1, MUTED)
            for (x, width), cell in zip(columns, row):
                self.text(x, top+11, width, 39, cell, 24, WHITE if i < 2 else MINT, True)
        self.text(42, 387, 875, 26, "B1 and B2 are the two backends. A status timeout leaves the count unknown.", 16, RULE)
        self.text(42, 427, 875, 60, items[-1][0], 21, WHITE, True)


def main():
    slides = load_slides()
    deck = Deck(slides[0].title, slides[0].items[1][0])
    for n, content in enumerate(slides, 1):
        deck.render(n, content)
    deck.ppt.save(OUT.with_suffix(".pptx"))
    deck.pdf.output(OUT.with_suffix(".pdf"))
    print(f"Wrote {len(slides)} slides to {OUT}.pptx and {OUT}.pdf")


if __name__ == "__main__":
    main()
