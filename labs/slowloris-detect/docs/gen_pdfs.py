#!/usr/bin/env python3
"""Offline PDF build for this lab's TeX and Markdown subset (PyMuPDF 1.26.5).

Use `make pdfs` or pass individual PDF names. The inputs are never executed.
MuPDF's HTML compositor embeds its own fonts; no TeX or system fonts needed.
"""

import io
import re
import sys
from html import escape, unescape
from pathlib import Path
from textwrap import dedent

import pymupdf as pdf


ROOT = Path(__file__).resolve().parent
DOCUMENTS = {
    "report.pdf": ("report.tex", "Research report"),
    "slowloris-detect.pdf": ("slowloris-detect.tex", "Student manual"),
    "instructor-guide.pdf": ("instructor-guide.md", "Instructor guide"),
}
PAGE = pdf.paper_rect("a4")
BODY = PAGE + (60, 65, -60, -62)
CSS = """
body { margin:0; color:#203446; font-family:sans-serif; line-height:1.42 }
.report { font-family:serif }
h1,h2,h3,p,ul,ol,pre { margin:0 }
h1,h2,h3 { font-family:sans-serif; color:#143654; line-height:1.22 }
h1 { font-size:17pt }
h2 { font-size:15pt }
h3 { font-size:12pt; color:#036864 }
.author { font-family:sans-serif; font-size:12pt; color:#036864 }
.note,.caption { font:9.5pt sans-serif; color:#40586b }
.abstract,.question,pre { padding:9pt 12pt; background-color:#eff6f7;
                           border-left:2pt solid #13817b }
.abstract { font-size:10.8pt }
.question { font-size:10.4pt }
.question strong { color:#036864 }
code,pre { font-family:monospace; color:#0a4f66; font-size:90% }
code { white-space:nowrap }
.report code { white-space:normal }
pre { background-color:#f0f4f8; border-left-color:#366286 }
ol,ul { padding-left:20pt }
li { margin-bottom:3pt }
.references { font-size:10pt }
img { width:100% }
.caption { margin-top:5pt }
table { font:9.6pt sans-serif; border-spacing:0 }
td,th { padding:4pt 6pt; text-align:left; border-bottom:0.5pt solid #cedde5 }
th { background-color:#173c58; color:white }
.stripe { background-color:#f1f6f8 }
"""


def plain(html):
    return " ".join(unescape(re.sub("<[^>]+>", "", html.replace("<br/>", " "))).split())


def table(rows, inline):
    html = "<table>"
    for i, row in enumerate(rows):
        if len(row) != len(rows[0]):
            raise ValueError(f"Inconsistent table columns: {row}")
        cell = "th" if not i else "td"
        html += '<tr class="stripe">' if i and i % 2 == 0 else "<tr>"
        for value in row:
            html += f"<{cell}>{inline(value.strip())}</{cell}>"
        html += "</tr>"
    return html + "</table>"


def listing(text):
    return "<pre>" + escape(dedent(text.strip("\n"))) + "</pre>"


def items(entries, ordered=False, style=""):
    tag = "ol" if ordered else "ul"
    body = "".join(f"<li>{entry}</li>" for entry in entries)
    return f'<{tag} class="{style}">{body}</{tag}>'


def markdown_inline(text):
    # Code spans are literal, including underscores, tildes and double dashes.
    def prose(part):
        return re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escape(unescape(part)))

    return "".join(f"<code>{escape(part)}</code>" if i % 2 else prose(part)
                   for i, part in enumerate(text.split("`")))


def markdown_blocks(source):
    for block in re.split(r"\n\s*\n", source.strip()):
        if block.startswith("```"):
            yield "code", listing(block.split("\n", 1)[1].removesuffix("```"))
        elif block.startswith("|"):
            rows = [line.strip("|").split("|") for line in block.splitlines()]
            yield "table", table([rows[0]] + rows[2:], markdown_inline)
        elif block.startswith("#"):
            level, title = block.split(" ", 1)
            yield f"h{len(level)}", markdown_inline(title)
        elif re.match(r"(-|\d+\.) ", block):
            entries = re.split(r"(?m)^(?:-|\d+\.) ", block)[1:]
            yield "list", items(map(markdown_inline, entries), block[0].isdigit())
        else:
            yield "p", markdown_inline(block)


def tex_inline(text):
    text = " ".join(text.split()).replace(r"\c{C}", "Ç").replace(r"\and", " and ")
    text = re.sub(r"\\string~|~", lambda m: " " if m[0] == "~" else "~", text)
    text = text.replace(r"\textasciitilde{}", "~").replace("{=}", "=")
    text = re.sub(r"\\([_%&#$])", r"\1", text)
    text = escape(text).replace(r"\\", "<br/>")
    text = re.sub(r"\\\((.*?)\\\)", r"<em>\1</em>", text)
    tags = {"texttt": "code", "url": "code", "emph": "em", "textit": "em", "textbf": "strong"}

    def wrap(match):
        tag = tags[match[1]]
        return f"<{tag}>{match[2]}</{tag}>"

    while True:
        text, count = re.subn(r"\\(" + "|".join(tags) + r")\{([^{}]*)\}", wrap, text)
        if not count:
            break
    if re.search(r"[\\{}]", text):
        raise ValueError(f"Unsupported TeX markup: {text}")
    return re.sub(r"<code>.*?</code>|---|--",
                  lambda m: {"---": "—", "--": "–"}.get(m[0], m[0]), text)


def tex_blocks(source):
    preamble, body = source.split(r"\begin{document}")
    body = body.split(r"\end{document}")[0]
    keys = re.findall(r"\\bibitem\{([^}]+)\}", body)

    def citation(match):
        return "[" + ", ".join(str(keys.index(key.strip()) + 1)
                               for key in match[1].split(",")) + "]"

    body = re.sub(r"\\cite\{([^}]+)\}", citation, body)
    if r"\maketitle" in body:
        # Capture nested groups (notably cedillas), not just the first '}'.
        for macro, kind in (("title", "h1"), ("author", "author")):
            value = re.search(r"\\" + macro + r"\{((?:[^{}]|\{[^{}]*\})*)\}", preamble)
            yield kind, tex_inline(value[1])
        body = body.replace(r"\maketitle", "")

    # Separate structural commands before joining wrapped prose and list items.
    section = question = 0
    pattern = (r"\\begin\{(\w+)\}(.*?)\\end\{\1\}"
               r"|\\(section|subsection|subsubsection)(\*?)\{(.*?)\}"
               r"|\\includegraphics(?:\[[^]]*\])?\{(.*?)\}"
               r"|\\(copyrightnotice|myquestion)\b")
    offset = 0
    for match in re.finditer(pattern, body, re.S):
        for para in re.split(r"\n\s*\n", body[offset:match.start()].strip()):
            if para:
                yield "p", tex_inline(para)
        env, content, heading, star, title, image, macro = match.groups()
        offset = match.end()
        if heading:
            prefix = ""
            if heading == "section" and not star:
                section += 1
                prefix = f"{section}. "
            yield "h2" if heading == "section" else "h3", prefix + tex_inline(title)
        elif image:
            if not (ROOT / image).is_file():
                raise FileNotFoundError(image)
            caption = re.match(r"\s*(Figure \d+\..*?)(?=\n\s*\n|$)", body[offset:], re.S)
            html = f'<img src="{escape(image)}"/>'
            if caption:
                html += f'<p class="caption">{tex_inline(caption[1])}</p>'
                offset += caption.end()
            yield "figure", html
        elif macro == "copyrightnotice":
            header = (ROOT / "header.tex").read_text(encoding="utf-8")
            credits = re.search(r"\\newcommand\{\\labcredits\}\{(.*?)\}\n", header, re.S)
            yield "note", tex_inline(credits[1])
        elif macro == "myquestion":
            question += 1
            prompt = re.match(r"(.*?)(?=\n\s*(?:\n|\\myquestion)|$)", body[offset:], re.S)
            yield "question", f"<strong>Question {question}:</strong> {tex_inline(prompt[1])}"
            offset += prompt.end()
        elif env == "center":
            title = re.search(r"\{\\LARGE\s+(.*?)\}", content, re.S)
            yield "h1", tex_inline(title[1])
        elif env == "abstract":
            yield "abstract", "<strong>Abstract.</strong> " + tex_inline(content)
        elif env == "verbatim":
            yield "code", listing(content)
        elif env in ("itemize", "enumerate"):
            entries = re.split(r"\\item\b", content)[1:]
            yield "list", items(map(tex_inline, entries), env == "enumerate")
        elif env == "tabular":
            data = re.sub(r"^\{[^}]*\}", "", content).replace(r"\hline", "")
            rows = [re.split(r"(?<!\\)&", row) for row in data.split(r"\\") if row.strip()]
            yield "table", table(rows, tex_inline)
        elif env == "thebibliography":
            yield "h2", "References"
            entries = re.split(r"\\bibitem\{[^}]+\}", content)[1:]
            yield "list", items(map(tex_inline, entries), True, "references")
        else:
            raise ValueError(f"Unsupported TeX environment: {env}")
    if body[offset:].strip():
        yield "p", tex_inline(body[offset:])


def layout(blocks, report):
    """Measure whole blocks, then balance page breaks without orphan headings."""
    archive = pdf.Archive(str(ROOT))
    stories = []
    for kind, html in blocks:
        tag = kind if kind in ("h1", "h2", "h3") else "div"
        html = f'<{tag} class="{kind}">{html}</{tag}>'
        if report:
            html = f'<div class="report">{html}</div>'
        story = pdf.Story(html, user_css=CSS, em=11, archive=archive)
        more, bounds = story.place((0, 0, BODY.width, BODY.height))
        if more:
            raise ValueError(f"Block exceeds one page: {plain(html)[:80]}")
        stories.append((story, bounds[3]))

    # Minimize squared white space, favoring breaks at section boundaries.
    n = len(blocks)
    costs = [float("inf")] * n + [0]
    breaks = [None] * n
    for i in reversed(range(n)):
        height = 0
        for j in range(i, n):
            kind, html = blocks[j]
            height += stories[j][1] + (gap(kind) if j > i else 0)
            if height > BODY.height:
                break
            if kind in ("h1", "h2", "h3", "author") or plain(html).endswith(":"):
                continue
            cost = costs[j + 1] + (BODY.height - height) ** 2
            if j + 1 < n and blocks[j + 1][0] not in ("h2", "h3"):
                cost += 30000
            if cost < costs[i]:
                costs[i], breaks[i] = cost, j + 1

    stream = io.BytesIO()
    writer = pdf.DocumentWriter(stream)
    outline = []
    i = page = 0
    while i < n:
        end = breaks[i]
        if end is None:
            raise ValueError(f"Cannot paginate near block {i}")
        device = writer.begin_page(PAGE)
        page += 1
        y = BODY.y0
        for j in range(i, end):
            kind, html = blocks[j]
            if kind in ("h2", "h3"):
                outline.append([1 if kind == "h2" else 2, plain(html), page])
            if j > i:
                y += gap(kind)
            story, height = stories[j]
            story.draw(device, pdf.Matrix(1, 0, 0, 1, BODY.x0, y))
            y += height
        writer.end_page()
        i = end
    writer.close()
    doc = pdf.open(stream=stream.getvalue(), filetype="pdf")
    doc.set_toc(outline)
    return doc


def gap(kind):
    return 14 if kind in ("h2", "h3") else 8


def build(target):
    filename, label = DOCUMENTS[target]
    source = (ROOT / filename).read_text(encoding="utf-8")
    parse = tex_blocks if filename.endswith(".tex") else markdown_blocks
    blocks = list(parse(source))
    title = plain(blocks[0][1])
    author = next((plain(html) for kind, html in blocks if kind == "author"), "")
    with layout(blocks, target == "report.pdf") as doc:
        doc.set_metadata({"title": title, "author": author, "subject": label})
        for page in doc:
            for word in page.get_text("words"):
                if pdf.Rect(word[:4]) not in BODY + (-2, -10, 2, 5):
                    raise ValueError(f"{target} p.{page.number + 1}: overflow at {word[4]}")
            navy, teal = (0.08, 0.21, 0.33), (0.02, 0.4, 0.39)
            page.insert_text((BODY.x0, 38), "LABTAINERS    /    NETWORK SECURITY",
                             fontname="hebo", fontsize=9, color=teal)
            page.insert_text((BODY.x1 - pdf.get_text_length(label, fontsize=9), 38),
                             label, fontsize=9, color=navy)
            page.draw_line((BODY.x0, 47), (BODY.x1, 47), color=teal, width=0.75)
            page.draw_line((BODY.x0, 799), (BODY.x1, 799), color=navy, width=0.35)
            page.insert_text((BODY.x0, 815), "slowloris-detect", fontsize=9, color=navy)
            count = f"{page.number + 1}   /   {len(doc)}"
            page.insert_text((BODY.x1 - pdf.get_text_length(count, fontsize=9), 815),
                             count, fontsize=9, color=navy)
        (ROOT / target).write_bytes(doc.tobytes(garbage=4, deflate=True, no_new_id=True))
        print(f"{target}: {len(doc)} pages")


if __name__ == "__main__":
    for name in sys.argv[1:] or DOCUMENTS:
        build(name)
