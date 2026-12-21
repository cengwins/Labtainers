"""Add readable source notes to existing chart workbooks, preserving chart data."""
from io import BytesIO
import json
from pathlib import Path
import posixpath
import re
import sys
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font

source, target, build_path = map(Path, sys.argv[1:])
if target.exists():
    raise SystemExit("Refusing to overwrite an authored staging file")
build = json.loads(build_path.read_text())
updates = {}
with ZipFile(source) as archive:
    parts = sorted([name for name in archive.namelist() if re.search(r"/charts/chart[0-9]+[.]xml$", name)],
                   key=lambda name: int(re.search(r"chart([0-9]+)", name).group(1)))
    if len(parts) != len(build["chartSources"]):
        raise SystemExit("Chart sources do not match actual package parts")
    for chart, citation in zip(parts, build["chartSources"]):
        rels = posixpath.join(posixpath.dirname(chart), "_rels", posixpath.basename(chart) + ".rels")
        tree = ET.fromstring(archive.read(rels))
        relation = next(row for row in tree if row.get("Type", "").endswith("/package"))
        workbook_path = posixpath.normpath(posixpath.join(posixpath.dirname(chart), relation.get("Target"))).lstrip("/")
        if workbook_path in updates:
            raise SystemExit("Shared chart workbook requires explicit combined source authoring")
        workbook = load_workbook(BytesIO(archive.read(workbook_path)))
        sheet = workbook.active
        last, columns = sheet.max_row, sheet.max_column
        before = [[sheet.cell(r,c).value for c in range(1,columns+1)] for r in range(1,last+1)]
        for row in sheet:
            for cell in row:
                cell.font = Font(name=build["font"], size=11, bold=cell.row == 1)
                if isinstance(cell.value,str) and "\n" in cell.value:
                    cell.alignment = Alignment(wrap_text=True,vertical="center")
                    sheet.row_dimensions[cell.row].height = 30
        for column in range(1, columns+1):
            sheet.column_dimensions[sheet.cell(1,column).column_letter].width = 26
        sheet.cell(last+2,1,"Source").font = Font(name=build["font"],size=11,bold=True)
        sheet.cell(last+3,1,citation).font = Font(name=build["font"],size=11)
        sheet.cell(last+3,1).alignment = Alignment(wrap_text=True,vertical="top")
        sheet.merge_cells(start_row=last+3,start_column=1,end_row=last+5,end_column=max(2,columns))
        sheet.row_dimensions[last+3].height = 35
        if before != [[sheet.cell(r,c).value for c in range(1,columns+1)] for r in range(1,last+1)]:
            raise SystemExit("Source-note authoring changed plotted data")
        stream = BytesIO();workbook.save(stream);updates[workbook_path] = stream.getvalue()
    with ZipFile(target,"w") as result:
        for item in archive.infolist():
            result.writestr(item, updates.get(item.filename, archive.read(item.filename)))
print(json.dumps({"workbooks_with_sources":len(updates),"plotted_values_unchanged":True}))
