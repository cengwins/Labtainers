#!/usr/bin/env python3
"""Portable LaTeX build: run from any directory after installing the listed packages."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess

DOCS = Path(__file__).resolve().parent
NAMES = ("milestone1-proposal", "milestone2-progress", "milestone3-summary", "technical-report", "synflood-beamer", "student-guide", "instructor-guide")
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("documents", nargs="*", metavar="DOCUMENT")
args = parser.parse_args()
args.documents = args.documents or [n for n in NAMES if (DOCS / (n + ".tex")).is_file()]
if any(name not in NAMES for name in args.documents):
    parser.error("Choose document names from: " + ", ".join(NAMES))
engine = shutil.which("pdflatex")
if not engine:
    raise SystemExit("Install a TeX distribution with pdflatex first")
env = os.environ.copy()
env["TEXINPUTS"] = str(DOCS / "template") + os.pathsep + env.get("TEXINPUTS", "") + os.pathsep
build = DOCS / ".build"
build.mkdir(exist_ok=True)
for name in args.documents:
    for _ in range(2):
        subprocess.run([engine, "-halt-on-error", "-interaction=nonstopmode", "-no-shell-escape",
            "-output-directory=" + str(build), name + ".tex"], cwd=DOCS, env=env, check=True)
    shutil.copyfile(build / (name + ".pdf"), DOCS / (name + ".pdf"))
print("Built " + ", ".join(args.documents))
