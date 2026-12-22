"""Rebuild and test the Git-visible course files without touching the index."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unicodedata

import pymupdf
from pptx import Presentation


LAB = Path(__file__).resolve().parents[1]
ROOT = LAB.parents[1]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def check_documents(folder):
    for filename, expected in (
        ("report.pdf", ["Halil Hilmi Çakanel", "0/1", "References"]),
        ("slowloris-detect.pdf", ["~/detector.conf", "~/benign.log", "~/haproxy.cfg"]),
        ("instructor-guide.pdf", ["pregrade.sh", "mitigation_restores"]),
        ("slowloris-detect-slides.pdf", ["0/1", "Backend timeout"]),
    ):
        with pymupdf.open(folder / filename) as doc:
            text = unicodedata.normalize("NFKC", " ".join(p.get_text() for p in doc))
            text = " ".join(text.split())
            for item in expected:
                assert item in text, (filename, item)
            if filename == "report.pdf":
                assert 6 <= len(doc) <= 10
                assert sum(len(p.get_images()) for p in doc) >= 3
            if filename.endswith("-slides.pdf"):
                assert len(doc) == 10 and "Speaker notes:" not in text
    deck = Presentation(folder / "slowloris-detect-slides.pptx")
    assert len(deck.slides) == 10 and deck.slide_masters and deck.slide_layouts
    assert all(slide.has_notes_slide and slide.notes_slide.notes_text_frame.text.strip()
               for slide in deck.slides)


def verify(work):
    lab = work / LAB.relative_to(ROOT)
    candidates = git("ls-files", "-z", "--cached", "--others", "--exclude-standard",
                     "--", str(LAB.relative_to(ROOT))).decode().split("\0")
    files = [Path(name) for name in candidates if name and (ROOT / name).is_file()]
    for path in files:
        assert not str(path).endswith((".tar.gz", ".lab", ".pcap", ".pcapng", ".pyc")), path
        assert "runs" not in path.parts, path
        dst = work / path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / path, dst)
    assert len(list((lab / "eval/saved").glob("*/*.log"))) == 6
    assert os.access(lab / "instr_config/pregrade.sh", os.X_OK)
    check_documents(lab / "docs")
    # Use the framework modules from HEAD, not changes below scripts/ or
    # untracked caches. Only Python modules are needed for parser replay.
    for folder in ("labtainer-student/bin", "labtainer-student/lab_bin",
                   "labtainer-instructor/assess_bin"):
        names = git("ls-tree", "-r", "--name-only", "HEAD", "scripts/" + folder).decode()
        for name in names.splitlines():
            if name.endswith(".py"):
                dst = work / name
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(git("show", "HEAD:" + name))
    env = dict(os.environ, LABTAINER_DIR=str(work), PYTHONDONTWRITEBYTECODE="1")
    for path in (lab / "docs").glob("*.pdf"):
        path.unlink()
    (lab / "docs/slowloris-detect-slides.pptx").unlink()
    shutil.rmtree(lab / "docs/figures")
    subprocess.run(["make", "-B", "-C", "docs", "all"], cwd=lab, env=env, check=True)
    check_documents(lab / "docs")
    subprocess.run(["bash", "eval/verify_local.sh"], cwd=lab, env=env, check=True)
    print("PASS: %d Git-visible candidate files; clean document build and offline checks" % len(files))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="course-copy-") as tmp:
        verify(Path(tmp))
