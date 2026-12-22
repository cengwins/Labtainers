"""Score 16 consecutive five-minute windows of the archived benign DNS traffic."""
import argparse
import csv
from pathlib import Path
import subprocess
import sys
import tempfile

lab = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(lab / "resolver"))
from detector import parse

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("query_log", type=Path)
args = parser.parse_args()

with tempfile.TemporaryDirectory() as directory:
    windows = [[] for _ in range(16)]
    benign_rows = []
    for line in args.query_log.read_text().splitlines():
        query = parse(line)
        if query and query[1] == "192.168.50.11":
            benign_rows.append((query[0], line))
    if not benign_rows or benign_rows[-1][0] - benign_rows[0][0] < len(windows) * 300:
        raise ValueError("Expected at least 80 minutes of benign DNS traffic")
    start = benign_rows[0][0]
    for timestamp, line in benign_rows:
        index = int((timestamp - start) // 300)
        if index < len(windows):
            windows[index].append(line)
    output = Path(directory)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["window", "seconds", "benign_queries", "method_a_flags", "method_b_alerts"])
    for index, rows in enumerate(windows, 1):
        work = output / str(index)
        work.mkdir()
        source = work / "queries.log"
        source.write_text("\n".join(rows) + "\n")
        subprocess.run([sys.executable, "-B", str(lab / "resolver/detector.py"), "--batch",
                        "--file", str(source), "--log-dir", str(work)],
                       check=True, stdout=subprocess.DEVNULL)
        flags = len((work / "query-flags.log").read_text().splitlines())
        alerts = len((work / "alerts.log").read_text().splitlines())
        writer.writerow([index, 300, len(rows), flags, alerts])
