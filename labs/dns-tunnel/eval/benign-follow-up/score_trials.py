"""Score paired windows of the benign DNS trials."""
import argparse
from collections import Counter
import csv
from datetime import datetime
from pathlib import Path
import subprocess
import sys
import tempfile

args = argparse.ArgumentParser(description=__doc__)
args.add_argument("--study", choices=["five-minute", "ten-minute"], required=True)
args.add_argument("log_directory", type=Path)
parsed = args.parse_args()
detector_script = Path(__file__).resolve().parents[2] / "resolver" / "detector.py"
sys.path.insert(0, str(detector_script.parent))
from detector import parse, split_name

writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(["seed", "duration_s", "queries", "method_a_flags", "benign_episodes",
                 "method_b_alerted_episodes", "noerror", "nxdomain", "other_responses"])
with tempfile.TemporaryDirectory(prefix="c519-live-benign-score-") as stamp_path:
    for trial in range(1, 6):
        trial_path = parsed.log_directory / str(trial)
        client_rows = (trial_path / "benign.log").read_text().splitlines()
        header = client_rows[0].split()
        start = datetime.fromisoformat(header[2].replace("Z", "+00:00")).timestamp()
        seed = int(dict(item.split("=", 1) for item in header[3:])["seed"])
        client_ip = client_rows[1].split()[1]
        query_rows = []
        for line in (trial_path / "resolver.log").read_text().splitlines():
            query = parse(line)
            if query and query[1] == client_ip:
                query_rows.append((query, line))
        if len(query_rows) != len(client_rows) - 1:
            raise ValueError(f"Trial {trial} has different query counts in the two logs")
        for (query, _), client_row in zip(query_rows, client_rows[1:]):
            _, _, name, qtype, _, _ = client_row.split()
            if (query[2].rstrip(".").lower(), query[3].upper()) != (
                    name.rstrip(".").lower(), qtype.upper()):
                raise ValueError(f"Trial {trial} has an unmatched query between logs")
        for seconds in ((120, 300) if parsed.study == "five-minute" else (300, 600)):
            score_dir = Path(stamp_path) / f"{trial}-{seconds}"
            score_dir.mkdir()
            matching = [(query, line) for query, line in query_rows if query[0] < start + seconds]
            query_file = score_dir / "queries.log"
            query_file.write_text("".join(line + "\n" for _, line in matching))
            subprocess.run([sys.executable, "-B", str(detector_script), "--batch", "--file",
                            str(query_file), "--log-dir", str(score_dir)],
                           check=True, stdout=subprocess.DEVNULL)
            flags = len((score_dir / "query-flags.log").read_text().splitlines())
            episodes = {split_name(query[2])[1] for query, _ in matching}
            alerts = {line.split()[2] for line in (score_dir / "alerts.log").read_text().splitlines()}
            responses = Counter(row.split()[4] for row in client_rows[1:len(matching) + 1])
            writer.writerow([seed, seconds, len(matching), flags, len(episodes),
                             len(alerts), responses["NOERROR"], responses["NXDOMAIN"],
                             sum(responses.values()) - responses["NOERROR"] - responses["NXDOMAIN"]])
