#!/usr/bin/env python3
"""Compare the lab's DNS detectors on five scenarios with five recorded seeds."""

import argparse
import csv
import statistics
import subprocess
import sys
from collections import Counter
from pathlib import Path

RESOLVER = Path(__file__).resolve().parents[1] / "resolver"
sys.path.insert(0, str(RESOLVER))
from make_trace import SCENARIOS, observations, write_trace

SEEDS = (519, 520, 521, 522, 523)
EVAL_DOMAIN = "sync-cdn-100519.test"
COUNTS = ("tp", "fp", "tn", "fn")
RATES = ("precision", "recall", "f1", "fpr")
FIELDS = ("scenario", "seed", "method", "unit", *COUNTS, *RATES, "first_alert_s")


def divide(numerator, denominator):
    return numerator / denominator if denominator else None


def metrics(truth, predictions):
    tp = sum(truth[key] for key in predictions)
    fp = len(predictions) - tp
    fn = sum(truth.values()) - tp
    tn = len(truth) - tp - fp - fn
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, precision=divide(tp, tp + fp),
                recall=divide(tp, tp + fn), f1=divide(2 * tp, 2 * tp + fp + fn),
                fpr=divide(fp, fp + tn))


def rows_for_run(scenario, seed, directory):
    trace = directory / "trace"
    output = directory / "detector"
    write_trace(trace, observations(scenario, seed, EVAL_DOMAIN))
    run = subprocess.run([sys.executable, str(RESOLVER / "detector.py"), "--batch",
                          "--file", str(trace / "queries.txt"), "--log-dir", str(output)],
                         check=True, stdout=subprocess.PIPE, text=True)
    with (trace / "truth.csv").open(newline="") as stream:
        truth_rows = list(csv.DictReader(stream))
    if not run.stdout.startswith(f"queries={len(truth_rows)} "):
        raise ValueError("detector did not parse every fixture line")
    query_truth = {}
    parent_by_query = {}
    episode_truth = {}
    event_time = {}
    for row in truth_rows:
        key = (row["utc"], row["client"], row["qname"], row["qtype"])
        episode = (row["client"], row["domain"])
        positive = row["label"] == "synthetic_signal"
        query_truth[key] = positive
        parent_by_query[key] = episode
        episode_truth[episode] = positive
        event_time[(row["utc"], *episode)] = float(row["seconds"])
    flags = {tuple(line.split()[:4])
             for line in (output / "query-flags.log").read_text().splitlines()}
    flag_episodes = {parent_by_query[key] for key in flags}
    window_alerts = [tuple(line.split()[:3])
                     for line in (output / "alerts.log").read_text().splitlines()]
    alert_episodes = {(client, domain) for _, client, domain in window_alerts}
    signal_times = [float(row["seconds"]) for row in truth_rows
                    if row["label"] == "synthetic_signal"]
    alert_times = [event_time[key] for key in window_alerts if episode_truth[key[1:]]]
    delay = min(alert_times) - min(signal_times) if signal_times and alert_times else None
    for method, unit, truth, prediction, latency in (
        ("A", "query", query_truth, flags, None),
        ("A", "episode", episode_truth, flag_episodes, None),
        ("B", "episode", episode_truth, alert_episodes, delay),
    ):
        yield dict(scenario=scenario, seed=seed, method=method, unit=unit,
                   first_alert_s=latency, **metrics(truth, prediction))


def summarize(runs):
    for scenario in SCENARIOS:
        for method, unit in (("A", "query"), ("A", "episode"), ("B", "episode")):
            group = [row for row in runs if (row["scenario"], row["method"], row["unit"])
                     == (scenario, method, unit)]
            totals = Counter()
            for row in group:
                totals.update({key: row[key] for key in COUNTS})
            tp, fp, tn, fn = (totals[key] for key in COUNTS)
            delays = [row["first_alert_s"] for row in group if row["first_alert_s"] is not None]
            yield dict(scenario=scenario, seed="pooled", method=method, unit=unit,
                       tp=tp, fp=fp, tn=tn, fn=fn, precision=divide(tp, tp + fp),
                       recall=divide(tp, tp + fn), f1=divide(2 * tp, 2 * tp + fp + fn),
                       fpr=divide(fp, fp + tn), delay_n=len(delays),
                       first_alert_s=statistics.mean(delays) if delays else None,
                       delay_sd_s=statistics.stdev(delays) if len(delays) >= 2 else None)


def save(path, fields, rows):
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for traces and CSVs")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    results = [row for scenario in SCENARIOS for seed in SEEDS
               for row in rows_for_run(scenario, seed, args.output / "runs" / scenario / str(seed))]
    save(args.output / "per-run.csv", FIELDS, results)
    save(args.output / "summary.csv", (*FIELDS, "delay_n", "delay_sd_s"), summarize(results))
    print(f"Wrote evaluation of {len(SCENARIOS) * len(SEEDS)} runs to {args.output}")


if __name__ == "__main__":
    main()
