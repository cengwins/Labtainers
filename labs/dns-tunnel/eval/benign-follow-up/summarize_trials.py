"""Compute per-trial means, sample SDs and paired differences."""
import argparse
import csv
from pathlib import Path
from statistics import mean, stdev
import sys

METRICS = {
    "queries": ("count", lambda row: row["queries"]),
    "a_flags": ("count", lambda row: row["method_a_flags"]),
    "a_flag_rate": ("percent", lambda row: 100 * row["method_a_flags"] / row["queries"]),
    "benign_episodes": ("count", lambda row: row["benign_episodes"]),
    "b_alerted_episodes": ("count", lambda row: row["method_b_alerted_episodes"]),
    "b_alert_rate": ("percent", lambda row: 100 * row["method_b_alerted_episodes"] / row["benign_episodes"]),
}


def summarize(path):
    with path.open() as handle:
        runs = [{key: int(value) for key, value in row.items()} for row in csv.DictReader(handle)]
    by_duration = {
        seconds: {row["seed"]: row for row in runs if row["duration_s"] == seconds}
        for seconds in (300, 600)
    }
    short, long = [by_duration[seconds] for seconds in (300, 600)]
    if len(runs) != 10 or len(short) != 5 or long.keys() != short.keys():
        raise ValueError("Expected five seeds, each with paired 300- and 600-second windows")
    for name, (unit, value) in METRICS.items():
        short_values = [value(short[seed]) for seed in sorted(short)]
        long_values = [value(long[seed]) for seed in sorted(short)]
        differences = [long - short for short, long in zip(short_values, long_values)]
        for comparison, values in (
            ("first_5_min", short_values), ("full_10_min", long_values), ("paired_10_minus_5", differences)
        ):
            output_unit = "percentage_points" if unit == "percent" and comparison.startswith("paired") else unit
            yield comparison, name, output_unit, len(values), mean(values), stdev(values)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trials", type=Path)
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["comparison", "metric", "unit", "n_seeds", "mean", "sample_sd"])
    for comparison, metric, unit, count, avg, sd in summarize(args.trials):
        writer.writerow([comparison, metric, unit, count, f"{avg:.6f}", f"{sd:.6f}"])
