#!/usr/bin/env python3
"""
Turns eval/results/summary.csv into summary.md and two charts.

    python3 eval/plot.py [--main-run cv0.3]

summary.md is always written. The charts need matplotlib; without it the
script says so and skips them.
"""

import argparse
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "results")
CONDITIONS = ["naive", "shuffle", "mimic", "mimic_j25", "mimic_j50", "mimic_j100"]
JITTER = {"mimic": 0.0, "mimic_j25": 0.25, "mimic_j50": 0.5, "mimic_j100": 1.0}
MODES = ["ja3", "ja4", "timing", "combined"]


def load(path):
    rows = []
    with open(path) as f:
        for row in csv.DictReader(f):
            rows.append(row)
    return rows


def index(rows):
    table = {}
    for row in rows:
        table[(row["run"], row["condition"], row["mode"])] = row
    return table


def runs_in(rows):
    seen = []
    for row in rows:
        if row["run"] not in seen:
            seen.append(row["run"])
    return seen


def detection_table(table, run):
    lines = ["| Condition | " + " | ".join(MODES) + " |",
             "|---|" + "---|" * len(MODES)]
    for cond in CONDITIONS:
        cells = []
        for mode in MODES:
            row = table.get((run, cond, mode))
            if row is None:
                cells.append("–")
                continue
            mark = "caught" if row["detected"] == "yes" else "**missed**"
            cells.append("%s (F1 %.2f, FP %s)" % (mark, float(row["f1"]), row["fp"]))
        lines.append("| %s | %s |" % (cond, " | ".join(cells)))
    return lines


def threshold_table(table, runs):
    lines = ["| Run | " + " | ".join(CONDITIONS) + " |",
             "|---|" + "---|" * len(CONDITIONS)]
    for run in runs:
        cells = []
        for cond in CONDITIONS:
            row = table.get((run, cond, "timing"))
            if row is None:
                cells.append("–")
            else:
                cells.append("R %.2f / FP %s / delay %s" % (
                    float(row["recall"]), row["fp"], row["delay_handshakes"] or "–"))
        lines.append("| %s | %s |" % (run, " | ".join(cells)))
    return lines


def write_markdown(rows, main_run, path):
    table = index(rows)
    runs = runs_in(rows)
    out = ["# tls-fingerprint-c2: experimental results", ""]
    info = os.path.join(RESULTS, "run_info.txt")
    if os.path.exists(info):
        out.append("```")
        with open(info) as f:
            out.append(f.read().strip())
        out.append("```")
        out.append("")
    out.append("Ground truth: a handshake is malicious when it goes to the C2 address.")
    out.append("Metrics are per handshake. Delay is the number of C2 handshakes seen")
    out.append("before the first alert on the C2 flow.")
    out.append("")
    out.append("## Detection by mode (run `%s`)" % main_run)
    out.append("")
    out.extend(detection_table(table, main_run))
    out.append("")
    out.append("## Timing detector across thresholds")
    out.append("")
    out.append("R = recall on C2 handshakes, FP = benign handshakes flagged.")
    out.append("")
    out.extend(threshold_table(table, runs))
    out.append("")
    with open(path, "w") as f:
        f.write("\n".join(out))


def plot(rows, main_run):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed, skipping charts (sudo apt install python3-matplotlib)")
        return
    table = index(rows)

    grid = []
    for cond in CONDITIONS:
        values = []
        for mode in MODES:
            row = table.get((main_run, cond, mode))
            values.append(float(row["f1"]) if row else 0.0)
        grid.append(values)
    fig, ax = plt.subplots(figsize=(6.5, 4.2))
    image = ax.imshow(grid, cmap="Greens", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(MODES)))
    ax.set_xticklabels(MODES)
    ax.set_yticks(range(len(CONDITIONS)))
    ax.set_yticklabels(CONDITIONS)
    for i in range(len(CONDITIONS)):
        for j in range(len(MODES)):
            colour = "white" if grid[i][j] > 0.6 else "black"
            ax.text(j, i, "%.2f" % grid[i][j], ha="center", va="center", color=colour, fontsize=9)
    ax.set_title("F1 per detector mode and attack condition (%s)" % main_run)
    fig.colorbar(image, ax=ax, fraction=0.04)
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS, "f1_matrix.png"), dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(6.5, 4.2))
    for run in runs_in(rows):
        if "trusted" in run:
            continue
        xs = []
        ys = []
        for cond in ["mimic", "mimic_j25", "mimic_j50", "mimic_j100"]:
            row = table.get((run, cond, "timing"))
            if row:
                xs.append(JITTER[cond])
                ys.append(float(row["recall"]))
        ax.plot(xs, ys, marker="o", label="CV < %s" % run.replace("cv", ""))
    ax.set_xlabel("beacon jitter (fraction of interval)")
    ax.set_ylabel("recall on C2 handshakes")
    ax.set_ylim(-0.05, 1.05)
    ax.set_title("Timing detector vs. jitter (mimic beacon)")
    ax.legend()
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS, "jitter_recall.png"), dpi=150)
    plt.close(fig)
    print("wrote f1_matrix.png and jitter_recall.png")


def main():
    parser = argparse.ArgumentParser(description="Summarise eval/results/summary.csv")
    parser.add_argument("--main-run", default="cv0.3_trusted")
    args = parser.parse_args()
    rows = load(os.path.join(RESULTS, "summary.csv"))
    write_markdown(rows, args.main_run, os.path.join(RESULTS, "summary.md"))
    print("wrote summary.md")
    plot(rows, args.main_run)


if __name__ == "__main__":
    main()
