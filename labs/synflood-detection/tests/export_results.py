"""Export verified study data, scientific figures and LaTeX result tables."""
import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT if Path(__file__).resolve().parent.name == "tests" else ROOT / "Labtainers/labs/synflood-detection"
sys.path.insert(0, str(LAB / "tests"))
from evaluate import eligible, metrics, score, summarize
os.environ.setdefault("MPLCONFIGDIR", str(ROOT / "tmp/matplotlib"))
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

plt.rcParams.update({"font.family": "serif", "font.size": 9, "axes.spines.top": False,
                     "axes.spines.right": False, "savefig.bbox": "tight"})


def load(path):
    return json.loads(Path(path).read_text())


def save(path, data):
    Path(path).write_text(json.dumps(data, indent=2) + "\n")


def percent(value):
    return "N/A" if value is None else "%.2f\\%%" % (100 * value)


def number(value):
    return "N/A" if value is None else "%.3f" % value


def aggregate(records, rule):
    return metrics({key: sum(row[rule][key] for row in records) for key in ("TP", "FP", "TN", "FN")})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evaluation", type=Path)
    parser.add_argument("--validation-root", type=Path, help="Directory holding native-assessment.json, final-validation.json and demonstration/")
    parser.add_argument("--authors", type=Path, help="Optional JSON with an authors list")
    args = parser.parse_args()
    root = args.evaluation.resolve()
    if load(root / "progress.json").get("status") != "complete":
        raise SystemExit("Final metrics require all 60 valid trials")
    schedule, selection = load(root / "schedule.json"), load(root / "frozen-model.json")
    model = selection["model"]
    folders = [root / row["id"] for row in schedule["evaluation"]]
    summary = summarize(folders, model)
    recorded = load(root / "evaluation-summary.json")
    for field in ("model", "rate", "handshake", "trials"):
        if summary[field] != recorded[field]:
            raise RuntimeError("Recomputed study summary differs: " + field)
    for filename, field in (("schedule.json", "schedule_sha256"), ("frozen-model.json", "frozen_model_sha256")):
        digest = hashlib.sha256((root / filename).read_bytes()).hexdigest()
        if digest != recorded[field]:
            raise RuntimeError("Study schedule/model provenance differs: " + filename)
        summary[field] = digest
    support = args.validation_root or (ROOT / "runtime" if LAB != ROOT else root.parent)
    native = load(support / "native-assessment.json")
    final = load(support / "final-validation.json")
    demo = load(support / "demonstration/summary.json")
    overhead, sensitivity = load(root / "overhead-summary.json"), load(root / "sensitivity-summary.json")
    if not native["passed"] or not all(native["goals"].values()):
        raise SystemExit("Native assessment must pass before final report export")
    if not final["unit_tests_passed"] or not final["clean_rebuild_passed"]:
        raise SystemExit("Final source tests and clean rebuild are required")
    data, docs = LAB / "data", LAB / "docs"
    generated, figures = docs / "generated", docs / "figures"
    for path in (data, generated, figures):
        path.mkdir(parents=True, exist_ok=True)
    save(data / "evaluation-summary.json", summary)
    # Preserve the exact pre-evaluation bytes, including line endings, for hashes.
    shutil.copyfile(root / "frozen-model.json", data / "frozen-model.json")
    shutil.copyfile(root / "schedule.json", data / "schedule.json")
    save(data / "overhead-summary.json", overhead)
    save(data / "sensitivity-summary.json", sensitivity)
    save(data / "native-assessment.json", native)
    save(data / "demonstration-summary.json", demo)
    save(data / "final-validation.json", final)
    shutil.copyfile(root / "study-parameter.config", data / "study-parameter.config")
    save(data / "parameterization-provenance.json", {
        "study_instance": schedule["instance"], "release_instance_by_role": final["final_instance_by_role"],
        "study_config_sha256": hashlib.sha256((root / "study-parameter.config").read_bytes()).hexdigest(),
        "release_config_sha256": hashlib.sha256((LAB / "config/parameter.config").read_bytes()).hexdigest(),
        "change": "Release bounds compensate the course engine's upper+1 behavior; live study was unchanged."})
    save(data / "impairment-backend-provenance.json", load(root / "impairment-backend-provenance.json"))
    environment_file = support / "environment.json"
    if environment_file.exists():
        environment = load(environment_file)
        save(data / "environment.json", {k: environment[k] for k in ("host_kernel", "host_docker", "base_image")})
    source_files = {"live_monitor.py": LAB / "monitor/_bin/live_monitor.py",
                    "syn_detector.py": LAB / "monitor/_bin/syn_detector.py",
                    "benign_workload.py": LAB / "client/_bin/benign_workload.py",
                    "generate_syn.py": LAB / "attacker/_bin/generate_syn.py"}
    expected_hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest()
                       for name, path in source_files.items()}
    cohorts, quality_records = [], []
    for folder in folders:
        manifest, detector, quality = load(folder / "manifest.json"), load(folder / "detector.json"), load(folder / "capture-stats.json")
        if manifest["status"] != "valid" or not quality["capture_complete"] or quality["kernel_drops"]:
            raise RuntimeError("Invalid evaluation evidence: " + folder.name)
        if manifest["source_sha256"] != expected_hashes:
            raise RuntimeError("Evaluated protocol/generator sources drifted: " + folder.name)
        labels = {row["start"]: label for row, label in eligible(manifest, detector["cohorts"])}
        reference_rows = [{"start": t, "mature": True} for t in
                          range(math.ceil(manifest["trial_started"]), math.floor(manifest["trial_ended"]))]
        reference_labels = {row["start"]: label for row, label in eligible(manifest, reference_rows)}
        if labels != reference_labels:
            raise RuntimeError("Detector cohorts do not cover every independently eligible second: " + folder.name)
        cohorts.append({"trial": folder.name, "manifest": manifest,
            "cohorts": [{**row, "label": labels.get(row["start"]),
                         "included": row["start"] in labels} for row in detector["cohorts"]]})
        quality_records.append({"trial": folder.name, **quality})
    (data / "cohort-features.json").write_text(json.dumps(cohorts, separators=(",", ":")) + "\n")
    save(data / "capture-quality.json", quality_records)
    save(data / "evaluated-source-hashes.json", expected_hashes)
    conditions = []
    http_latencies = {}
    for folder in folders:
        requests = [json.loads(line) for line in (folder / "requests.jsonl").read_text().splitlines()]
        row = next(r for r in summary["trials"] if r["trial"] == folder.name)
        latencies = [float(r["elapsed_ms"]) for r in requests if r["success"]]
        if len(requests) != row["http"]["requests"] or len(latencies) != row["http"]["successful"]:
            raise RuntimeError("Request-level and trial HTTP summaries disagree: " + folder.name)
        http_latencies[folder.name] = latencies
    order = [(p, r, False) for r in (0, 50, 200, 500) for p in ("steady", "burst")]
    order += [(p, 0, True) for p in ("steady", "burst")]
    for pattern, rate, impaired in order:
        rows = [row for row in summary["trials"] if (row["pattern"], row["syn_rate"], row["impaired"]) == (pattern, rate, impaired)]
        if len(rows) != 5:
            raise RuntimeError("Condition does not contain five valid repetitions")
        requested = sum(r["http"]["requests"] for r in rows)
        offered = sum(r["http"]["scheduled_requests"] for r in rows)
        successful = sum(r["http"]["successful"] for r in rows)
        latencies = sorted(value for r in rows for value in http_latencies[r["trial"]])
        condition = {"pattern": pattern, "syn_rate": rate, "impaired": impaired, "repetitions": 5,
                     "http_requests": requested, "http_scheduled": offered,
                     "http_successful": successful, "http_success_fraction": successful / requested,
                     "http_offered_success_fraction": successful / offered,
                     "admission_skips": offered - requested,
                     "pooled_success_median_ms": statistics.median(latencies) if latencies else None,
                     "pooled_success_p95_ms": latencies[math.ceil(.95 * len(latencies)) - 1] if latencies else None,
                     "rate": aggregate(rows, "rate"), "handshake": aggregate(rows, "handshake")}
        conditions.append(condition)
    save(data / "condition-summary.json", conditions)
    with (data / "condition-summary.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["pattern", "syn_rate", "impaired", "repetitions", "http_admitted", "http_scheduled",
                         "http_success", "rate_recall", "rate_FPR", "handshake_recall", "handshake_FPR"])
        for row in conditions:
            writer.writerow([row["pattern"], row["syn_rate"], row["impaired"], 5,
                             row["http_requests"], row["http_scheduled"], row["http_successful"],
                             row["rate"]["recall"], row["rate"]["FPR"],
                             row["handshake"]["recall"], row["handshake"]["FPR"]])
    # Mean trial recall with observed repetition ranges, not confidence intervals.
    attack_conditions = [row for row in conditions if row["syn_rate"] > 0]
    fig, ax = plt.subplots(figsize=(6.4, 2.5))
    x = np.arange(len(attack_conditions))
    colors = {"rate": "#707070", "handshake": "#2F5F89"}
    for rule, offset in (("rate", -.18), ("handshake", .18)):
        means, lower, upper = [], [], []
        for cond in attack_conditions:
            values = [r[rule]["recall"] * 100 for r in summary["trials"]
                      if r["pattern"] == cond["pattern"] and r["syn_rate"] == cond["syn_rate"]
                      and not r["impaired"]]
            mean = statistics.mean(values)
            means.append(mean); lower.append(mean - min(values)); upper.append(max(values) - mean)
        ax.bar(x + offset, means, .34, color=colors[rule],
               label="Rate-only" if rule == "rate" else "Handshake-aware",
               yerr=[lower, upper], capsize=2)
    ax.set_xticks(x, [r["pattern"].capitalize() + "\n" + str(r["syn_rate"]) + " SYN/s" for r in attack_conditions])
    ax.set_ylim(0, 105); ax.set_ylabel("Mean trial recall (%)")
    ax.legend(loc="upper center", bbox_to_anchor=(.5, 1.23), ncol=2, frameon=False)
    ax.grid(axis="y", color=".9"); ax.set_axisbelow(True)
    fig.savefig(figures / "recall.pdf"); fig.savefig(figures / "recall.png", dpi=180); plt.close(fig)
    delays, episodes = {}, {}
    for rule in ("rate", "handshake"):
        attacks = [row for row in summary["trials"] if row["syn_rate"] > 0]
        values = [row[rule]["live_delay_seconds"] for row in attacks if row[rule]["live_delay_seconds"] is not None]
        delays[rule] = values
        episodes[rule] = {"total": len(attacks), "detected": len(values),
                          "missed": sum(row[rule]["episode_missed"] for row in attacks),
                          "median_seconds": statistics.median(values) if values else None,
                          "max_seconds": max(values) if values else None}
    fig, ax = plt.subplots(figsize=(6.4, 2.3))
    labels = ["Rate-only\n%d/%d episodes detected" % (episodes["rate"]["detected"], episodes["rate"]["total"]),
              "Handshake-aware\n%d/%d episodes detected" % (episodes["handshake"]["detected"], episodes["handshake"]["total"])]
    ax.boxplot([delays["rate"], delays["handshake"]], tick_labels=labels, widths=.4,
               medianprops={"color": "#2F5F89", "linewidth": 2})
    for i, rule in enumerate(("rate", "handshake"), 1):
        jitter = np.random.default_rng(0).uniform(-.08, .08, len(delays[rule]))
        ax.scatter(i + jitter, delays[rule], s=9, color=colors[rule], alpha=.7)
    ax.set_ylabel("Observed live delay (s)"); ax.set_ylim(bottom=0); ax.grid(axis="y", color=".9")
    fig.savefig(figures / "delay.pdf"); fig.savefig(figures / "delay.png", dpi=180); plt.close(fig)
    fig, axes = plt.subplots(1, 2, figsize=(6.4, 2.6))
    names = [p["pattern"].capitalize() + "\n" + str(p["syn_rate"]) + " SYN/s" for p in overhead["pairs"]]
    for axis, key, divisor, title in ((axes[0], "cpu_seconds", 1, "Observer CPU time (s)"),
                                     (axes[1], "max_rss_kib", 1024, "Peak observer RSS (MiB)")):
        xs = np.arange(len(names))
        axis.bar(xs - .18, [p["off"][key] / divisor for p in overhead["pairs"]], .34, color="#B0B0B0", label="Capture only")
        axis.bar(xs + .18, [p["on"][key] / divisor for p in overhead["pairs"]], .34, color="#2F5F89", label="With detection")
        axis.set_xticks(xs, names); axis.set_title(title, fontsize=9); axis.set_ylim(bottom=0)
        axis.grid(axis="y", color=".9"); axis.set_axisbelow(True)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(.5, 1.02), ncol=2, frameon=False)
    fig.tight_layout(rect=(0, 0, 1, .86))
    fig.savefig(figures / "overhead.pdf"); fig.savefig(figures / "overhead.png", dpi=180); plt.close(fig)
    # Descriptive PR grid on held-out data; it never changes the frozen reference.
    pr_grid = []
    fig, ax = plt.subplots(figsize=(6.4, 3.0))
    for unresolved in (.5, .8, .95):
        points = []
        for rate in (200, 100, 50, 20):
            candidate = {"rate": rate, "unresolved": unresolved, "baseline_rate": rate}
            value = score(folders, candidate, "handshake")
            pr_grid.append({"model": candidate, "rule": "handshake", "metrics": value})
            if value["precision"] is not None:
                points.append((value["recall"], value["precision"]))
        if points:
            ax.plot([p[0] for p in points], [p[1] for p in points], marker="o", label="U >= " + str(unresolved))
    prevalence = summary["handshake"]["attack_prevalence"]
    ax.axhline(prevalence, color=".6", linestyle="--", label="Attack prevalence")
    ax.scatter([summary["handshake"]["recall"]], [summary["handshake"]["precision"]], s=85,
               marker="*", color="#142838", label="Frozen reference", zorder=10)
    ax.set(xlabel="Recall", ylabel="Precision", xlim=(0, 1.02), ylim=(0, 1.05))
    ax.legend(loc="upper center", bbox_to_anchor=(.5, 1.3), ncol=3, fontsize=8, frameon=False)
    fig.subplots_adjust(top=.77); ax.grid(color=".92")
    fig.savefig(figures / "precision-recall.pdf"); fig.savefig(figures / "precision-recall.png", dpi=180); plt.close(fig)
    save(data / "descriptive-pr-grid.json", pr_grid)
    totals = {k: sum(row["http"][k] for row in summary["trials"])
              for k in ("requests", "scheduled_requests", "successful")}
    macros = {"CalCount": "10", "EvalCount": "50",
              "InstancePort": str(schedule["instance"]["port"]),
              "InstanceSeed": str(schedule["instance"]["workload_seed"]),
              "ModelBaselineRate": str(model["baseline_rate"]),
              "ModelAwareRate": str(model["rate"]), "ModelUnresolved": str(model["unresolved"]),
              "AwareDelayMedian": number(episodes["handshake"]["median_seconds"]),
              "AwareDelayMax": number(episodes["handshake"]["max_seconds"]),
              "AwareEpisodeMisses": str(episodes["handshake"]["missed"]),
              "RateEpisodeMisses": str(episodes["rate"]["missed"]),
              "HttpSuccessOverall": percent(totals["successful"] / totals["requests"]),
              "HttpOfferedSuccessOverall": percent(totals["successful"] / totals["scheduled_requests"]),
              "UnitTestCount": str(final["tests_run"]), "DemoBlocked": str(demo["blocked_syn_packets"])}
    for rule, prefix in (("rate", "Rate"), ("handshake", "Aware")):
        for key, suffix in (("precision", "Precision"), ("recall", "Recall"), ("FPR", "Fpr"), ("F1", "Fone")):
            macros[prefix + suffix] = percent(summary[rule][key])
    (generated / "results.tex").write_text("".join("\\newcommand{\\" + key + "}{" + value + "}\n" for key, value in macros.items()))
    table = ["\\begin{center}\\footnotesize\\begin{tabular}{lrrrrrrrr}\\toprule",
             "Rule & TP & FP & TN & FN & Precision & Recall & F1 & FPR\\\\\\midrule"]
    for rule, label in (("rate", "Rate-only"), ("handshake", "Handshake-aware")):
        m = summary[rule]
        table.append(label + " & " + " & ".join(str(m[k]) for k in ("TP", "FP", "TN", "FN"))
                     + " & " + " & ".join(percent(m[k]) for k in ("precision", "recall", "F1", "FPR")) + "\\\\")
    table += ["\\bottomrule\\end{tabular}\\end{center}"]
    (generated / "metrics-table.tex").write_text("\n".join(table) + "\n")
    table = ["\\begin{center}\\scriptsize\\begin{tabular}{lrlrrrr}\\toprule",
             "Traffic & SYN/s & Impaired & HTTP & Rate FPR & Enhanced FPR & Enhanced recall\\\\\\midrule"]
    for row in conditions:
        table.append(" & ".join([row["pattern"].capitalize(), str(row["syn_rate"]),
            "Yes" if row["impaired"] else "No", percent(row["http_success_fraction"]),
            percent(row["rate"]["FPR"]), percent(row["handshake"]["FPR"]),
            percent(row["handshake"]["recall"])]) + "\\\\")
    table += ["\\bottomrule\\end{tabular}\\end{center}"]
    (generated / "condition-table.tex").write_text("\n".join(table) + "\n")
    table = ["\\begin{center}\\scriptsize\\begin{tabular}{lrlrrrr}\\toprule",
             "Traffic & SYN/s & Impaired & Success/admitted & Skips & Median ms & p95 ms\\\\\\midrule"]
    for row in conditions:
        table.append(" & ".join([row["pattern"].capitalize(), str(row["syn_rate"]),
            "Yes" if row["impaired"] else "No", "%d/%d" % (row["http_successful"], row["http_requests"]),
            str(row["admission_skips"]), number(row["pooled_success_median_ms"]),
            number(row["pooled_success_p95_ms"])]) + "\\\\")
    table += ["\\bottomrule\\end{tabular}\\end{center}"]
    (generated / "service-table.tex").write_text("\n".join(table) + "\n")
    table = ["\\begin{center}\\small\\begin{tabular}{rrrr}\\toprule",
             "Horizon (s) & Rate recall & Enhanced recall & Enhanced FPR\\\\\\midrule"]
    for horizon in (1, 2, 5):
        value = summary if horizon == 2 else sensitivity["horizons"][str(horizon)]
        table.append(str(horizon) + " & " + percent(value["rate"]["recall"]) + " & "
                     + percent(value["handshake"]["recall"]) + " & " + percent(value["handshake"]["FPR"]) + "\\\\")
    table += ["\\bottomrule\\end{tabular}\\end{center}"]
    (generated / "sensitivity-table.tex").write_text("\n".join(table) + "\n")
    assessment_text = "\n".join(key + (" PASS" if passed else " FAIL") for key, passed in native["goals"].items())
    (generated / "assessment-output.tex").write_text("\\begin{lstlisting}\n" + assessment_text + "\n\\end{lstlisting}\n")
    (data / "sample-assessment.txt").write_text(assessment_text + "\n")
    author_file = args.authors or ROOT / "submission/authors.json"
    authors = load(author_file)["authors"] if author_file.exists() else []
    def tex_escape(value):
        return value.replace("\\", "\\textbackslash{}").replace("&", "\\&").replace("_", "\\_").replace("%", "\\%")
    (generated / "authors.tex").write_text("\\renewcommand{\\ReportAuthors}{" + tex_escape(", ".join(authors)) + "}\n")
    presentation = {"model": model, "metrics": {"rate": summary["rate"], "handshake": summary["handshake"]},
                    "episodes": episodes, "conditions": conditions, "overhead": overhead,
                    "sensitivity": sensitivity, "demo": demo, "assessment": native,
                    "tests_run": final["tests_run"], "authors": authors,
                    "dataset": {"calibration_trials": 10, "evaluation_trials": 50,
                                "duration_seconds": 120, "attack_prevalence": prevalence}}
    save(data / "presentation-data.json", presentation)
    # Keep only a small illustrative slice of one generated trace in Git.
    chosen = next(row for row in schedule["evaluation"] if row["pattern"] == "steady" and row["rate"] == 200)
    source = root / chosen["id"]
    manifest = load(source / "manifest.json")
    with (source / "traffic.pcap").open("rb") as stream, (data / "example.pcap").open("wb") as target:
        target.write(stream.read(24)); count = 0
        while count < 1000:
            header = stream.read(16)
            if not header:
                break
            sec, micro, captured, original = struct.unpack("<IIII", header)
            frame = stream.read(captured)
            stamp = sec + micro / 1e6
            if manifest["attack_started"] - 1 <= stamp <= manifest["attack_started"] + 2:
                target.write(header + frame); count += 1
    save(data / "example-context.json", {"trial": chosen["id"], "parent_pcap_sha256": manifest["pcap_sha256"],
        "packets": count, "scope": "Illustrative generated-lab slice; not full evaluation or assessment evidence"})
    print(json.dumps({"evaluation_trials": 50, "model": model, "episodes": episodes,
                      "HTTP": totals, "published_data": str(data)}, indent=2))


if __name__ == "__main__":
    main()

