#!/usr/bin/env python3
"""Independent labels, frozen-threshold selection, cohort metrics and latency."""
import json
from pathlib import Path


def ratio(a, b):
    return a / b if b else None


def eligible(manifest, rows, guard=6):
    start, end = manifest["trial_started"], manifest["trial_ended"]
    boundaries = [x for x in (manifest["attack_started"], manifest["attack_ended"]) if x is not None]
    for row in rows:
        left, right = row["start"], row["start"] + 1
        if not row["mature"] or left < start or right > end:
            continue
        if any(left < boundary + guard and right > boundary - guard for boundary in boundaries):
            continue
        label = bool(boundaries and left >= boundaries[0] and right <= boundaries[1])
        yield row, label


def decision(row, model, rule):
    if rule == "rate":
        return row["N"] >= model["baseline_rate"] and row["N"] > 0
    return (row["N"] >= model["rate"] and row["N"] > 0
            and row["unresolved_fraction"] is not None
            and row["unresolved_fraction"] >= model["unresolved"])


def metrics(counts):
    tp, fp, tn, fn = (counts[key] for key in ("TP", "FP", "TN", "FN"))
    return {**counts, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "F1": ratio(2 * tp, 2 * tp + fp + fn), "FPR": ratio(fp, fp + tn),
            "attack_prevalence": ratio(tp + fn, tp + fp + tn + fn)}


def score(trials, model, rule):
    counts = dict(TP=0, FP=0, TN=0, FN=0)
    for folder in trials:
        manifest = json.loads((folder / "manifest.json").read_text())
        data = json.loads((folder / "detector.json").read_text())
        for row, label in eligible(manifest, data["cohorts"]):
            alert = decision(row, model, rule)
            counts["TP" if alert and label else "FP" if alert else "FN" if label else "TN"] += 1
    return metrics(counts)


def calibrate(trials):
    candidates = []
    for rate in (20, 50, 100, 200):
        for unresolved in (.5, .8, .95):
            model = {"rate": rate, "unresolved": unresolved, "baseline_rate": rate}
            candidates.append({"model": model, "rate": score(trials, model, "rate"),
                               "handshake": score(trials, model, "handshake")})
    winners = {}
    for rule in ("rate", "handshake"):
        accepted = [x for x in candidates if x[rule]["FPR"] is not None and x[rule]["FPR"] <= .05]
        if not accepted:
            raise RuntimeError("No calibration candidate meets the 5% FPR ceiling; revise before evaluation")
        winners[rule] = max(accepted, key=lambda x: (
            x[rule]["recall"] if x[rule]["recall"] is not None else -1,
            x["model"]["rate"], x["model"]["unresolved"]))
    frozen = {"rate": winners["handshake"]["model"]["rate"],
              "unresolved": winners["handshake"]["model"]["unresolved"],
              "baseline_rate": winners["rate"]["model"]["rate"]}
    return {"model": frozen, "grid": candidates, "criterion": "Max recall under FPR<=0.05; conservative thresholds break ties"}


def summarize(trials, model):
    records = []
    for folder in trials:
        manifest = json.loads((folder / "manifest.json").read_text())
        benign = json.loads((folder / "benign-summary.json").read_text())
        observer = json.loads((folder / "observer-resources.json").read_text())
        row = {"trial": folder.name, "pattern": manifest["pattern"],
               "syn_rate": manifest["syn_rate"], "impaired": manifest["impaired"],
               "seed": manifest["seed"], "http": benign, "observer": observer,
               "rate": score([folder], model, "rate"),
               "handshake": score([folder], model, "handshake")}
        for rule in ("rate", "handshake"):
            onset = manifest["attack_started"]
            events = [json.loads(line) for line in (folder / "live-events.jsonl").read_text().splitlines()]
            alerts = [event["emitted_at"] for event in events if event["rule"] == rule and event["alert"]
                      and onset is not None and onset <= event["emitted_at"] <= manifest["attack_ended"] + 5]
            row[rule]["live_delay_seconds"] = min(alerts) - onset if alerts else None
            row[rule]["episode_missed"] = onset is not None and not alerts
        records.append(row)
    return {"model": model, "rate": score(trials, model, "rate"),
            "handshake": score(trials, model, "handshake"), "trials": records,
            "label_guard_seconds": 6,
            "independence": "Trials are replicates; adjacent cohorts are not treated as independent observations"}

