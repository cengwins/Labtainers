#!/usr/bin/env python3
"""Fixed-threshold horizon sensitivity, with no evaluation-set retuning."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
from experiment import dump
from evaluate import score

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "bin"))
spec = importlib.util.spec_from_file_location("sensitivity_core", LAB / "monitor/_bin/syn_detector.py")
core = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = core
spec.loader.exec_module(core)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evaluation", type=Path)
    args = parser.parse_args()
    root = args.evaluation.resolve()
    if json.loads((root / "progress.json").read_text()).get("status") != "complete":
        raise SystemExit("Complete the main evaluation before sensitivity analysis")
    schedule = json.loads((root / "schedule.json").read_text())
    model = json.loads((root / "frozen-model.json").read_text())["model"]
    records = {}
    for horizon in (1, 5):
        target = root / ("sensitivity-%d" % horizon)
        target.mkdir(exist_ok=True)
        for row in schedule["evaluation"]:
            source = root / row["id"]
            output = target / row["id"]
            output.mkdir(exist_ok=True)
            manifest = json.loads((source / "manifest.json").read_text())
            quality = json.loads((source / "capture-stats.json").read_text())
            detector = core.Detector(port=manifest["instance"]["port"], horizon=horizon,
                rate_threshold=model["rate"], unresolved_threshold=model["unresolved"],
                baseline_rate_threshold=model["baseline_rate"])
            for packet in core.read_pcap(source / "traffic.pcap"):
                detector.feed(packet)
            dump(output / "manifest.json", manifest)
            dump(output / "detector.json", detector.finish(quality["ended"]))
        paths = [target / row["id"] for row in schedule["evaluation"]]
        records[str(horizon)] = {"rate": score(paths, model, "rate"),
                                 "handshake": score(paths, model, "handshake")}
        print("HORIZON %d " % horizon + json.dumps(records[str(horizon)]), flush=True)
    dump(root / "sensitivity-summary.json", {"frozen_model": model, "horizons": records,
         "scope": "Sensitivity only; reference thresholds remain frozen from calibration"})


if __name__ == "__main__":
    main()

