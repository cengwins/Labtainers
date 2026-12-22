"""Recompute report statistics offline. Optional argument: directory with Wireshark samples."""
import collections
import gzip
import hashlib
import json
from pathlib import Path
import statistics as stats
import sys
import tempfile

from evaluate import decision
LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "monitor/_bin"))
from syn_detector import Detector, read_pcap, InvalidCapture

data = LAB / "data"
summary = json.loads((data / "evaluation-summary.json").read_text())
model = summary["model"]
groups = collections.defaultdict(list)
paired = []
features = {x["trial"]: x["cohorts"] for x in json.loads((data / "cohort-features.json").read_text())}
control = collections.Counter()
for t in summary["trials"]:
    groups[t["syn_rate"], t["pattern"], t["impaired"]].append(t)
    counts = {r: collections.Counter() for r in ("rate", "handshake")}
    for row in features.pop(t["trial"]):
        if not row["included"]:
            continue
        assert row["label"] is not None
        for r in counts:
            hit = decision(row, model, r)
            counts[r][("T" if hit == row["label"] else "F") + ("P" if hit else "N")] += 1
        if row["N"] >= model["rate"]:
            control["TP" if row["label"] else "FP"] += 1
    for r in counts:
        assert all(counts[r][k] == t[r][k] for k in ("TP", "TN", "FP", "FN"))
    if t["syn_rate"] and all(t[r]["live_delay_seconds"] is not None for r in counts):
        paired.append(t["handshake"]["live_delay_seconds"] - t["rate"]["live_delay_seconds"])
assert not features and len(groups) == 10
results = []
rows = []
for (rate, pattern, impaired), trials in sorted(groups.items()):
    assert len(trials) == 5
    item = dict(rate=rate, pattern=pattern, impaired=impaired, trials=len(trials))
    for rule in ("rate", "handshake"):
        vals = [100*t[rule]["recall"] for t in trials if rate]
        delays = [t[rule]["live_delay_seconds"] for t in trials if t[rule]["live_delay_seconds"] is not None]
        item[rule] = dict(recall_mean_pct=stats.mean(vals) if vals else None,
                          recall_sd_pp=stats.stdev(vals) if vals else None,
                          false_positive_rates=[t[rule]["FPR"] for t in trials],
                          detected=len(delays), median_s=stats.median(delays) if delays else None,
                          max_s=max(delays) if delays else None)
    results.append(item)
    if rate:
        a, b = item["rate"], item["handshake"]
        rows.append(f"{pattern.title()} & {rate} & {a['recall_mean_pct']:.2f} & {a['recall_sd_pp']:.2f} & "
                    f"{b['recall_mean_pct']:.2f} & {b['recall_sd_pp']:.2f} & {b['median_s']:.3f} & {b['max_s']:.3f} "+r"\\")
output = dict(conditions=results, paired_episodes=len(paired), median_extra_seconds=stats.median(paired),
              exploratory_rate_only_at_handshake_cutoff=dict(control))
print(rows, len(paired),stats.median(paired),control)
(data / "trial-statistics.json").write_text(json.dumps(output, indent=2)+"\n")
(LAB / "docs/generated/trial-rows.tex").write_text("\n".join(rows)+"\n")

# Wireshark SampleCaptures. Use original timestamps and omit endpoint identifiers.
if len(sys.argv) > 1:
    samples = {}
    for name in ("http.cap", "tcp-ecn-sample.pcap", "http_with_jpegs.cap.gz"):
        raw = (Path(sys.argv[1])/name).read_bytes()
        sample = samples[name] = dict(sha256=hashlib.sha256(raw).hexdigest())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"sample.cap"
            path.write_bytes(gzip.decompress(raw) if name.endswith(".gz") else raw)
            try:
                packets = list(read_pcap(path))
            except InvalidCapture as exc:
                sample["excluded"] = str(exc)
                continue
        endpoints = {p.dst for p in packets if p.dport == 80 and p.flags & 18 == 2}
        assert len(endpoints) == 1
        detector = Detector(server=endpoints.pop(), port=80, horizon=2,
                            rate_threshold=model["rate"], unresolved_threshold=model["unresolved"],
                            baseline_rate_threshold=model["baseline_rate"])
        for p in packets:
            detector.feed(p)
        active = [r for r in detector.finish()["cohorts"] if r["N"]]
        assert active and all(r["mature"] for r in active)
        sample.update({k:sum(r[k] for r in active) for k in ("N","C","X","rate_alert","handshake_alert")})
    print(samples)
    (data/"external-http-check.json").write_text(json.dumps(samples,indent=2)+"\n")
