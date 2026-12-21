#!/usr/bin/env python3
"""Verify compact cohort metrics and redraw figures without private host paths."""
import argparse
import json
import os
from pathlib import Path
import statistics

from evaluate import decision, metrics

LAB = Path(__file__).resolve().parents[1]
os.environ.setdefault("MPLCONFIGDIR", str(LAB / "docs/.build/matplotlib"))
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def load(path):
    return json.loads(path.read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=LAB / "data")
    parser.add_argument("--figures", type=Path, default=LAB / "docs/figures")
    args = parser.parse_args()
    data, figures = args.data, args.figures
    figures.mkdir(parents=True, exist_ok=True)
    features = load(data / "cohort-features.json")
    summary = load(data / "evaluation-summary.json")
    overhead = load(data / "overhead-summary.json")
    model = summary["model"]
    def rescore(rule, candidate=model):
        counts = dict(TP=0, FP=0, TN=0, FN=0)
        for trial in features:
            for row in trial["cohorts"]:
                if not row["included"]:
                    continue
                alert, label = decision(row, candidate, rule), row["label"]
                counts["TP" if alert and label else "FP" if alert else "FN" if label else "TN"] += 1
        return metrics(counts)
    for rule in ("rate", "handshake"):
        if rescore(rule) != summary[rule]:
            raise RuntimeError("Published features disagree with summary: " + rule)
    if len(features) != 50:
        raise RuntimeError("The compact study must contain fifty held-out trials")
    plt.rcParams.update({"font.family":"serif", "font.size":9,
        "axes.spines.top":False, "axes.spines.right":False, "savefig.bbox":"tight"})
    colors = {"rate":"#707070", "handshake":"#2F5F89"}
    def save(fig, name):
        fig.savefig(figures / (name + ".pdf"))
        fig.savefig(figures / (name + ".png"), dpi=180)
        plt.close(fig)
    conditions = [(p,r) for r in (50,200,500) for p in ("steady","burst")]
    fig, ax = plt.subplots(figsize=(6.4,2.5))
    xs = np.arange(6)
    for rule, offset in (("rate",-.18),("handshake",.18)):
        means, lower, upper = [], [], []
        for pattern, rate in conditions:
            values = [r[rule]["recall"]*100 for r in summary["trials"]
                if r["pattern"] == pattern and r["syn_rate"] == rate and not r["impaired"]]
            if len(values) != 5:
                raise RuntimeError("Expected five repetitions per attack condition")
            m = statistics.mean(values)
            means.append(m); lower.append(m-min(values)); upper.append(max(values)-m)
        ax.bar(xs+offset, means,.34,color=colors[rule],yerr=[lower,upper],capsize=2,
            label="Rate-only" if rule=="rate" else "Handshake-aware")
    ax.set_xticks(xs,[p.capitalize()+"\n"+str(r)+" SYN/s" for p,r in conditions])
    ax.set_ylim(0,105); ax.set_ylabel("Mean trial recall (%)")
    ax.legend(loc="upper center",bbox_to_anchor=(.5,1.23),ncol=2,frameon=False)
    ax.grid(axis="y",color=".9"); ax.set_axisbelow(True); save(fig,"recall")
    attacks = [r for r in summary["trials"] if r["syn_rate"]>0]
    delays = {rule:[r[rule]["live_delay_seconds"] for r in attacks
                   if r[rule]["live_delay_seconds"] is not None] for rule in ("rate","handshake")}
    fig, ax = plt.subplots(figsize=(6.4,2.3))
    labels = [name+"\n%d/%d episodes detected"%(len(delays[rule]),len(attacks))
              for rule,name in (("rate","Rate-only"),("handshake","Handshake-aware"))]
    ax.boxplot(list(delays.values()),tick_labels=labels,widths=.4,
               medianprops={"color":"#2F5F89","linewidth":2})
    for i,(rule,values) in enumerate(delays.items(),1):
        jitter=np.random.default_rng(0).uniform(-.08,.08,len(values))
        ax.scatter(i+jitter,values,s=9,color=colors[rule],alpha=.7)
    ax.set_ylabel("Observed live delay (s)"); ax.set_ylim(bottom=0);ax.grid(axis="y",color=".9");save(fig,"delay")
    fig, axes = plt.subplots(1,2,figsize=(6.4,2.6))
    names=[p["pattern"].capitalize()+"\n"+str(p["syn_rate"])+" SYN/s" for p in overhead["pairs"]]
    for axis,key,divisor,title in ((axes[0],"cpu_seconds",1,"Observer CPU time (s)"),
                                  (axes[1],"max_rss_kib",1024,"Peak observer RSS (MiB)")):
        xx=np.arange(len(names))
        axis.bar(xx-.18,[p["off"][key]/divisor for p in overhead["pairs"]],.34,color="#B0B0B0",label="Capture only")
        axis.bar(xx+.18,[p["on"][key]/divisor for p in overhead["pairs"]],.34,color="#2F5F89",label="With detection")
        axis.set_xticks(xx,names);axis.set_title(title,fontsize=9);axis.set_ylim(bottom=0)
        axis.grid(axis="y",color=".9");axis.set_axisbelow(True)
    handles,labels=axes[0].get_legend_handles_labels()
    fig.legend(handles,labels,loc="upper center",bbox_to_anchor=(.5,1.02),ncol=2,frameon=False)
    fig.tight_layout(rect=(0,0,1,.86));save(fig,"overhead")
    fig, ax=plt.subplots(figsize=(6.4,3.0))
    for u in (.5,.8,.95):
        points=[]
        for rate in (200,100,50,20):
            value=rescore("handshake",{"rate":rate,"unresolved":u,"baseline_rate":rate})
            if value["precision"] is not None:points.append((value["recall"],value["precision"]))
        if points:ax.plot([p[0] for p in points],[p[1] for p in points],marker="o",label="U >= "+str(u))
    ax.axhline(summary["handshake"]["attack_prevalence"],color=".6",linestyle="--",label="Attack prevalence")
    ax.scatter([summary["handshake"]["recall"]],[summary["handshake"]["precision"]],s=85,
               marker="*",color="#142838",label="Frozen reference",zorder=10)
    ax.set(xlabel="Recall",ylabel="Precision",xlim=(0,1.02),ylim=(0,1.05))
    ax.legend(loc="upper center",bbox_to_anchor=(.5,1.3),ncol=3,fontsize=8,frameon=False)
    fig.subplots_adjust(top=.77);ax.grid(color=".92");save(fig,"precision-recall")
    print(json.dumps({"verified_trials":50,"rate":rescore("rate"),"handshake":rescore("handshake")},indent=2))


if __name__ == "__main__":
    main()
