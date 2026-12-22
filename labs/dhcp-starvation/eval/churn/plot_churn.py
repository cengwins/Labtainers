#!/usr/bin/env python3
"""
plot_churn.py -- render the benign-churn sweep as an SVG (experiment only).

Reads churn_fp.csv (K, fp_rate, peak_pool_util, ...) and draws two series on a
shared K axis: the detector's false-positive rate (left, 0-1) and the peak pool
utilisation (right, 0-1), with the pool_util alert threshold (0.8) and the FP
onset K marked.  Pure standard library -- SVG is plain text, so the plot
regenerates anywhere; the driver converts it to PNG with rsvg-convert.

    python3 plot_churn.py --csv churn_fp.csv --onset 10 --out churn_fp.svg
"""
import argparse
import csv

W, H = 820, 420
ML, MR, MT, MB = 64, 70, 54, 56
PX0, PX1 = ML, W - MR
PY0, PY1 = MT, H - MB
GRID, AXIS, TEXT = "#e2e8f0", "#475569", "#1e293b"
FP_COL, UTIL_COL, THR_COL, ONSET_COL = "#dc2626", "#2563eb", "#9333ea", "#f59e0b"


def xmap(k, kmax):
    return PX0 + (PX1 - PX0) * (k / kmax if kmax else 0)


def ymap(v):                      # v in [0,1] -> pixel (y grows downward)
    return PY1 - (PY1 - PY0) * v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True)
    ap.add_argument("--onset", type=float, default=-1, help="onset K to mark (-1 = none)")
    ap.add_argument("--util-threshold", type=float, default=0.8)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    rows = list(csv.DictReader(open(a.csv)))
    ks = [float(r["K"]) for r in rows]
    fp = [float(r["fp_rate"]) for r in rows]
    util = [float(r["peak_pool_util"]) for r in rows]
    kmax = max(ks) if ks else 1

    s = []
    s.append('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
             'font-family="Helvetica,Arial,sans-serif" font-size="13">' % (W, H))
    s.append('<rect width="%d" height="%d" fill="white"/>' % (W, H))
    s.append('<text x="%d" y="26" font-size="16" font-weight="bold" fill="%s">'
             'Benign churn: detector false-positive rate vs new-client rate K</text>'
             % (ML, TEXT))

    # gridlines + left axis (FP rate / util, 0..1)
    for i in range(6):
        v = i / 5.0
        y = ymap(v)
        s.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s"/>' % (PX0, y, PX1, y, GRID))
        s.append('<text x="%d" y="%.1f" text-anchor="end" fill="%s">%.1f</text>'
                 % (PX0 - 8, y + 4, AXIS, v))
        s.append('<text x="%d" y="%.1f" text-anchor="start" fill="%s">%.1f</text>'
                 % (PX1 + 8, y + 4, AXIS, v))
    # x ticks at each K
    for k in ks:
        x = xmap(k, kmax)
        s.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s"/>' % (x, PY1, x, PY1 + 4, AXIS))
        s.append('<text x="%.1f" y="%d" text-anchor="middle" fill="%s">%d</text>'
                 % (x, PY1 + 20, AXIS, int(k)))
    s.append('<text x="%.1f" y="%d" text-anchor="middle" fill="%s">K = new legitimate clients per 10 s window</text>'
             % ((PX0 + PX1) / 2, H - 10, TEXT))
    s.append('<text x="18" y="%.1f" text-anchor="middle" fill="%s" transform="rotate(-90 18 %.1f)">false-positive rate</text>'
             % ((PY0 + PY1) / 2, FP_COL, (PY0 + PY1) / 2))
    s.append('<text x="%d" y="%.1f" text-anchor="middle" fill="%s" transform="rotate(90 %d %.1f)">peak pool utilisation</text>'
             % (W - 16, (PY0 + PY1) / 2, UTIL_COL, W - 16, (PY0 + PY1) / 2))

    # pool_util alert threshold (0.8)
    yt = ymap(a.util_threshold)
    s.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" stroke-dasharray="6 4"/>'
             % (PX0, yt, PX1, yt, THR_COL))
    s.append('<text x="%d" y="%.1f" text-anchor="end" fill="%s">pool_util alert threshold 0.8</text>'
             % (PX1 - 6, yt - 6, THR_COL))

    # onset marker
    if a.onset >= 0:
        xo = xmap(a.onset, kmax)
        s.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s" stroke-dasharray="4 3"/>'
                 % (xo, PY0, xo, PY1, ONSET_COL))
        s.append('<text x="%.1f" y="%d" text-anchor="middle" fill="%s">FP onset K=%d</text>'
                 % (xo, PY0 - 6, ONSET_COL, int(a.onset)))

    def polyline(xs, ys, col):
        pts = " ".join("%.1f,%.1f" % (xmap(k, kmax), ymap(v)) for k, v in zip(xs, ys))
        s.append('<polyline points="%s" fill="none" stroke="%s" stroke-width="2.5"/>' % (pts, col))
        for k, v in zip(xs, ys):
            s.append('<circle cx="%.1f" cy="%.1f" r="3" fill="%s"/>' % (xmap(k, kmax), ymap(v), col))

    polyline(ks, fp, FP_COL)
    polyline(ks, util, UTIL_COL)

    # legend
    lx, ly = PX0 + 14, PY0 + 10
    s.append('<rect x="%d" y="%d" width="190" height="46" fill="white" stroke="%s"/>' % (lx, ly, GRID))
    s.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="2.5"/>' % (lx + 8, ly + 16, lx + 30, ly + 16, FP_COL))
    s.append('<text x="%d" y="%d" fill="%s">false-positive rate</text>' % (lx + 36, ly + 20, TEXT))
    s.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="2.5"/>' % (lx + 8, ly + 34, lx + 30, ly + 34, UTIL_COL))
    s.append('<text x="%d" y="%d" fill="%s">peak pool utilisation</text>' % (lx + 36, ly + 38, TEXT))

    s.append('</svg>')
    with open(a.out, "w") as fh:
        fh.write("\n".join(s))
    print("wrote %s" % a.out)


if __name__ == "__main__":
    main()
