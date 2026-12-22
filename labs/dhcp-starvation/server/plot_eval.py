#!/usr/bin/env python3
"""
plot_eval.py -- render evaluation plots for the dhcp-starvation lab.

Reads the per-window CSV from detector.py (--csv) and the labelled CSV from
analyze.py (--out) and writes two SVG time-series plots:

    <prefix>_score.svg      detector score per window, with the alert threshold
                            and the ground-truth attack window shaded
    <prefix>_features.svg   unique-chaddr count and request rate per window,
                            with the attack window shaded

    python3 plot_eval.py --windows windows.csv --labeled labeled.csv \
            --prefix eval/plots/B --title "Scenario B (benign + attack)" \
            --threshold 3

Pure standard library (no matplotlib/numpy): SVG is plain text, so the plots
are reproducible anywhere python3 runs and open in any browser.  Kept separate
from detector.py/analyze.py so plotting never affects scoring.
"""
import argparse
import csv
import sys

# ---- tiny SVG time-series renderer ------------------------------------------

W, H = 860, 380
ML, MR, MT, MB = 64, 168, 44, 56          # margins (right margin holds legend)
PX0, PX1 = ML, W - MR
PY0, PY1 = MT, H - MB                       # y grows downward in SVG

GRID = "#e2e8f0"
AXIS = "#475569"
TEXT = "#1e293b"
SHADE = "#fca5a5"                           # attack-window fill
THRESH = "#dc2626"


def _x(v, vmin, vmax):
    if vmax == vmin:
        return (PX0 + PX1) / 2
    return PX0 + (v - vmin) * (PX1 - PX0) / (vmax - vmin)


def _y(v, vmin, vmax):
    if vmax == vmin:
        return (PY0 + PY1) / 2
    return PY1 - (v - vmin) * (PY1 - PY0) / (vmax - vmin)


def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def render(path, title, xs, series, ymax, ylabel,
           shade=None, threshold=None, step=False, xlabel="time (s from start)"):
    """series: list of (name, ys, color).  shade: (x0, x1) in data units."""
    xmin, xmax = (min(xs), max(xs)) if xs else (0, 1)
    if xmax == xmin:
        xmax = xmin + 1
    s = []
    s.append('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
             'font-family="DejaVu Sans, Arial, sans-serif" font-size="12">' % (W, H))
    s.append('<rect width="%d" height="%d" fill="white"/>' % (W, H))
    s.append('<text x="%d" y="24" font-size="15" font-weight="bold" fill="%s">%s</text>'
             % (ML, TEXT, _esc(title)))

    # attack-window shading (behind everything)
    if shade is not None:
        sx0, sx1 = _x(shade[0], xmin, xmax), _x(shade[1], xmin, xmax)
        s.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="%s" '
                 'fill-opacity="0.35"/>' % (sx0, PY0, max(1.0, sx1 - sx0), PY1 - PY0, SHADE))
        s.append('<text x="%.1f" y="%d" font-size="11" fill="#b91c1c">attack window</text>'
                 % (sx0 + 3, PY0 + 14))

    # y gridlines + labels (5 steps)
    for i in range(6):
        v = ymax * i / 5.0
        yy = _y(v, 0, ymax)
        s.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s"/>'
                 % (PX0, yy, PX1, yy, GRID))
        lab = ("%.0f" % v) if ymax >= 5 else ("%.1f" % v)
        s.append('<text x="%d" y="%.1f" text-anchor="end" fill="%s">%s</text>'
                 % (PX0 - 6, yy + 4, AXIS, lab))
    s.append('<text x="16" y="%d" fill="%s" transform="rotate(-90 16 %d)" '
             'text-anchor="middle">%s</text>'
             % ((PY0 + PY1) // 2, TEXT, (PY0 + PY1) // 2, _esc(ylabel)))

    # x axis ticks (6)
    for i in range(7):
        v = xmin + (xmax - xmin) * i / 6.0
        xx = _x(v, xmin, xmax)
        s.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="%s"/>'
                 % (xx, PY1, xx, PY1 + 4, AXIS))
        s.append('<text x="%.1f" y="%d" text-anchor="middle" fill="%s">%.0f</text>'
                 % (xx, PY1 + 18, AXIS, v))
    s.append('<text x="%d" y="%d" text-anchor="middle" fill="%s">%s</text>'
             % ((PX0 + PX1) // 2, H - 10, TEXT, _esc(xlabel)))

    # axes
    s.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1.5"/>'
             % (PX0, PY0, PX0, PY1, AXIS))
    s.append('<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1.5"/>'
             % (PX0, PY1, PX1, PY1, AXIS))

    # threshold line
    if threshold is not None:
        ty = _y(threshold, 0, ymax)
        s.append('<line x1="%d" y1="%.1f" x2="%d" y2="%.1f" stroke="%s" '
                 'stroke-width="1.5" stroke-dasharray="6 4"/>'
                 % (PX0, ty, PX1, ty, THRESH))
        s.append('<text x="%d" y="%.1f" fill="%s">alert threshold = %g</text>'
                 % (PX1 + 6, ty + 4, THRESH, threshold))

    # data series
    for name, ys, color in series:
        pts = []
        for xv, yv in zip(xs, ys):
            pts.append((_x(xv, xmin, xmax), _y(yv, 0, ymax)))
        if step:
            d = []
            for i, (px, py) in enumerate(pts):
                if i == 0:
                    d.append("M%.1f %.1f" % (px, py))
                else:
                    d.append("L%.1f %.1f" % (px, pts[i - 1][1]))
                    d.append("L%.1f %.1f" % (px, py))
            s.append('<path d="%s" fill="none" stroke="%s" stroke-width="2"/>'
                     % (" ".join(d), color))
        else:
            d = " ".join("%s%.1f %.1f" % ("M" if i == 0 else "L", px, py)
                         for i, (px, py) in enumerate(pts))
            s.append('<path d="%s" fill="none" stroke="%s" stroke-width="2"/>' % (d, color))

    # legend (top-right area)
    ly = MT + 6
    for name, ys, color in series:
        s.append('<rect x="%d" y="%d" width="14" height="3" fill="%s"/>'
                 % (PX1 + 12, ly, color))
        s.append('<text x="%d" y="%d" fill="%s">%s</text>'
                 % (PX1 + 30, ly + 5, TEXT, _esc(name)))
        ly += 20

    s.append('</svg>')
    with open(path, "w") as fh:
        fh.write("\n".join(s) + "\n")
    print("wrote %s" % path)


# ---- load data --------------------------------------------------------------

def load_windows(path):
    rows = []
    with open(path, newline="") as fh:
        for r in csv.DictReader(fh):
            try:
                rows.append({k: float(r[k]) for k in
                             ("epoch", "req_rate", "unique", "new",
                              "entropy", "pool_util", "score", "alert")})
            except (KeyError, ValueError):
                continue
    rows.sort(key=lambda d: d["epoch"])
    return rows


def attack_span(labeled_path, t0):
    """Relative (start, end) seconds of ground-truth attack windows, or None."""
    lo = hi = None
    with open(labeled_path, newline="") as fh:
        for r in csv.DictReader(fh):
            if r.get("truth") == "1":
                e = float(r["epoch"]) - t0
                lo = e if lo is None else min(lo, e)
                hi = e if hi is None else max(hi, e)
    return None if lo is None else (lo, hi)


def main():
    p = argparse.ArgumentParser(description="Render dhcp-starvation evaluation plots")
    p.add_argument("--windows", required=True, help="detector per-window CSV")
    p.add_argument("--labeled", help="analyze.py labelled CSV (for attack shading)")
    p.add_argument("--prefix", required=True, help="output path prefix")
    p.add_argument("--title", default="Scenario", help="plot title stem")
    p.add_argument("--threshold", type=float, default=3.0, help="alert threshold line")
    args = p.parse_args()

    rows = load_windows(args.windows)
    if not rows:
        print("no rows in %s" % args.windows, file=sys.stderr)
        return 1
    t0 = rows[0]["epoch"]
    xs = [r["epoch"] - t0 for r in rows]
    shade = attack_span(args.labeled, t0) if args.labeled else None

    render("%s_score.svg" % args.prefix,
           "%s - detector score per 10s window" % args.title,
           xs, [("score (of 5)", [r["score"] for r in rows], "#2563eb")],
           ymax=5, ylabel="score", shade=shade, threshold=args.threshold, step=True)

    umax = max((r["unique"] for r in rows), default=1)
    rmax = max((r["req_rate"] for r in rows), default=1)
    ymax = max(5, (int(max(umax, rmax) / 10) + 1) * 10)
    render("%s_features.svg" % args.prefix,
           "%s - request rate and unique chaddrs per window" % args.title,
           xs,
           [("req_rate", [r["req_rate"] for r in rows], "#d97706"),
            ("unique chaddrs", [r["unique"] for r in rows], "#2563eb")],
           ymax=ymax, ylabel="count per window", shade=shade)
    return 0


if __name__ == "__main__":
    sys.exit(main())
