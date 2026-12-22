#!/usr/bin/env python3
"""Render the report and deck PNGs offline with Pillow and a system TrueType font."""

import csv
import re
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent
SAVED = ROOT / "saved" / "labtainer-2026-12-16"
OUT = ROOT.parent / "docs" / "figures"
INK, MUTED, GRID, PALE = "#102940", "#435C70", "#C9D7DF", "#F1F6F9"
BLUE, TEAL = "#3455B1", "#00786D"
SERIES = (("Fast", BLUE), ("Honest-slow", TEAL))


@lru_cache(None)
def font(size, bold=False):
    for normal, heavy in (("Arial.ttf", "Arial Bold.ttf"),
                          ("arial.ttf", "arialbd.ttf"),
                          ("LiberationSans-Regular.ttf", "LiberationSans-Bold.ttf"),
                          ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")):
        try:
            return ImageFont.truetype(heavy if bold else normal, size)
        except OSError:
            continue
    raise RuntimeError("Install Arial, Liberation Sans or DejaVu Sans (regular and bold).")


def lab_rows():
    """Read completed phase records only; never turn missing observations into zeros."""
    log = SAVED / "slowloris-detect.benign-gen.student-benign.log"
    sample = r"([\d.]+)% \((\d+)/(\d+)\)"
    pattern = re.compile(r"BENIGN done phase=(\w+) fast_success_rate=" + sample
                         + " slow_success_rate=" + sample)
    rows = []
    for phase, *fields in pattern.findall(log.read_text(encoding="utf-8")):
        rates, counts = [], []
        for i in (0, 3):
            rate, successes, attempts = float(fields[i]), int(fields[i+1]), int(fields[i+2])
            if not 0 <= successes <= attempts or not attempts or abs(rate - 100*successes/attempts) > .051:
                raise ValueError(f"Inconsistent sample in {phase}: {fields}")
            rates.append(rate)
            counts.append(f"{successes}/{attempts}")
        rows.append((phase.capitalize(), rates, counts))
    if [r[0] for r in rows] != ["Baseline", "During", "After"]:
        raise ValueError(f"Expected one completed record for each phase in {log}")
    return rows


def docker_rows():
    # Keep the run ID: even (n_conn, drip_sec) is not unique.
    with (ROOT / "results_docker.csv").open(encoding="utf-8", newline="") as stream:
        rows = [(r["run"], [float(r["fast_rate"]), float(r["slow_rate"])],
                 (int(r["n_conn"]), int(r["drip_sec"])))
                for r in csv.DictReader(stream) if r["phase"] == "during"]
    if not rows or len({row[0] for row in rows}) != len(rows):
        raise ValueError("Expected individually named Docker runs")
    return rows


def delay_rows():
    """Return measured delays only. Blank cells are omitted, never treated as zero."""
    with (ROOT / "results_docker.csv").open(encoding="utf-8", newline="") as stream:
        rows = []
        for record in csv.DictReader(stream):
            delay = (record.get("detection_delay_s") or "").strip()
            if not delay:
                continue
            rows.append((record["run"], float(delay), int(record["n_conn"]),
                         int(record["drip_sec"]), record.get("delay_origin") or ""))
    return rows


def label(draw, x, y, value, size=46, color=INK, bold=False, anchor="lm"):
    draw.text((x, y), str(value), fill=color, font=font(size, bold), anchor=anchor)


def marker(draw, x, y, color, radius=18):
    box = (x-radius, y-radius, x+radius, y+radius)
    if color == BLUE:
        draw.ellipse(box, fill=color)
    else:
        draw.rectangle(box, fill=color)


def save(image, stem, description):
    path = OUT / (stem + ".png")
    image.save(path, dpi=(200, 200))
    path.with_suffix(".png.txt").write_text("\n".join(description) + "\n", encoding="utf-8")


def availability(rows, docker=False):
    """Paired dot plots keep both series visible even when every rate is zero."""
    title = "Docker  /  During phase" if docker else "Labtainers  /  16 Dec 2026"
    stem = "docker-during-availability" if docker else "labtainer-availability"
    source = "results_docker.csv" if docker else SAVED.name + "  /  benign log"
    image = Image.new("RGB", (2000, 1200), "white")
    draw = ImageDraw.Draw(image)
    label(draw, 60, 83, title, 61, bold=True)
    for (name, color), x in zip(SERIES, (1250, 1510)):
        marker(draw, x, 83, color, 22)
        label(draw, x+44, 83, name, 49, color, True)
    draw.line((60, 162, 1940, 162), GRID, 4)
    left, right = (930, 1740) if docker else (410, 1290)
    label(draw, 64, 230, "Run" if docker else "Phase", bold=True)
    if docker:
        label(draw, 505, 230, "N", bold=True, anchor="mm")
        label(draw, 730, 230, "Interval", bold=True, anchor="mm")
    else:
        label(draw, 1930, 230, "Successes / tries", 43, bold=True, anchor="rm")
    label(draw, (left+right)//2, 230, "Request success (%)", bold=True, anchor="mm")
    top, bottom = 292, 1000
    height = (bottom-top) / len(rows)
    if height < 110:
        raise ValueError("Too many rows for this figure; increase the canvas height")
    for i in range(0, len(rows), 2):
        draw.rectangle((38, top+i*height, 1962, top+(i+1)*height), PALE)
    for tick in range(0, 101, 25):
        x = left + (right-left)*tick/100
        draw.line((x, top, x, bottom), GRID, 4)
        label(draw, x, 1052, tick, 43, MUTED, anchor="mm")
    alt = [title, f"Source: {source}", "Request success (%): Fast (circle), Honest-slow (square)."]
    for i, (name, rates, details) in enumerate(rows):
        center = round(top + height*(i+.5))
        label(draw, 64, center, name, 45 if docker else 55, bold=True)
        if docker:
            label(draw, 505, center, details[0], anchor="mm")
            label(draw, 730, center, f"{details[1]} s", anchor="mm")
            name += f" (N={details[0]}, interval={details[1]} s)"
        values = []
        for j, ((series, color), rate) in enumerate(zip(SERIES, rates)):
            if not 0 <= rate <= 100:
                raise ValueError(f"Invalid rate for {name}: {rate}")
            y = round(center + (2*j-1)*height*.235)
            x = round(left + rate*(right-left)/100)
            if rate > 0:
                draw.line((left, y, x, y), color, 10)
            marker(draw, x, y, color, 17 if docker else 22)
            text = f"{rate:g}%"
            label(draw, x+45, y, text, 43 if docker else 52, color, True)
            if not docker:
                label(draw, 1930, y, details[j], 51, color, True, "rm")
                text += f" ({details[j]})"
            values.append(f"{series}: {text}")
        alt.append(name + " — " + "; ".join(values))
    footer = "N = connections   /   Interval in seconds" if docker else "Counts show successes out of attempts."
    label(draw, 60, 1140, footer, 39, MUTED)
    label(draw, 1940, 1140, source, 39, MUTED, anchor="rm")
    save(image, stem, alt)


def delay_figure(rows):
    title = "Docker  /  Detection delay from seed time"
    stem = "docker-detection-delay"
    source = "results_docker.csv"
    image = Image.new("RGB", (2000, 1200), "white")
    draw = ImageDraw.Draw(image)
    label(draw, 60, 83, title, 61, bold=True)
    draw.line((60, 162, 1940, 162), GRID, 4)
    left, right, top, bottom = 520, 1740, 292, 1000
    height = (bottom - top) / len(rows)
    if height < 110:
        raise ValueError("Too many delay rows for this figure")
    peak = max(row[1] for row in rows)
    scale = max(5.0, peak)
    label(draw, 64, 230, "Run", bold=True)
    label(draw, (left + right) // 2, 230, "Delay (seconds)", bold=True, anchor="mm")
    for i in range(0, len(rows), 2):
        draw.rectangle((38, top + i * height, 1962, top + (i + 1) * height), PALE)
    for tick in range(0, int(scale) + 1):
        x = left + (right - left) * tick / scale
        draw.line((x, top, x, bottom), GRID, 4)
        label(draw, x, 1052, tick, 43, MUTED, anchor="mm")
    alt = [title, f"Source: {source}",
           "Delay is time from detector seed to the attacker decision."]
    for i, (name, delay, n_conn, drip, origin) in enumerate(rows):
        center = round(top + height * (i + .5))
        label(draw, 64, center, name, 45, bold=True)
        x = round(left + delay * (right - left) / scale)
        draw.line((left, center, x, center), TEAL, 10)
        marker(draw, x, center, TEAL, 17)
        label(draw, x + 45, center, f"{delay:g} s", 43, TEAL, True)
        alt.append(f"{name} (N={n_conn}, interval={drip} s) — {delay:g} s"
                   + (f", origin={origin}" if origin else ""))
    label(draw, 60, 1140, "Clock starts when the detector seeds existing sockets.", 39, MUTED)
    label(draw, 1940, 1140, source, 39, MUTED, anchor="rm")
    save(image, stem, alt)


def topology():
    image = Image.new("RGB", (2200, 960), "white")
    draw = ImageDraw.Draw(image)
    label(draw, 56, 82, "Graded lab  /  Four hosts on one LAN", 60, bold=True)
    label(draw, 2144, 82, "SLNET    172.25.0.0/24", 48, TEAL, True, "rm")
    draw.line((56, 157, 2144, 157), GRID, 4)
    for y, name, role in ((348, "benign-gen", "Fast + honest-slow"),
                          (680, "attacker", "Lab load source")):
        draw.rounded_rectangle((58, y-122, 605, y+122), 30, PALE, GRID, 4)
        label(draw, 332, y-37, name, 54, bold=True, anchor="mm")
        label(draw, 332, y+43, role, 43, MUTED, anchor="mm")
        draw.line((605, y, 842, y), BLUE, 10)
        draw.polygon([(809, y-22), (850, y), (809, y+22)], BLUE)
        label(draw, 723, y-57, "HTTP", 41, BLUE, True, "mm")
    draw.rounded_rectangle((850, 226, 1422, 802), 30, INK)
    label(draw, 1136, 322, "victim", 62, "white", True, "mm")
    label(draw, 1136, 409, "Apache prefork", 47, "white", anchor="mm")
    draw.rounded_rectangle((892, 502, 1380, 747), 22, TEAL)
    label(draw, 1136, 584, "On-host detector", 46, "white", True, "mm")
    label(draw, 1136, 664, "Local controls", 45, "white", anchor="mm")
    for x in range(1422, 1660, 47):
        draw.line((x, 514, x+23, 514), TEAL, 10)
    draw.polygon([(1656, 492), (1697, 514), (1656, 536)], TEAL)
    label(draw, 1559, 405, "Copied", 41, TEAL, True, "mm")
    label(draw, 1559, 459, "logs", 41, TEAL, True, "mm")
    draw.rounded_rectangle((1697, 391, 2142, 637), 30, PALE, GRID, 4)
    label(draw, 1920, 477, "monitor", 54, bold=True, anchor="mm")
    label(draw, 1920, 558, "Offline analysis", 43, MUTED, anchor="mm")
    description = "The monitor reviews copied logs. The bridge does not mirror HTTP traffic."
    label(draw, 56, 889, description, 46, MUTED)
    save(image, "topology", ["SLNET 172.25.0.0/24: four graded hosts.",
                            "benign-gen and attacker → HTTP → victim (Apache, detector and controls).",
                            "victim → copied logs → monitor.", description])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    availability(lab_rows())
    availability(docker_rows(), docker=True)
    delays = delay_rows()
    if len(delays) >= 2:
        delay_figure(delays)
    topology()
    print("Wrote figures in", OUT)


if __name__ == "__main__":
    main()
