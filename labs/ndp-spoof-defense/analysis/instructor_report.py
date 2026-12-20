#!/usr/bin/env python3
"""Instructor-only, read-only report for a Labtainers NDP .lab submission.

No Docker, Scapy, or root access is required. Results are *diagnostics*, not a
replacement for the native Labtainers `gradelab` assessment.
"""

import argparse
from contextlib import ExitStack
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import zipfile
import importlib.util

from ndp_lab import EVIDENCE

LAB = "ndp-spoof-defense"
ROLES = ("client1", "client2", "server", "attacker", "switch")
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024  # protect this convenience utility from huge archive members


def grader_module():
    path = Path(__file__).resolve().parents[1] / "instr_config" / "grade_evidence.py"
    spec = importlib.util.spec_from_file_location("ndp_instructor_grade_evidence", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot import native grader at {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def latest_archive(root=None):
    folder = Path(root) if root is not None else Path.home() / "labtainer_xfer" / LAB
    candidates = [p for p in folder.glob("*.lab") if p.is_file()]
    if not candidates:
        raise FileNotFoundError(f"No .lab submissions found in {folder}. Run stoplab first or use --archive.")
    return max(candidates, key=lambda p: (p.stat().st_mtime_ns, p.name))


def role_from_nested_name(name):
    if not name.lower().endswith(".zip"):
        return None
    matches = [role for role in ROLES if f"{LAB}.{role}.student" in name]
    if len(matches) != 1:
        return None
    return matches[0]


def artifact_from_nested_name(name):
    """Return (scenario, filename) for a normal student-home evidence path."""
    cleaned = name.replace("\\", "/")
    parts = cleaned.split("/")
    if any(part in ("", "..") for part in parts):
        return None
    # Inner archives may use 'ndp-evidence/...' or 'home/ubuntu/ndp-evidence/...'.
    for i, part in enumerate(parts):
        if part == "ndp-evidence" and i + 3 == len(parts):
            return parts[i+1], parts[i+2]
    return None


def collect_archive(archive, dest):
    """Collect only the explicitly expected artifacts from their proper role archives."""
    archive = Path(archive)
    dest = Path(dest)
    found_roles = set()
    found = set()
    notes = []
    with zipfile.ZipFile(archive) as outer:
        role_entries = []
        for item in outer.infolist():
            role = role_from_nested_name(item.filename)
            if role is None:
                continue
            if role in found_roles:
                raise ValueError(f"Multiple nested archives for role {role}; choose an unambiguous .lab file")
            found_roles.add(role)
            role_entries.append((role, item))
        for role, item in role_entries:
            if item.file_size > MAX_ARTIFACT_BYTES * 5:
                raise ValueError(f"Nested archive for {role} is unexpectedly large")
            with zipfile.ZipFile(io.BytesIO(outer.read(item))) as inner:
                for member in inner.infolist():
                    artifact = artifact_from_nested_name(member.filename)
                    if artifact is None or member.is_dir():
                        continue
                    scenario, filename = artifact
                    if filename not in EVIDENCE.get(scenario, {}).get(role, ()):
                        continue
                    key = (scenario, role, filename)
                    if key in found:
                        raise ValueError(f"Duplicate evidence artifact {role}:{scenario}/{filename}")
                    if member.file_size > MAX_ARTIFACT_BYTES:
                        raise ValueError(f"Evidence artifact too large: {role}:{scenario}/{filename}")
                    target = dest / scenario / filename
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(inner.read(member))
                    found.add(key)
    for role in ROLES:
        if role not in found_roles:
            notes.append(f"Missing nested student archive: {role}")
    missing = []
    for scenario, spec in EVIDENCE.items():
        for role, names in spec.items():
            for name in names:
                if (scenario, role, name) not in found:
                    missing.append(f"{role}: {scenario}/{name}")
    return {
        "found_roles": sorted(found_roles),
        "present_count": len(found),
        "expected_count": sum(len(names) for spec in EVIDENCE.values() for names in spec.values()),
        "missing": missing,
        "notes": notes,
    }


def http_summary(g, root, scenario, role):
    try:
        rows = g.samples(root, scenario, role)
        successes = sum(x["result"] == "OK" and x["http_code"] == "200" for x in rows)
        return {"success": successes, "total": len(rows)}
    except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
        return {"error": str(exc)}


def scenario_summary(g, root, scenario):
    result = {"scenario": scenario,
              "http": {role: http_summary(g, root, scenario, role) for role in ("client1", "client2")}}
    if scenario != "mac-change":
        try:
            mac, logged, captured = g.attack(root, scenario)
            result["attack"] = {"logged": logged, "captured_valid": captured, "advertised_mac": mac}
            try:
                victims = g.samples(root, scenario, "client1")
                result["victim_poisoned_samples"] = sum(row.get("neighbor_mac", "").lower() == mac for row in victims)
            except (OSError, KeyError, ValueError, TypeError, IndexError):
                pass
        except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
            result["attack_error"] = str(exc)
    try:
        if scenario == "detect":
            result["unauthorized_detect_accept"] = g.counter(root, scenario, "unauthorized", "NDP_DETECT ", "accept")
        elif scenario == "defended":
            result["unauthorized_drop"] = g.counter(root, scenario, "unauthorized", "NDP_DROP ", "drop")
            result["authorized_accept"] = g.counter(root, scenario, "authorized", verdict="accept")
        elif scenario == "mac-change":
            result["authorized_accept"] = g.counter(root, scenario, "authorized", verdict="accept")
            result["unauthorized_drop"] = g.counter(root, scenario, "unauthorized", "NDP_DROP ", "drop")
            p = root / scenario
            result["mac_old"] = (p / "old_mac.txt").read_text().strip().lower()
            result["mac_new"] = (p / "new_mac.txt").read_text().strip().lower()
    except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
        result["counter_error"] = str(exc)
    return result


def failed_conditions(g, root, name):
    """Explain failed predicates without replacing the real grader's decision."""
    if name == "POISONING_DEMONSTRATED":
        mac, _, captured = g.attack(root, "targeted")
        victim = g.samples(root, "targeted", "client1")
        control = g.samples(root, "targeted", "client2")
        conditions = {
            "forged packet captured": captured > 0,
            "victim mapping poisoned": g.was_poisoned(victim, mac),
            "victim HTTP failures observed": any(row["result"] != "OK" for row in victim),
            "control HTTP fully operational": g.all_ok(control),
            "control mapping unpoisoned": not g.was_poisoned(control, mac),
        }
    elif name == "DETECTION_DEMONSTRATED":
        mac, _, captured = g.attack(root, "detect")
        victim = g.samples(root, "detect", "client1")
        control = g.samples(root, "detect", "client2")
        conditions = {
            "suspicious NAs counted and accepted": g.counter(root, "detect", "unauthorized", "NDP_DETECT ", "accept") >= captured,
            "victim mapping poisoned": g.was_poisoned(victim, mac),
            "victim HTTP failures observed": any(row["result"] != "OK" for row in victim),
            "control HTTP fully operational": g.all_ok(control),
        }
    elif name == "PREVENTION_DEMONSTRATED":
        mac, _, captured = g.attack(root, "defended")
        victim = g.samples(root, "defended", "client1")
        control = g.samples(root, "defended", "client2")
        conditions = {
            "unauthorized NAs dropped": g.counter(root, "defended", "unauthorized", "NDP_DROP ", "drop") >= captured,
            "authorized NAs accepted": g.counter(root, "defended", "authorized", verdict="accept") >= 1,
            "victim HTTP fully operational": g.all_ok(victim),
            "control HTTP fully operational": g.all_ok(control),
            "victim mapping unpoisoned": not g.was_poisoned(victim, mac),
            "control mapping unpoisoned": not g.was_poisoned(control, mac),
        }
    elif name == "MAC_CHANGE_PRESERVED":
        d = root / "mac-change"
        old, new = (d / "old_mac.txt").read_text().strip().lower(), (d / "new_mac.txt").read_text().strip().lower()
        victim = g.samples(root, "mac-change", "client1")
        control = g.samples(root, "mac-change", "client2")
        conditions = {
            "server MAC changed and valid": bool(g.MAC.fullmatch(old) and g.MAC.fullmatch(new) and old != new),
            "victim HTTP fully operational": g.all_ok(victim),
            "control HTTP fully operational": g.all_ok(control),
            "both clients learned new MAC": all(row["neighbor_mac"].lower() == new for row in victim + control),
            "authorized NAs accepted": g.counter(root, "mac-change", "authorized", verdict="accept") >= 1,
            "no unauthorized NA drops": g.counter(root, "mac-change", "unauthorized", "NDP_DROP ", "drop") == 0,
        }
    else:
        return []
    return [label for label, ok in conditions.items() if not ok]


def assessment_summary(g, root):
    checks = []
    for name, check in g.CHECKS:
        error = None
        failed = []
        try:
            passed = bool(check(root))
        except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
            passed = False
            error = str(exc)
        if not passed and not error:
            try:
                failed = failed_conditions(g, root, name)
            except (OSError, KeyError, ValueError, TypeError, IndexError) as exc:
                error = str(exc)
        checks.append({"name": name, "passed": passed, "error": error, "failed_conditions": failed})
    return checks


def analyze(archive):
    g = grader_module()
    with tempfile.TemporaryDirectory(prefix="ndp-instructor-") as tmp:
        root = Path(tmp)
        inventory = collect_archive(archive, root)
        scenarios = [scenario_summary(g, root, s) for s in EVIDENCE]
        checks = assessment_summary(g, root)
    return {"archive": str(archive), "inventory": inventory,
            "scenarios": scenarios, "checks": checks}


def _format_http(data):
    if "error" in data:
        return f"unavailable ({data['error']})"
    return f"{data['success']}/{data['total']} HTTP 200"


def format_report(result):
    inv = result["inventory"]
    lines = ["NDP INSTRUCTOR DIAGNOSTICS — supplementary, NOT official grading",
             f"Archive: {result['archive']}",
             f"Student containers found: {len(inv['found_roles'])}/5",
             f"Expected evidence files: {inv['present_count']}/{inv['expected_count']}"]
    for msg in inv["notes"]:
        lines.append(f"  WARNING: {msg}")
    if inv["missing"]:
        lines.append("Missing artifacts:")
        for path in inv["missing"]:
            lines.append(f"  - {path}")
    lines.append("\nSCENARIO OBSERVATIONS")
    for s in result["scenarios"]:
        lines.append(f"  {s['scenario']}:")
        for role in ("client1", "client2"):
            lines.append(f"    {role}: {_format_http(s['http'][role])}")
        if "attack" in s:
            a = s["attack"]
            lines.append(f"    forged NA: logged={a['logged']} valid_captured={a['captured_valid']}")
            if "victim_poisoned_samples" in s:
                lines.append(f"    victim poisoned-cache observations: {s['victim_poisoned_samples']}")
        if "attack_error" in s:
            lines.append(f"    attack evidence issue: {s['attack_error']}")
        for field in ("unauthorized_detect_accept", "unauthorized_drop", "authorized_accept"):
            if field in s:
                lines.append(f"    {field}: {s[field]}")
        if "mac_old" in s and "mac_new" in s:
            lines.append(f"    server MAC: {s['mac_old']} -> {s['mac_new']}")
        if "counter_error" in s:
            lines.append(f"    counter evidence issue: {s['counter_error']}")
    lines.append("\nOBJECTIVES (recomputed with the same predicates as native grader)")
    for goal in result["checks"]:
        detail = f" — {goal['error']}" if goal['error'] else ""
        lines.append(f"  {'PASS' if goal['passed'] else 'FAIL'} {goal['name']}{detail}")
        for condition in goal.get("failed_conditions", []):
            lines.append(f"    unmet: {condition}")
    lines.append("\nNative gradelab is the authoritative assessment. A complete artifact set can still fail behavioral checks.")
    lines.append("This report is not a TP/FP/FN/TN classification experiment.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="Specific .lab archive (defaults to newest submission)")
    parser.add_argument("--json", type=Path, help="Optional path for machine-readable diagnostics")
    args = parser.parse_args(argv)
    try:
        archive = args.archive if args.archive is not None else latest_archive()
        result = analyze(archive)
        print(format_report(result))
        if args.json is not None:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return 0
    except (FileNotFoundError, ValueError, zipfile.BadZipFile, OSError, RuntimeError) as exc:
        print(f"INSTRUCTOR REPORT ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
