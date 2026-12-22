#!/usr/bin/env python3
"""Record assessment evidence from the resolver's DNS and detector outputs.

  lab_check.py baseline
  lab_check.py analysis WINDOW RESULTS   WINDOW from capture.sh save, RESULTS from detector.py --log-dir
  lab_check.py verify
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

HOME = Path.home()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import detector  # noqa: E402  (same directory: parse the query log as the detector does)

EVIDENCE = HOME / "assessment.txt"
BLOCK_LOG = Path("/var/log/dns-tunnel/blocks.log")
QUERY_LOG = Path("/var/log/named/queries.log")
BENIGN_NAME = "www.example.com"
BENIGN_IP = "10.0.0.101"
PROBE_IP = "192.0.2.53"


def probe(name, expected_status, expected_ip=None):
    output = subprocess.check_output(
        ["dig", "@192.168.50.2", name + ".", "A", "+noall", "+comments",
         "+answer", "+time=2", "+tries=1"], text=True, timeout=5
    )
    status = re.search(r"status: ([A-Z]+),", output)
    actual = status[1] if status else "unavailable"
    answer = bool(expected_ip and re.search(
        r"(?m)^" + re.escape(name + ".") + r"\s+\d+\s+IN\s+A\s+" + re.escape(expected_ip) + r"$",
        output,
    ))
    if actual != expected_status or (expected_ip and not answer):
        raise ValueError(f"{name} returned {actual}, expected {expected_status} {expected_ip or ''}".strip())
    print(f"{name} {actual}" + (f" {expected_ip}" if expected_ip else ""))


def record(*lines):
    EVIDENCE.write_text("".join(line + "\n" for line in lines))


def live_log_lines():
    """Every line the resolver has written to its query log (current + rotated)."""
    lines = set()
    for path in [QUERY_LOG] + [QUERY_LOG.with_name(QUERY_LOG.name + ".%d" % n) for n in range(3)]:
        if path.is_file():
            lines.update(path.read_text(errors="replace").splitlines())
    return lines


def analysis(window, results, domain):
    lines = (window / "queries.log").read_text(errors="replace").splitlines()
    events = [(line, detector.parse(line)) for line in lines]
    events = [(line, parsed) for line, parsed in events if parsed]
    if not events:
        raise ValueError("the capture window holds no queries")
    live = live_log_lines()
    if any(line not in live for line, _ in events):
        raise ValueError("the capture window does not come from this resolver's query log")
    queries = set()
    keys = set()
    for _, (t, client, qname, qtype) in events:
        parent = detector.split_name(qname)[1]
        queries.add((detector.utc(t), client, qname, qtype))
        keys.add((detector.utc(t), client, parent))
    case_keys = {(client, parent) for _, client, parent in keys if parent == domain}
    if not case_keys:
        raise ValueError("the capture window does not contain the incident: "
                         "start the capture before the victim's service runs")
    if len({client for _, client, _ in keys}) < 2:
        raise ValueError("the capture window has no background traffic: capture for longer")
    alert_fields = [line.split(maxsplit=4) for line in (results / "alerts.log").read_text().splitlines()]
    flags = (results / "query-flags.log").read_text().splitlines()
    if any(len(fields) < 4 or tuple(fields[:3]) not in keys for fields in alert_fields):
        raise ValueError("alert log does not correspond to this capture window")
    if not flags or any(tuple(line.split(maxsplit=4)[:4]) not in queries for line in flags):
        raise ValueError("query flag log must contain detector evidence from this capture window")
    alerted = {(fields[1], fields[2]) for fields in alert_fields}
    return bool(alerted & case_keys), not bool(alerted - case_keys)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("baseline", "analysis", "verify"))
    parser.add_argument("window", type=Path, nargs="?")
    parser.add_argument("results", type=Path, nargs="?")
    args = parser.parse_args()
    if (args.window is None) != (args.results is None) or (
            (args.phase == "analysis") != (args.window is not None)):
        parser.error("supply WINDOW and RESULTS directories for the analysis phase")
    domain = (HERE / ".zone-assignment").read_text().strip().lower()
    target = "probe." + domain
    try:
        if args.phase == "baseline":
            record()
            probe(BENIGN_NAME, "NOERROR", BENIGN_IP)
            probe(target, "NOERROR", PROBE_IP)
            record("BASELINE")
            return

        previous = EVIDENCE.read_text().splitlines() if EVIDENCE.exists() else []
        if "BASELINE" not in previous:
            raise ValueError("complete the baseline phase first")
        if args.phase == "analysis":
            record("BASELINE")
            identified, clean = analysis(args.window, args.results, domain)
            findings = ["BASELINE"]
            if identified:
                findings.append("CASE_ALERT")
            if clean:
                findings.append("NO_BENIGN_ALERT")
            record(*findings)
            if not (identified and clean):
                raise ValueError("expected a case-domain alert and no other alerts in this window")
            print("Case-domain alert identified. No other alerts in this capture window.")
            return

        previous = [marker for marker in ("BASELINE", "CASE_ALERT", "NO_BENIGN_ALERT")
                    if marker in previous]
        record(*previous)
        if "CASE_ALERT" not in previous:
            raise ValueError("complete case detection first")
        successful = BLOCK_LOG.is_file() and any(line.split()[1:] == ["BLOCK", domain]
                                                 for line in BLOCK_LOG.read_text().splitlines())
        if not successful:
            raise ValueError("no successful RPZ block for the case domain")
        probe(target, "NXDOMAIN")
        record(*previous, "POLICY_VERIFIED")
        probe(BENIGN_NAME, "NOERROR", BENIGN_IP)
        record(*previous, "POLICY_VERIFIED", "BENIGN_AFTER_BLOCK")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
