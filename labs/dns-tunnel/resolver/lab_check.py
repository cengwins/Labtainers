#!/usr/bin/env python3
"""Record assessment evidence from the resolver's DNS and detector outputs."""

import argparse
import csv
import re
import subprocess
from pathlib import Path

HOME = Path.home()
HERE = Path(__file__).resolve().parent
EVIDENCE = HOME / "assessment.txt"
BLOCK_LOG = Path("/var/log/dns-tunnel/blocks.log")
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


def analysis(trace, results, domain):
    with (trace / "truth.csv").open(newline="") as truth:
        rows = list(csv.DictReader(truth))
    signal_clients = {row["client"] for row in rows
                      if row["label"] == "synthetic_signal" and row["domain"] == domain}
    if not signal_clients or not any(row["label"] == "benign" for row in rows):
        raise ValueError("use a mixed trace for this lab instance")
    expected_keys = {(client, domain) for client in signal_clients}
    alerts = (results / "alerts.log").read_text().splitlines()
    flags = (results / "query-flags.log").read_text().splitlines()
    expected_events = {(row["utc"], row["client"], row["domain"]) for row in rows}
    expected_queries = {(row["utc"], row["client"], row["qname"], row["qtype"]) for row in rows}
    alert_fields = [line.split(maxsplit=4) for line in alerts]
    if any(len(fields) < 4 or tuple(fields[:3]) not in expected_events for fields in alert_fields):
        raise ValueError("alert log does not correspond to this trace")
    if not flags or any(tuple(line.split(maxsplit=4)[:4]) not in expected_queries for line in flags):
        raise ValueError("query flag log must contain detector evidence from this trace")
    keys = {(fields[1], fields[2]) for fields in alert_fields}
    return bool(keys & expected_keys), not bool(keys - expected_keys)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("baseline", "analysis", "verify"))
    parser.add_argument("trace", type=Path, nargs="?")
    parser.add_argument("results", type=Path, nargs="?")
    args = parser.parse_args()
    if (args.trace is None) != (args.results is None) or (
            (args.phase == "analysis") != (args.trace is not None)):
        parser.error("supply TRACE and RESULTS directories for the analysis phase")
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
            identified, clean = analysis(args.trace, args.results, domain)
            findings = ["BASELINE"]
            if identified:
                findings.append("CASE_ALERT")
            if clean:
                findings.append("NO_BENIGN_ALERT")
            record(*findings)
            if not (identified and clean):
                raise ValueError("expected a case-domain alert and no alerts for benign domains")
            print("Case-domain alert identified. No benign alerts in this trace.")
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
