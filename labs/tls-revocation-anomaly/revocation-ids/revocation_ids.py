#!/usr/bin/env python3
"""Revocation IDS. Reads client events on UDP 5514 and raises alerts.

Uses revocation evidence only, never the "truth" or "served_by" labels.
R1 critical (revoked, accepted), R5 high (revoked, blocked), R2 low, R3 medium (repeated OCSP
failures), R4 low (expired CRL).
"""
import argparse
import collections
import json
import os
import socket
import time

import revocation_checker as rc

LISTEN_PORT = int(os.environ.get("LAB_IDS_PORT", "5514"))
ALERT_DIR = os.path.expanduser("~/alerts")
ALERT_PATH = os.path.join(ALERT_DIR, "alerts.jsonl")
EVENT_PATH = os.path.join(ALERT_DIR, "events.jsonl")
REPEAT_WINDOW_S = float(os.environ.get("LAB_IDS_WINDOW", "60"))
REPEAT_THRESHOLD = int(rc.PARAMS.get("IDS_REPEAT", "3"))


class Detector(object):
    def __init__(self):
        self.status_failures = collections.deque()

    def write(self, path, record):
        os.makedirs(ALERT_DIR, exist_ok=True)
        with open(path, "a") as fh:
            fh.write(json.dumps(record) + "\n")

    def alert(self, severity, rule, event, detail, detect_ts):
        record = {
            "ts": round(detect_ts, 3),
            "severity": severity,
            "rule": rule,
            "event_id": event.get("event_id"),
            "host": event.get("host"),
            "serial": event.get("serial"),
            "policy": event.get("policy"),
            "decision": event.get("decision"),
            "event_seq": event.get("seq"),
            "detail": detail,
            "detection_latency_ms": round((detect_ts - event["ts"]) * 1000, 1) if "ts" in event else None,
        }
        self.write(ALERT_PATH, record)
        print("ALERT %-8s %s: %s" % (severity, rule, detail), flush=True)

    def handle(self, event):
        detect_ts = time.time()
        ocsp = event.get("ocsp_status")
        serial = event.get("serial")
        decision = event.get("decision")
        rules = []
        crl_status, crl_detail = "not_checked", ""

        revoked = False
        if ocsp == "revoked":
            revoked = True
        elif ocsp == "unavailable" and serial:
            crl_status, crl_detail = rc.crl_check(serial)
            revoked = crl_status == "listed"

        if revoked:
            if decision == "accept":
                self.alert("CRITICAL", "R1", event,
                           "revoked certificate serial %s accepted (%s)"
                           % (serial, "OCSP revoked" if ocsp == "revoked" else "listed in CRL"),
                           detect_ts)
                rules.append("R1")
            else:
                self.alert("HIGH", "R5", event,
                           "revoked certificate serial %s presented and blocked" % serial, detect_ts)
                rules.append("R5")
        elif decision == "accept" and ocsp == "unavailable":
            self.alert("LOW", "R2", event,
                       "serial %s accepted without OCSP evidence (CRL: %s %s)"
                       % (serial, crl_status, crl_detail), detect_ts)
            rules.append("R2")

        if ocsp == "unavailable":
            self.status_failures.append(detect_ts)
            while self.status_failures and detect_ts - self.status_failures[0] > REPEAT_WINDOW_S:
                self.status_failures.popleft()
            if len(self.status_failures) == REPEAT_THRESHOLD:
                self.alert("MEDIUM", "R3", event,
                           "%d OCSP status failures within %.0fs" % (REPEAT_THRESHOLD, REPEAT_WINDOW_S),
                           detect_ts)
                rules.append("R3")

        if "CRL expired" in crl_detail:
            self.alert("LOW", "R4", event, "decision relied on an expired CRL", detect_ts)
            rules.append("R4")

        self.write(EVENT_PATH, {
            "event_id": event.get("event_id"),
            "scenario": event.get("scenario"),
            "condition": event.get("condition"),
            "policy": event.get("policy"),
            "decision": decision,
            "ocsp_status": ocsp,
            "crl_status": crl_status,
            "rules": rules,
            "flagged": ("R1" in rules or "R5" in rules),
            "truth": event.get("truth"),
            "event_ts": event.get("ts"),
            "detect_ts": round(detect_ts, 3),
            "latency_ms": event.get("latency_ms"),
            "handshake_ms": event.get("handshake_ms"),
            "ocsp_ms": event.get("ocsp_ms"),
        })


def listen(detector):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", LISTEN_PORT))
        print("revocation-ids listening on UDP %d" % LISTEN_PORT, flush=True)
        while True:
            data, _ = sock.recvfrom(65535)
            try:
                event = json.loads(data.decode())
            except ValueError:
                continue
            print("event seq=%s ocsp=%s decision=%s" % (event.get("seq"), event.get("ocsp_status"),
                                                       event.get("decision")), flush=True)
            detector.handle(event)


def report():
    if not os.path.exists(ALERT_PATH):
        print("no alerts recorded")
        return
    counts = collections.Counter()
    with open(ALERT_PATH) as fh:
        for line in fh:
            record = json.loads(line)
            counts[(record["severity"], record["rule"])] += 1
    for (severity, rule), count in sorted(counts.items()):
        print("%-9s %s  %d" % (severity, rule, count))


def main():
    parser = argparse.ArgumentParser(description="Revocation anomaly detector")
    parser.add_argument("--report", action="store_true", help="summarize recorded alerts and exit")
    args = parser.parse_args()
    if args.report:
        report()
        return
    listen(Detector())


if __name__ == "__main__":
    main()
