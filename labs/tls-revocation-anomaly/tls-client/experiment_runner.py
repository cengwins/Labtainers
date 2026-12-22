#!/usr/bin/env python3
"""Run HTTPS connections under a policy. Writes outcomes.log and sends UDP events to the detector.

"truth" and "served_by" are for evaluation only. The detector never reads them.
"""
import argparse
import json
import os
import socket
import ssl
import subprocess
import time
import uuid

import revocation_checker as rc

IDS_ADDR = os.environ.get("LAB_IDS_ADDR", "172.20.20.40")
IDS_PORT = int(os.environ.get("LAB_IDS_PORT", "5514"))
RESULTS_DIR = os.path.expanduser("~/results")
OUTCOME_LOG = os.path.join(RESULTS_DIR, "outcomes.log")
ATTACK_CONDITIONS = ("ocsp-down", "crl-blocked")


def send_to_ids(event):
    payload = json.dumps(event).encode()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(payload, (IDS_ADDR, IDS_PORT))
    except OSError:
        pass


def run_once(args, seq, sink):
    started = time.time()
    event_id = uuid.uuid4().hex
    try:
        event = rc.check(args.host, args.port, args.policy)
        event["truth"] = "revoked" if event["served_by"] == "rogue" else "valid"
    except (OSError, ssl.SSLError, subprocess.SubprocessError) as exc:
        event = {
            "host": args.host,
            "port": args.port,
            "policy": args.policy,
            "decision": "error",
            "reason": "connection failed: %s" % type(exc).__name__,
            "served_by": "none",
            "truth": "unknown",
            "ocsp_status": "not_checked",
            "ocsp_ms": None,
            "crl_status": "not_checked",
            "handshake_ms": None,
        }
    event.update({
        "event_id": event_id,
        "ts": round(time.time(), 3),
        "seq": seq,
        "scenario": args.scenario,
        "condition": args.condition,
        "latency_ms": round((time.time() - started) * 1000, 1),
    })
    sink.write(json.dumps(event) + "\n")
    sink.flush()
    with open(OUTCOME_LOG, "a") as fh:
        fh.write("SCENARIO=%s CONDITION=%s POLICY=%s SERVED=%s DECISION=%s CRL=%s NOTE=%s EVENT=%s\n"
                 % (args.scenario, args.condition, args.policy, event["served_by"],
                    event["decision"], event.get("crl_status", "not_checked"),
                    event.get("crl_detail", "").replace("\n", " "), event_id))
    send_to_ids(event)
    print("[%03d] served_by=%-6s ocsp=%-11s crl=%-13s decision=%-6s (%s)"
          % (seq, event["served_by"], event["ocsp_status"], event["crl_status"],
             event["decision"], event["reason"]), flush=True)
    return event


def summarize(events):
    total = len(events)
    revoked = [e for e in events if e["truth"] == "revoked"]
    benign = [e for e in events if e["truth"] == "valid"]
    revoked_accepted = sum(1 for e in revoked if e["decision"] == "accept")
    benign_ok = sum(1 for e in benign if e["decision"] == "accept")
    return {
        "connections": total,
        "revoked_connections": len(revoked),
        "revoked_accepted": revoked_accepted,
        "revoked_acceptance_rate": round(float(revoked_accepted) / len(revoked), 3) if revoked else None,
        "benign_connections": len(benign),
        "benign_success": benign_ok,
        "benign_success_rate": round(float(benign_ok) / len(benign), 3) if benign else None,
    }


def main():
    parser = argparse.ArgumentParser(description="Run HTTPS connections under a revocation policy")
    parser.add_argument("--scenario", choices=["benign", "attack"], required=True)
    parser.add_argument("--policy", choices=rc.POLICIES, required=True)
    parser.add_argument("--condition", choices=("normal",) + ATTACK_CONDITIONS, default=None)
    parser.add_argument("--host", default="shop.lab.test")
    parser.add_argument("--port", type=int, default=4433)
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args()
    if args.condition is None:
        args.condition = "normal" if args.scenario == "benign" else "ocsp-down"
    if args.scenario == "benign" and args.condition != "normal":
        parser.error("benign runs use --condition normal")
    if args.scenario == "attack" and args.condition not in ATTACK_CONDITIONS:
        parser.error("attack runs use --condition ocsp-down or crl-blocked")

    os.makedirs(RESULTS_DIR, exist_ok=True)
    out_path = os.path.join(RESULTS_DIR, "%s_%s_%s.jsonl" % (args.scenario, args.condition, args.policy))
    events = []
    with open(out_path, "a") as sink:
        for seq in range(1, args.count + 1):
            events.append(run_once(args, seq, sink))
            if seq < args.count:
                time.sleep(args.interval)
    summary = summarize(events)
    print(json.dumps(summary, indent=2))
    with open(out_path.replace(".jsonl", "_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)


if __name__ == "__main__":
    main()
